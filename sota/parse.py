"""Single-pass pcap/pcapng parser extracting web-flow packets and reassembled TLS records.

All three attacks consume the same Trace object for each visit:
  - TCP and UDP flows with port 443 or 80 on either side (including browser background traffic);
  - client direction inferred from SYN, or from the non-web port;
  - packets with direction, IP length, L4 payload length, TCP flags, sequence number, and first 5 payload bytes;
  - reassembled TCP TLS records with content type, length (excluding 5-byte header), and start/end packet indices.
"""
import socket
import struct
from dataclasses import dataclass, field

import dpkt
import numpy as np

WEB_PORTS = (443, 80)
TLS_TYPES = (20, 21, 22, 23, 24)


@dataclass
class Trace:
    """Parsed packet and reassembled TLS-record representation of one capture.

    Attributes:
        ts: Packet timestamps in seconds (float64).
        flow: Flow index per packet (int32).
        out: Direction flag per packet, True for client-to-server (bool).
        udp: Transport protocol flag per packet, True for UDP (bool).
        ip_len: Total IP packet length in bytes (int32).
        pl: Transport payload length in bytes (int32).
        flags: TCP flags byte, 0 for UDP (uint8).
        seq: TCP sequence number, 0 for UDP (uint32).
        head: First five payload bytes per packet padded with -1 (int16).
        flows: List of (client_ip, client_port, server_ip, server_port, is_udp) tuples.
        rec_flow: Flow index per TLS record (int32).
        rec_out: Direction flag per TLS record (bool).
        rec_type: TLS content type per record (uint8).
        rec_len: TLS record payload length excluding the 5-byte header (int32).
        rec_start: Index of the packet carrying the first byte of the record (int32).
        rec_end: Index of the packet carrying the last byte of the record (int32).
    """
    ts: np.ndarray
    flow: np.ndarray
    out: np.ndarray
    udp: np.ndarray
    ip_len: np.ndarray
    pl: np.ndarray
    flags: np.ndarray
    seq: np.ndarray
    head: np.ndarray
    flows: list = field(default_factory=list)
    rec_flow: np.ndarray = None
    rec_out: np.ndarray = None
    rec_type: np.ndarray = None
    rec_len: np.ndarray = None
    rec_start: np.ndarray = None
    rec_end: np.ndarray = None

    def __len__(self):
        """Return total number of web-flow packets in the trace.

        Returns:
            Packet count as an int.
        """
        return len(self.ts)


def _ip_str(raw):
    """Format raw IPv4/IPv6 address bytes into a readable string.

    Args:
        raw: 4-byte (IPv4) or 16-byte (IPv6) address bytes.

    Returns:
        Formatted IP address string.
    """
    return socket.inet_ntop(socket.AF_INET6 if len(raw) == 16 else socket.AF_INET, raw)


def _packets(path):
    """Yield (timestamp, IP packet) for every IPv4/IPv6 packet in a pcap or pcapng file.

    Args:
        path: Path to the capture file.

    Yields:
        Tuples (timestamp_float, dpkt_ip_or_ip6_packet).
    """
    with open(path, "rb") as f:
        magic = f.read(4)
        f.seek(0)
        # Distinguish pcapng section header magic from classic libpcap.
        reader = dpkt.pcapng.Reader(f) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(f)
        dl = reader.datalink()
        for ts, buf in reader:
            try:
                if dl == dpkt.pcap.DLT_EN10MB:
                    ip = dpkt.ethernet.Ethernet(buf).data
                elif dl == dpkt.pcap.DLT_LINUX_SLL:
                    ip = dpkt.sll.SLL(buf).data
                elif dl == 276:  # link-layer header type LINUX_SLL2
                    ip = dpkt.sll2.SLL2(buf).data
                elif dl in (dpkt.pcap.DLT_NULL, dpkt.pcap.DLT_LOOP):
                    ip = dpkt.loopback.Loopback(buf).data
                elif dl in (dpkt.pcap.DLT_RAW, 101, 228, 229):
                    ip = dpkt.ip.IP(buf) if buf[0] >> 4 == 4 else dpkt.ip6.IP6(buf)
                else:
                    continue
            except (dpkt.dpkt.UnpackError, IndexError, struct.error):
                continue
            if isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                yield float(ts), ip


class _Stream:
    """Reassembles one direction of a TCP connection and slices it into TLS records.

    Attributes:
        next_seq: Next expected 32-bit TCP sequence number.
        pending: Buffered out-of-order segments keyed by sequence number.
        need: Remaining payload bytes for the TLS record currently being parsed.
        hdr: Partial 5-byte TLS record header across segment boundaries.
        cur: Mutable [type, length, start_pkt] state for the active record.
        bad: True once stream loses TLS sync and should be ignored.
        records: List of (type, length, start_pkt, end_pkt) tuples.
    """
    __slots__ = ("next_seq", "pending", "need", "hdr", "cur", "bad", "records")

    def __init__(self):
        """Initialize an empty unidirectional TCP/TLS stream reassembler."""
        self.next_seq = None
        self.pending = {}  # seq -> (payload, packet index) for out-of-order segments
        self.need = 0  # remaining bytes of the current record
        self.hdr = b""  # partial record header
        self.cur = None  # [type, length, start packet]
        self.bad = False  # stream is not TLS or lost sync
        self.records = []  # (type, length, start packet, end packet)

    def add(self, seq, data, pkt, syn):
        """Feed one TCP segment into the reassembler, handling wraparound, retransmissions, and reordering.

        Args:
            seq: 32-bit TCP sequence number of this segment.
            data: TCP payload bytes.
            pkt: Packet index in the capture trace.
            syn: Whether the TCP SYN flag is set.
        """
        if self.bad:
            return
        if self.next_seq is None:
            # SYN consumes 1 sequence number before any payload bytes show up.
            self.next_seq = (seq + 1) & 0xFFFFFFFF if syn else seq
            if syn:
                return
        if not data:
            return
        off = (seq - self.next_seq) & 0xFFFFFFFF
        # unsigned 32-bit difference >= 2^31 indicates a sequence number behind next_seq
        if off >= 0x80000000:
            skip = 0x100000000 - off
            if skip >= len(data):
                return
            data, seq = data[skip:], self.next_seq
        elif off > 0:  # gap: buffer out-of-order segment
            if len(self.pending) < 4096:
                self.pending.setdefault(seq, (data, pkt))
            return
        self._consume(data, pkt)
        while self.pending:  # drain contiguous buffered segments
            hit = None
            for s in list(self.pending):
                o = (s - self.next_seq) & 0xFFFFFFFF
                if o >= 0x80000000:
                    d, p = self.pending.pop(s)
                    skip = 0x100000000 - o
                    if skip < len(d):
                        hit = (d[skip:], p)
                        break
                elif o == 0:
                    hit = self.pending.pop(s)
                    break
            if hit is None:
                break
            self._consume(*hit)

    def _consume(self, data, pkt):
        """Advance stream offset and parse consecutive 5-byte TLS record headers.

        Args:
            data: Contiguous payload bytes starting at next_seq.
            pkt: Index of the packet supplying data.
        """
        self.next_seq = (self.next_seq + len(data)) & 0xFFFFFFFF
        i, n = 0, len(data)
        while i < n and not self.bad:
            if self.need == 0:
                take = min(5 - len(self.hdr), n - i)
                if not self.hdr:
                    start = pkt
                    self.cur = [None, None, start]
                self.hdr += data[i:i + take]
                i += take
                if len(self.hdr) < 5:
                    break
                t, major, length = self.hdr[0], self.hdr[1], struct.unpack(">H", self.hdr[3:5])[0]
                self.hdr = b""
                # reject non-TLS traffic or oversized records (>16 KiB + TLS 1.3 expansion)
                if t not in TLS_TYPES or major != 3 or length > 18432 + 256:
                    self.bad = True
                    break
                self.cur[0], self.cur[1] = t, length
                self.need = length
                if length == 0:
                    self.records.append((t, 0, self.cur[2], pkt))
                    continue
            take = min(self.need, n - i)
            self.need -= take
            i += take
            if self.need == 0:
                self.records.append((self.cur[0], self.cur[1], self.cur[2], pkt))


def parse(path, web_ports=WEB_PORTS):
    """Parse one pcap/pcapng file into a Trace of web-flow packets and TLS records.

    Args:
        path: Path to the packet capture file.
        web_ports: Tuple of server ports considered web traffic.

    Returns:
        Populated Trace object.
    """
    rows, flows, flow_id, streams = [], [], {}, {}
    for ts, ip in _packets(path):
        l4 = ip.data
        if isinstance(l4, dpkt.tcp.TCP):
            is_udp, sport, dport = False, l4.sport, l4.dport
        elif isinstance(l4, dpkt.udp.UDP):
            is_udp, sport, dport = True, l4.sport, l4.dport
        else:
            continue
        if sport not in web_ports and dport not in web_ports:
            continue
        src, dst = ip.src, ip.dst
        key = (src, sport, dst, dport, is_udp)
        rkey = (dst, dport, src, sport, is_udp)
        if key in flow_id:
            f, out = flow_id[key], True
        elif rkey in flow_id:
            f, out = flow_id[rkey], False
        else:
            syn = not is_udp and bool(l4.flags & dpkt.tcp.TH_SYN)
            if syn:  # SYN sender is client; SYN-ACK receiver is client.
                client_is_src = not (l4.flags & dpkt.tcp.TH_ACK)
            elif sport in web_ports and dport in web_ports:
                client_is_src = sport > dport
            else:
                client_is_src = dport in web_ports
            ckey = key if client_is_src else rkey
            f = flow_id[ckey] = len(flows)
            flows.append((_ip_str(ckey[0]), ckey[1], _ip_str(ckey[2]), ckey[3], is_udp))
            out = client_is_src
        data = bytes(l4.data)
        ip_len = ip.len if isinstance(ip, dpkt.ip.IP) else 40 + ip.plen
        head = list(data[:5]) + [-1] * (5 - min(5, len(data)))
        flags = 0 if is_udp else l4.flags
        seq = 0 if is_udp else l4.seq
        idx = len(rows)
        rows.append((ts, f, out, is_udp, ip_len, len(data), flags, seq, head))
        if not is_udp:
            s = streams.get((f, out))
            if s is None:
                s = streams[(f, out)] = _Stream()
            s.add(seq, data, idx, bool(flags & dpkt.tcp.TH_SYN))
    n = len(rows)
    tr = Trace(
        ts=np.fromiter((r[0] for r in rows), np.float64, n),
        flow=np.fromiter((r[1] for r in rows), np.int32, n),
        out=np.fromiter((r[2] for r in rows), bool, n),
        udp=np.fromiter((r[3] for r in rows), bool, n),
        ip_len=np.fromiter((r[4] for r in rows), np.int32, n),
        pl=np.fromiter((r[5] for r in rows), np.int32, n),
        flags=np.fromiter((r[6] for r in rows), np.uint8, n),
        seq=np.fromiter((r[7] for r in rows), np.uint32, n),
        head=np.array([r[8] for r in rows], dtype=np.int16).reshape(n, 5),
        flows=flows)
    recs = [(f, out) + r for (f, out), s in streams.items() for r in s.records]
    # Sort records by the packet that completed each TLS record so our ordering agrees with tshark.
    recs.sort(key=lambda r: (r[5], r[4]))
    m = len(recs)
    tr.rec_flow = np.fromiter((r[0] for r in recs), np.int32, m)
    tr.rec_out = np.fromiter((r[1] for r in recs), bool, m)
    tr.rec_type = np.fromiter((r[2] for r in recs), np.uint8, m)
    tr.rec_len = np.fromiter((r[3] for r in recs), np.int32, m)
    tr.rec_start = np.fromiter((r[4] for r in recs), np.int32, m)
    tr.rec_end = np.fromiter((r[5] for r in recs), np.int32, m)
    return tr
