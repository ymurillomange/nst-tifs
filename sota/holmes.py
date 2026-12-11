"""HOLMES (Cheng et al., WWW 2025): H123 fingerprint of a visit.

Reimplements pcap_to_H123.py, H12_distinguish_by_http_len.py, and FSM_H{1,2,3}.py on top of sota/parse.py,
matching the reference rules (including ignoring 172.25.x.84 / 142.25x.x.84 Google account flows).
"""
import numpy as np


def _hlen(h, pl):
    """Decode big-endian TLS record length from bytes 3..4, matching the reference slice behavior.

    Args:
        h: First 5 payload bytes (int16 array with -1 padding).
        pl: Transport payload length in bytes.

    Returns:
        Decoded integer record length (or 0 if payload has fewer than 4 bytes).
    """
    if pl >= 5:
        return (int(h[3]) << 8) | int(h[4])
    if pl == 4:
        return int(h[3])
    return 0


def _google_account(ip):
    """Identify Google account background servers ignored in the reference HOLMES code.

    Args:
        ip: IP address string.

    Returns:
        True if ip matches 172.25.x.84 or 142.25x.x.84.
    """
    return (ip.startswith("172.25") or ip.startswith("142.25")) and ip.endswith(".84")


def _ports(flow, out):
    """Return (source_port, dest_port) for a packet given flow endpoints and direction.

    Args:
        flow: Flow tuple (client_ip, client_port, server_ip, server_port, is_udp).
        out: True if client-to-server, False if server-to-client.

    Returns:
        Tuple (sport, dport).
    """
    cip, cport, sip, sport, _ = flow
    return (cport, sport) if out else (sport, cport)


def judge_httpv(pkts, flow):
    """Infer HTTP version from initial application-data record sizes.

    Args:
        pkts: List of (out, payload_len, head_bytes) tuples for one flow.
        flow: Flow metadata tuple.

    Returns:
        Protocol string: 'http/1.1', 'h2', or 'no payload'.
    """
    httpv, types = "http/1.1", []
    for out, pl, h in pkts:
        sport, dport = _ports(flow, out)
        if dport == 80:
            return httpv
        if dport == 443:
            if pl > 0:
                if h[0] == 23:
                    tls_len = _hlen(h, pl)
                    if 60 < pl < 90:
                        types.append(1)
                    if 4 in types and tls_len < 38:
                        return "h2"
                    if tls_len < 60:
                        types.append(1)
                    else:
                        if 80 < tls_len < 120:
                            types.append(4)
                            continue
                        if pl < 38:
                            return "h2"
                        elif len(types) >= 1 and types[-1] == 4:
                            return "h2"
                        types.append(2)
                else:
                    types.append(1)
            else:
                types.append(0)
    return httpv if 2 in types else "no payload"


def fsm_h1(pkts, flow, seqs):
    """Count HTTP/1.1 resource requests using the HOLMES H1 state machine.

    Args:
        pkts: List of (out, payload_len, head_bytes) tuples.
        flow: Flow metadata tuple.
        seqs: TCP sequence numbers parallel to pkts.

    Returns:
        Resource count integer, or None if the machine never reached 'set'.
    """
    seen, filtered = set(), []
    for (out, pl, h), s in zip(pkts, seqs):
        if pl == 0:
            continue
        if s in seen:  # Retransmission (any direction, matches the upstream HOLMES FSM behavior).
            continue
        seen.add(s)
        filtered.append((out, pl, h))
    if not filtered:
        return 0
    state, n = "idle", 0
    for out, pl, h in filtered:
        sport, dport = _ports(flow, out)
        if sport == 80 or dport == 80:
            return 1
        if pl == 1:
            continue
        if state == "idle" and h[0] == 22 and h[1] == 3:
            state = "tls_hs"
        if state == "set" and h[0] == 23 and h[1] == 3 and sport == 443:
            state = "set"  # start_rc + recv-set
        if state == "set" and h[0] == 23 and h[1] == 3 and dport == 443:
            n += 1  # request + rq-set
        if state == "tls_hs" and h[0] == 23 and h[1] == 3 and dport == 443:
            n += 1  # start_rq + rq-set
            state = "set"
    if state == "tls_hs":
        return 0
    return n if state == "set" else None


def fsm_h2(pkts, flow):
    """Count HTTP/2 resource requests using the HOLMES H2 state machine.

    Args:
        pkts: List of (out, payload_len, head_bytes) tuples.
        flow: Flow metadata tuple.

    Returns:
        Resource count integer (requests minus 1 for client Finished), or None if idle.
    """
    state, produce, max_len = "idle", -1, 1300
    for out, pl, h in pkts:
        sport, dport = _ports(flow, out)
        if pl > 0:
            max_len = max(max_len, pl)
            if state == "idle" and h[0] == 22:
                state = "tls_hs"
            if state == "tls_hs" and h[0] == 23:
                state = "set"
            if state == "set" and h[0] == 23 and dport == 443:
                if _hlen(h, pl) <= 40:
                    continue
                produce += 1
            if state == "set" and h[0] == 23 and sport == 443 and pl < max_len:
                pass  # recv_header + recv-set
    if state == "tls_hs":
        return 0
    return max(produce, 0) if state == "set" else None


def fsm_h3(pkts, flow):
    """Count HTTP/3 resource requests from QUIC short-header client packets >= 120 B.

    Args:
        pkts: List of (out, payload_len, head_bytes) tuples.
        flow: Flow metadata tuple.

    Returns:
        Resource count integer, or None if the machine never reached 'set'.
    """
    state, produce = "idle", 0
    for out, pl, h in pkts:
        sport, dport = _ports(flow, out)
        if pl > 0:
            short = h[0] < 128
            if state == "idle" and not short:
                state = "quic_hs"
            if state == "quic_hs" and short:
                state = "set"
            if state == "set" and short and dport == 443:
                if pl < 120:
                    continue
                produce += 1
    return produce if state == "set" else None


def h123(trace):
    """Extract H123 resource counts and HTTP versions for all resource-carrying flows in trace.

    Args:
        trace: Parsed Trace object from sota.parse.parse().

    Returns:
        Tuple (nums, versions) ordered by flow appearance, using labels 'h1', 'h2', 'h3'.
    """
    per_flow = [[] for _ in trace.flows]
    seqs = [[] for _ in trace.flows]
    for i in range(len(trace)):
        f = trace.flow[i]
        per_flow[f].append((bool(trace.out[i]), int(trace.pl[i]), trace.head[i]))
        seqs[f].append(int(trace.seq[i]))
    nums, versions = [], []
    for f, flow in enumerate(trace.flows):
        if _google_account(flow[0]) or _google_account(flow[2]):
            continue
        pk = per_flow[f]
        if flow[4]:  # UDP flow (treat long QUIC flows as h3)
            alpn = "h3" if len(pk) > 20 else ""
        else:
            alpn = judge_httpv(pk, flow)
        if alpn == "http/1.1":
            n = fsm_h1(pk, flow, seqs[f])
        elif alpn == "h2":
            n = fsm_h2(pk, flow)
        elif alpn == "h3":
            n = fsm_h3(pk, flow)
        else:
            n = 0
        if n:  # skip None and 0
            nums.append(n)
            versions.append("h1" if alpn == "http/1.1" else alpn)
    return nums, versions


def h123_matrix(nums, versions, L=50):
    """Build the 3 x L H123 fingerprint matrix truncated to the first L flows.

    Args:
        nums: Sequence of per-flow resource counts.
        versions: Sequence of HTTP version labels parallel to nums.
        L: Maximum number of flows to retain.

    Returns:
        Int32 NumPy array of shape (3, min(L, len(nums))).
    """
    m = np.zeros((3, min(L, len(nums))), dtype=np.int32)
    for i, (n, v) in enumerate(zip(nums[:L], versions[:L])):
        m[{"http/1.1": 0, "h1": 0, "h2": 1, "h3": 2}[v], i] = n
    return m
