"""Shared code of the dataset builders: output format, NST records of the dissector logs and entities.

Dissector outputs used by the builders
  cnx file (one line per TCP connection, space-separated): field 4 source port, 6 destination IP, 10 time of the
      first packet, 12 time of the last packet, 222 connection id, 316 server name, 320 TLS version, 324 ALPN,
      354 next protocol (fields numbered from 1, as in awk; newer dissector versions write some values in brackets)
  logtls file (one line per TLS message): field 3 connection id, 4 direction (0: server to client), 8 message name,
      9 record length on the wire, 10 record index, 11 cipher suite, 12 handshake length
A connection is kept when ALPN = h2, next protocol = http2_aux and TLS version = 0x304 (TLS 1.3).
"""
import json
import urllib.request
from collections import defaultdict

import tldextract

HEADER = ("#1site_id 2visit 3url 4file_id 5conn_id 6src_port 7dst_ip 8server_name 9cipher_suite 10record_indices "
          "11record_lengths 12nst_lengths 13signature 14base_domain 15entity\n")
ENTITY_MAP_URL = "https://raw.githubusercontent.com/duckduckgo/tracker-radar/main/build-data/generated/entity_map.json"


def strip_brackets(v):
    """Strip surrounding square brackets emitted by newer versions of the dissector.

    Args:
        v: Raw token string from a dissector cnx file.

    Returns:
        Token without outer '[' and ']' if both are present.
    """
    return v[1:-1] if v.startswith("[") and v.endswith("]") else v


def is_h2_tls13(alpn, next_proto, version):
    """Check whether a dissector cnx record represents HTTP/2 over TLS 1.3.

    Args:
        alpn: ALPN protocol field.
        next_proto: Next-protocol field.
        version: Negotiated TLS version hex string.

    Returns:
        True if ALPN is h2, next_proto is http2_aux, and TLS version is 0x304.
    """
    return strip_brackets(alpn) == "h2" and strip_brackets(next_proto) == "http2_aux" and strip_brackets(version) == "0x304"


def read_nst(lines, keep=None):
    """Parse NewSessionTicket records per connection from logtls lines.

    Args:
        lines: Iterable of text lines from a logtls file.
        keep: Optional set of conn_ids to filter to while scanning.

    Returns:
        Nested dict {conn_id: {record_index: {'length', 'cipher', 'nst_lengths'}}}.
    """
    nst = defaultdict(dict)
    for line in lines:
        if line.startswith("#"):
            continue
        p = line.split()
        # keep only new_session_ticket events matching optional connection whitelist
        if len(p) < 12 or p[7] != "new_session_ticket" or (keep is not None and p[2] not in keep):
            continue
        # multiple handshake tickets can sit inside a single TLS record index
        rec = nst[p[2]].setdefault(int(p[9]), {"length": p[8], "cipher": p[10], "nst_lengths": []})
        rec["nst_lengths"].append(p[11])
    return nst


def nst_fields(records):
    """Format the five NST columns for one connection row.

    Args:
        records: Mapping {record_index: record_dict} from read_nst(), or None.

    Returns:
        Tuple (cipher_suite, record_indices, record_lengths, nst_lengths, signature).
    """
    if not records:
        return ("NO_NST",) * 5
    # order ticket records chronologically by record index
    rs = sorted(records.items())
    return (rs[0][1]["cipher"], "_".join(str(k) for k, _ in rs), "_".join(r["length"] for _, r in rs),
            "_".join(h for _, r in rs for h in r["nst_lengths"]), "_".join(f"{k}_{r['length']}" for k, r in rs))


class Entities:
    """Lookup table mapping server names to registered domain and Tracker Radar owner.

    Attributes:
        map: Dictionary mapping lowercase registered domain to organization display name.
    """

    def __init__(self):
        """Download DuckDuckGo Tracker Radar entity_map.json if reachable."""
        self.map = {}
        try:
            with urllib.request.urlopen(ENTITY_MAP_URL, timeout=30) as r:
                for legal, d in json.load(r).items():
                    for dom in d.get("properties", []):
                        self.map[dom.lower()] = d.get("displayName", legal)
            print(f"    entities: {len(self.map):,} domains from Tracker Radar")
        except Exception as e:  # fall back to the registered domain if offline
            print(f"    WARNING: could not download the Tracker Radar entity map ({e})")

    def __call__(self, server_name):
        """Resolve (base_domain, entity) for a server name.

        Args:
            server_name: Connection SNI string.

        Returns:
            Tuple (base_domain, entity_name) with spaces replaced by underscores.
        """
        if not server_name or server_name == "(null)":
            return "(null)", "(null)"
        base = tldextract.extract(server_name).top_domain_under_public_suffix or "(null)"
        if base == "(null)":
            return base, base
        return base, str(self.map.get(base.lower(), base.lower())).replace(" ", "_")


def row(site_id, visit, url, file_id, conn_id, src_port, dst_ip, server_name, records, entities):
    """Format one connection line matching HEADER's 15 space-separated columns.

    Args:
        site_id: Site identifier.
        visit: Visit number.
        url: Crawled URL.
        file_id: Capture identifier.
        conn_id: Dissector connection ID.
        src_port: Client source port.
        dst_ip: Destination IP address.
        server_name: Connection SNI.
        records: Parsed NST records dict for this connection, or None.
        entities: Callable Entities lookup instance.

    Returns:
        Newline-terminated space-separated output line.
    """
    cs, idx, lengths, nst_lengths, sig = nst_fields(records)
    base, entity = entities(server_name)
    return (f"{site_id} {visit} {url} {file_id} {conn_id} {src_port} {dst_ip} {server_name} {cs} {idx} {lengths} "
            f"{nst_lengths} {sig} {base} {entity}\n")
