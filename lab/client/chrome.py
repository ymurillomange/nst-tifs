"""Chrome client for lab measurements: two visits per configuration and NST signature extraction."""
import glob
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)


def as_list(x):
    """Normalize tshark JSON fields that collapse singletons into scalars instead of 1-element lists.

    Args:
        x: Value parsed from tshark JSON (list, scalar, or None).

    Returns:
        List containing the element(s), or an empty list if x is None.
    """
    return x if isinstance(x, list) else ([] if x is None else [x])


def spki_list(certdir):
    """Compute base64-encoded SHA-256 SPKI hashes of lab certificates for Chrome pinning flags.

    Args:
        certdir: Directory containing PEM *.crt files.

    Returns:
        Comma-separated string of base64 SPKI hashes.
    """
    hashes = []
    # compute one SPKI digest per certificate using openssl CLI
    for c in sorted(glob.glob(os.path.join(certdir, "*.crt"))):
        hashes.append(subprocess.run(f"openssl x509 -in {c} -pubkey -noout | openssl pkey -pubin -outform der | "
                                     "openssl dgst -sha256 -binary | base64", shell=True, capture_output=True,
                                     text=True).stdout.strip())
    return ",".join(hashes)


def default_chrome():
    """Locate the Chrome executable from CHROME env var or system PATH.

    Returns:
        Filesystem path to Chrome, or empty string if Selenium should auto-detect it.
    """
    if os.environ.get("CHROME"):
        return os.environ["CHROME"]
    for candidate in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        path = shutil.which(candidate)
        if path:
            return path
    return ""


SPKI = spki_list(os.path.join(LAB, "servers", "certs"))


def visit(chrome, url, server_name, keylog, timeout):
    """Run two visits to url in one Chrome instance via Selenium: full handshake then resumed handshake.

    Args:
        chrome: Path to Chrome executable (or empty string to let Selenium locate it).
        url: HTTPS URL to load.
        server_name: Hostname used for TLS SNI / DNS resolution.
        keylog: Output path for SSLKEYLOGFILE.
        timeout: Subprocess timeout in seconds.
    """
    cmd = [
        sys.executable, os.path.join(HERE, "go_to_url.py"),
        "--url", url,
        "--http", "h2",
        "--tls", "1.3",
        "--sslkeyfile", keylog,
        "--sni", server_name,
        "--spki-list", SPKI,
        "--visits", "2",
        "--flush-sockets",
        "--wait-between", "1.5",
        "--timeout", "6",
    ]
    if chrome:
        cmd.extend(["--chrome-binary", chrome])
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)
    except subprocess.TimeoutExpired:
        # ignore timeout since captured packets up to that point are still usable
        pass


def parse(pcap, keylog, port):
    """Extract NST signature ('-' if none), cipher suite, key exchange group, and resumption flag per stream.

    Args:
        pcap: Path to loopback tcpdump pcap file.
        keylog: Path to Chrome SSLKEYLOGFILE, or None for a pcapng that embeds its TLS secrets.
        port: Server TCP source port to filter on.

    Returns:
        List of per-stream summary dictionaries ordered by TCP stream ID.
    """
    # decrypt loopback TLS traffic with tshark and dump JSON layers
    keys = ["-o", f"tls.keylog_file:{keylog}"] if keylog else []
    out = subprocess.run(["tshark", "-r", pcap, *keys, "-Y", f"tcp.srcport=={port} && tls",
                          "-T", "json", "--no-duplicate-keys", "-J", "tls tcp"], capture_output=True, text=True).stdout
    streams = {}
    for pkt in json.loads(out or "[]"):
        layers = pkt["_source"]["layers"]
        st = int(as_list(layers["tcp"])[0]["tcp.stream"])
        s = streams.setdefault(st, dict(records=[], cipher=None, group=None))
        for tls in as_list(layers.get("tls")):
            for r in as_list(tls.get("tls.record")):
                types = []
                for h in as_list(r.get("tls.handshake")):
                    t = h.get("tls.handshake.type")
                    if t is None:
                        continue
                    types.append(int(t))
                    if t == "2":  # ServerHello
                        s["cipher"] = h.get("tls.handshake.ciphersuite")
                        m = re.search(r'"tls.handshake.extensions_key_share_group": "(\d+)"', json.dumps(h))
                        s["group"] = ({"29": "X25519", "4588": "X25519MLKEM768", "23": "P-256"}.get(m.group(1), m.group(1))
                                      if m else None)
                # tshark reports TLS payload length without the 5-byte record header
                s["records"].append(dict(len=int(r["tls.record.length"]) + 5, hs=types))
    res = []
    for st, s in sorted(streams.items()):
        recs = s["records"]
        if not any(2 in r["hs"] for r in recs):  # skip failed connections without ServerHello
            continue
        # Handshake type 4 = NewSessionTicket, type 11 = Certificate (absent on resumed sessions).
        sig = "_".join(f"{i + 1}_{r['len']}" for i, r in enumerate(recs) if 4 in r["hs"])
        res.append(dict(stream=st, signature=sig or "-", tickets=sum(r["hs"].count(4) for r in recs), cipher=s["cipher"],
                        group=s["group"], resumed=not any(11 in r["hs"] for r in recs), n_records=len(recs)))
    return res


def summarize(conns):
    """Reduce the per-stream output of parse() to the cells of the lab matrices.

    Args:
        conns: List returned by parse().

    Returns:
        Dictionary with sorted unique full/resumed signatures, cipher suite, key-share group, and connection count.
    """
    return dict(full=sorted({c["signature"] for c in conns if not c["resumed"]}),
                resumed=sorted({c["signature"] for c in conns if c["resumed"]}),
                cipher=conns[0]["cipher"] if conns else None, group=conns[0]["group"] if conns else None,
                n_conns=len(conns))


def save_capture(pcap, keylog, dest):
    """Store a capture as pcapng with its TLS key log embedded, so tshark and Wireshark decrypt it on their own.

    Args:
        pcap: Path to the tcpdump capture.
        keylog: Path to the SSLKEYLOGFILE written during the capture.
        dest: Output .pcapng path (parent folders are created).
    """
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    subprocess.run(["editcap", "--inject-secrets", f"tls,{keylog}", pcap, dest], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _main():
    """Minimal CLI helper to compute SPKI pins for a certificate directory."""
    if len(sys.argv) == 3 and sys.argv[1] == "--spki-dir":
        print(spki_list(sys.argv[2]))


if __name__ == "__main__":
    _main()
