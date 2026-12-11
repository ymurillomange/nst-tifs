"""Address ranges and lookup helpers for the shared frontends discussed in the paper."""
import ipaddress
from functools import lru_cache

# Published IPv4 CIDR prefixes of Cloudflare (https://www.cloudflare.com/ips-v4/) as of the 2026 crawl campaigns.
CLOUDFLARE_V4 = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 "
    "190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 "
    "104.24.0.0/14 172.64.0.0/13 131.0.72.0/22").split()]


@lru_cache(maxsize=None)
def is_cloudflare(ip):
    """Check whether an IPv4 string falls in Cloudflare's published ranges.

    Args:
        ip: IP address string to test.

    Returns:
        True if ip is a valid IPv4 address inside CLOUDFLARE_V4, False otherwise.
    """
    try:
        x = ipaddress.ip_address(ip)
    except ValueError:
        # Handle malformed or "(null)" destination strings cleanly instead of crashing.
        return False
    return x.version == 4 and any(x in n for n in CLOUDFLARE_V4)


def google_ips(servers):
    """Collect destination IP addresses that serve at least one Google-owned server name.

    Args:
        servers: DataFrame containing dst_ip and entity columns.

    Returns:
        Set of IP address strings belonging to Google services.
    """
    return set(servers[servers.entity == "Google"].dst_ip)
