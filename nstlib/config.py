"""Dataset and output paths.

Paths can be overridden with environment variables:
  NST_DATA: dataset directory (defaults to <repo>/data).
  NST_RESULTS: output directory (defaults to <repo>/results).
"""
import os

# resolve repository root relative to this module
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.environ.get("NST_DATA", os.path.join(REPO, "data"))
RESULTS = os.environ.get("NST_RESULTS", os.path.join(REPO, "results"))
FIGURES = os.path.join(RESULTS, "figures")
TABLES = os.path.join(RESULTS, "tables")

# Dataset input and result directories (override with NST_DATA / NST_RESULTS).
DEEP_CONNECTIONS = os.path.join(DATA, "deep", "connections.txt")
DEEP_JA4S = os.path.join(DATA, "deep", "ja4s_nst.txt")
WIDE_CONNECTIONS = os.path.join(DATA, "wide", "connections.txt")
LONG_DIR = os.path.join(DATA, "long")  # one connections_<YYYYMMDD>_d<day>.txt file per day
LONG_EXCLUDED = os.path.join(LONG_DIR, "excluded_sites.txt")  # sites omitted from Longitudinal analyses
DRIFT_VISITS = "drift_visits.txt"  # shared visit list for drift evaluations
LAB_REFERENCE = os.path.join(REPO, "lab", "results", "reference")  # lab matrices for Tables III and IV


def results_path(name):
    """Build a path inside the results directory, creating it if needed.

    Args:
        name: File name or relative subpath inside RESULTS.

    Returns:
        Full path to the output file inside RESULTS.
    """
    # ensure the output directory exists before any script tries to open a file in it
    os.makedirs(RESULTS, exist_ok=True)
    return os.path.join(RESULTS, name)


def require(path, hint):
    """Verify that an expected file or directory exists before running an analysis.

    Args:
        path: File system path that must exist.
        hint: Actionable instructions shown if path is missing.

    Raises:
        FileNotFoundError: If path does not exist on disk.
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"Missing {path}\n  {hint}")


def machine():
    """Collect a short hardware description string for timing logs.

    Returns:
        Human-readable summary with CPU model, core count, and RAM size when available.
    """
    import platform
    cpu = platform.processor() or platform.machine()
    try:
        # Try reading CPU model string on Linux; other platforms fall back cleanly to platform.processor().
        cpu = next(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name"))
    except (OSError, StopIteration):
        pass
    try:
        # convert MemTotal from KiB to GiB
        mem = int(next(l.split()[1] for l in open("/proc/meminfo") if l.startswith("MemTotal"))) / 2**20
        mem = f", {mem:.0f} GB RAM"
    except (OSError, StopIteration):
        mem = ""
    return f"{cpu}, {os.cpu_count()} cores{mem}"
