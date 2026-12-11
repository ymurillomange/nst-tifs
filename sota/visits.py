"""Visits evaluated in the paper, their captures and the cache of per-visit representations.

The state-of-the-art attacks are evaluated on exactly the visits of the NST evaluation: the valid visits of Deep
(nstlib.data.load_deep_bags, same order, hence the same random and ordered splits of Table VI) and the valid visits
of every day of Longitudinal (nstlib.drift.prepare). The capture of a visit is found from its file_id (column 4 of the
datasets):
  - Deep: <PCAP_DIR>/<file_id>.pcap, as written by the crawler (e.g. .../captura/batch001/000000209.pcap);
  - Longitudinal: file_id = s<week>d<day>_<site>_<visit>, located with a template (LONG_TEMPLATE, default below) whose
    fields are {file_id} and the integers {week}, {day}, {site} and {visit} (so {site:07d} pads with zeros). The crawler
    writes semana<week>/datos/<day>/pcap/<site>/captura_<site, 7 digits>_<visit, 4 digits>_<site>.pcap, with the days
    numbered consecutively across weeks (week 0: days 1-7, week 1: 8-14, ...).
When the template path does not exist, the capture is looked up by name ({file_id}.pcap / .pcapng, or the basename of
the template) anywhere under the folder, so batch subfolders need no configuration. An explicit CSV index (columns
file_id,pcap) can be given instead with --index.
"""
import csv
import glob
import os
import pickle
import re

import pandas as pd

from nstlib import config, data, drift

from sota.representations import REP_FORMAT, VERSION

CACHE = os.path.join(config.RESULTS, f"sota_cache_{VERSION}")  # sota_cache_ech (default) or sota_cache_plain
LONG_ID = re.compile(r"s(?:emana)?(?P<week>\d+)d(?P<day>\d+)_(?P<site>\d+)_(?P<visit>\d+)$")
LONG_TEMPLATE = "semana{week}/datos/{day}/pcap/{site}/captura_{site:07d}_{visit:04d}_{site}.pcap"


def deep_visits():
    """Load valid Deep visits in the exact order of load_deep_bags(), annotated with file_id.

    Returns:
        DataFrame with site_id, visit, url, and file_id columns.
    """
    bags = data.load_deep_bags()[["site_id", "visit", "url"]]
    ids = data.load_deep(["site_id", "visit", "file_id"]).drop_duplicates(["site_id", "visit"])
    ids = ids.assign(site_id=ids.site_id.astype(int), visit=ids.visit.astype(int))
    v = bags.merge(ids, on=["site_id", "visit"], how="left")
    assert len(v) == len(bags) and v.file_id.notna().all()
    return v


def long_days():
    """Load Longitudinal daily visit tables without excluded sites or failed visits.

    Returns:
        List of (file_path, pandas.Timestamp, visits_df) tuples.
    """
    out = []
    for f, date in data.long_days():
        c = drift.prepare(data.load_long(f, ["url", "visit", "file_id", "dst_ip", "server_name", "signature"]))
        g = c.groupby(["url", "visit"])
        v = pd.DataFrame({"file_id": g.file_id.first(), "ips": g.dst_ip.apply(" ".join)}).reset_index()
        out.append((f, date, v))
    return out


def _fields(file_id):
    """Extract template formatting fields (week, day, site, visit) from a Longitudinal file_id.

    Args:
        file_id: Visit capture identifier string.

    Returns:
        Dictionary containing file_id and parsed integer fields if matched.
    """
    m = LONG_ID.match(str(file_id))
    return {"file_id": file_id, **({k: int(v) for k, v in m.groupdict().items()} if m else {})}


def resolve(file_ids, root, template="{file_id}.pcap", index=None, search=True):
    """Map visit file_ids to pcap/pcapng paths via CSV index, template path, or filename walk.

    Args:
        file_ids: Iterable of file_id strings to locate.
        root: Root directory containing captures.
        template: Relative path format template inside root.
        index: Optional path to a CSV mapping file_id,pcap explicitly.
        search: If True, recursively scan root by filename for captures missing at template.

    Returns:
        Dictionary {file_id: resolved_pcap_path} for all captures found on disk.
    """
    if index:
        rows = {r["file_id"]: r["pcap"] for r in csv.DictReader(open(index))}
        return {f: rows[f] for f in file_ids if f in rows and os.path.exists(rows[f])}
    found, missing = {}, []
    for k, f in enumerate(file_ids):
        if k and k % 5000 == 0:
            print(f"  located {k:,}/{len(file_ids):,} captures", flush=True)
        try:
            p = os.path.join(root, template.format(**_fields(f)))
        except (KeyError, ValueError):
            p = None
        if p and os.path.exists(p):
            found[f] = p
        else:
            missing.append(f)
    if missing and search:  # Fall back to a recursive filename scan under root when the template path misses.
        print(f"  {len(missing):,} captures not at {template}: searching by name under {root} ...", flush=True)
        by_name = {}
        for dirpath, _, files in os.walk(root, followlinks=True):
            for name in files:
                if name.endswith((".pcap", ".pcapng")):
                    by_name.setdefault(name, os.path.join(dirpath, name))
        for f in missing:
            names = [f"{f}.pcap", f"{f}.pcapng"]
            try:
                names.append(os.path.basename(template.format(**_fields(f))))
            except (KeyError, ValueError):
                pass
            for n in names:
                if n in by_name:
                    found[f] = by_name[n]
                    break
    return found


def load_cache(campaign):
    """Load all cached per-visit representations for a campaign matching REP_FORMAT.

    Args:
        campaign: Campaign subdirectory name ('deep' or 'long').

    Returns:
        Dictionary {file_id: representation_dict}.
    """
    reps = {}
    for part in sorted(glob.glob(os.path.join(CACHE, campaign, "part_*.pkl"))):
        with open(part, "rb") as fh:
            reps.update((k, r) for k, r in pickle.load(fh).items() if r.get("format") == REP_FORMAT)
    return reps


def cached_ids(campaign):
    """Return the set of file_ids already extracted under the current REP_FORMAT.

    Args:
        campaign: Campaign subdirectory name ('deep' or 'long').

    Returns:
        Set of file_id strings already cached.
    """
    ids = set()
    for part in glob.glob(os.path.join(CACHE, campaign, "part_*.pkl")):
        with open(part, "rb") as fh:
            ids.update(k for k, r in pickle.load(fh).items() if r.get("format") == REP_FORMAT)
    return ids
