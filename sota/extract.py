#!/usr/bin/env python3
"""Parse the captures of the visits once and store the representations of the three attacks.

Usage:
  python3 sota/extract.py deep --pcaps <folder>                      [--template '{file_id}.pcap'] [--jobs N]
  python3 sota/extract.py long --pcaps <folder>                      [--template, default visits.LONG_TEMPLATE]
  python3 sota/extract.py deep --index visits.csv                    (explicit file_id,pcap list)
The output goes to results/sota_cache_<ech|plain>/<campaign>/part_*.pkl (see SOTA_ECH). The extraction can be interrupted and resumed: visits
already in the cache are skipped. Visits whose capture is not found are listed in <cache>/<campaign>/missing.txt.
"""
import argparse
import os
import pickle
import sys
import time
import traceback
from multiprocessing import Pool

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from sota import visits
from sota.parse import parse
from sota.representations import all_representations


def work(chunk):
    """Parse a batch of (file_id, pcap_path) pairs and return extracted representations plus errors.

    Args:
        chunk: List of (file_id, pcap_path) tuples.

    Returns:
        Tuple (representations_dict, error_strings).
    """
    out, errors = {}, []
    for file_id, path in chunk:
        try:
            # Parse pcap and compute all three attack representations in one pass.
            out[file_id] = all_representations(parse(path))
        except Exception as e:  # don't abort the whole batch just because one pcap is truncated/corrupt
            errors.append(f"{file_id} {path}: {e!r} {traceback.format_exc(limit=1).splitlines()[-1]}")
    return out, errors


def main():
    """CLI entry point to extract and cache SOTA visit representations for Deep or Longitudinal."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("campaign", choices=["deep", "long"])
    ap.add_argument("--pcaps", help="folder with the captures (searched recursively)")
    ap.add_argument("--template", help="path of a capture relative to --pcaps (default: {file_id}.pcap for deep, "
                    "visits.LONG_TEMPLATE for long)")
    ap.add_argument("--index", help="CSV with columns file_id,pcap (instead of --pcaps/--template)")
    ap.add_argument("--jobs", type=int, default=int(os.environ.get("SOTA_JOBS", os.cpu_count() or 1)))
    ap.add_argument("--chunk", type=int, default=200, help="visits per cache part")
    a = ap.parse_args()
    if not a.pcaps and not a.index:
        ap.error("give --pcaps or --index")
    a.template = a.template or ("{file_id}.pcap" if a.campaign == "deep" else visits.LONG_TEMPLATE)

    print(f"loading the visits of {a.campaign} from the dataset ...", flush=True)
    if a.campaign == "deep":
        ids = visits.deep_visits().file_id.tolist()
    else:
        ids = [f for _, _, v in visits.long_days() for f in v.file_id]
    out_dir = os.path.join(visits.CACHE, a.campaign)
    os.makedirs(out_dir, exist_ok=True)
    done = visits.cached_ids(a.campaign)
    todo = [f for f in ids if f not in done]
    print(f"{a.campaign}: {len(ids):,} visits, {len(done & set(ids)):,} already extracted, {len(todo):,} to go", flush=True)
    print(f"locating the captures under {a.pcaps or a.index} ...", flush=True)
    found = visits.resolve(todo, a.pcaps, a.template, a.index, search=a.campaign == "deep")
    missing = [f for f in todo if f not in found]
    with open(os.path.join(out_dir, "missing.txt"), "w") as fh:
        fh.write("\n".join(missing) + ("\n" if missing else ""))
    print(f"captures found: {len(found):,}; not found: {len(missing):,} (listed in {out_dir}/missing.txt)", flush=True)
    if missing and a.campaign == "long":
        print(f"  e.g. {missing[0]} -> {os.path.join(a.pcaps or '', a.template.format(**visits._fields(missing[0])))}", flush=True)
    if not found:
        return
    items = [(f, found[f]) for f in todo if f in found]
    chunks = [items[i:i + a.chunk] for i in range(0, len(items), a.chunk)]
    part = len([p for p in os.listdir(out_dir) if p.startswith("part_")])
    t0, n, errors = time.time(), 0, []
    with Pool(a.jobs) as pool:
        for reps, errs in pool.imap_unordered(work, chunks):
            with open(os.path.join(out_dir, f"part_{part:05d}.pkl"), "wb") as fh:
                pickle.dump(reps, fh, protocol=pickle.HIGHEST_PROTOCOL)
            part += 1
            n += len(reps) + len(errs)
            errors += errs
            el = time.time() - t0
            print(f"  {n:,}/{len(items):,} visits | {el / 60:.1f} min elapsed, ~{el / n * (len(items) - n) / 60:.1f} min left",
                  flush=True)
    if errors:
        with open(os.path.join(out_dir, "errors.txt"), "a") as fh:
            fh.write("\n".join(errors) + "\n")
        print(f"{len(errors)} captures could not be parsed (see {out_dir}/errors.txt)")


if __name__ == "__main__":
    main()
