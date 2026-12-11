#!/usr/bin/env python3
"""Build the daily files of the Longitudinal campaign, data/long/connections_<YYYYMMDD>_d<day>.txt.

Input layout (LONG_DIR), with days numbered consecutively across weeks (week0: 1-7, week1: 8-14, ...):
  <week>/<day>/cnxs/<site>/cnx_<visit>.txt_tcp_     cnx file of each visit
  <week>/<day>/logtls/<site>/logtls_<visit>.txt     logtls file of each visit
  <week>/datos/<day>/har/<site>/<visit>_loaded      HAR of each visit; the page title (log.pages[0].title) is the URL
The date of a day is the UTC date of its first packet. Incomplete days are built with the visits they have.
Usage: LONG_DIR=/path/to/days OUT_DIR=data/long python3 build/build_long.py
"""
import glob
import os
import re
import sys
from datetime import datetime, timezone
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import HEADER, Entities, is_h2_tls13, read_nst, row, strip_brackets

LONG_DIR = os.environ["LONG_DIR"]
OUT_DIR = os.environ.get("OUT_DIR", "data/long")
TITLE = re.compile(r'"title"\s*:\s*"([^"]*)"')
entities = Entities()


def site_url(week, day, site):
    """Recover the crawled URL for a site from the first available HAR title.

    Args:
        week: Week directory name (for example 'semana0').
        day: Integer crawl day number.
        site: Integer site directory ID.

    Returns:
        Page URL/title string, or fallback 'site<id>' if no HAR title is found.
    """
    hars = glob.glob(os.path.join(LONG_DIR, week, "datos", str(day), "har", str(site), "*_loaded"))
    for h in sorted(hars, key=lambda x: int(re.match(r"(\d+)", os.path.basename(x)).group(1))):
        with open(h, errors="replace") as f:
            m = TITLE.search(f.read(8192))
        if m and m.group(1):
            return m.group(1)
    return f"site{site}"


def week_number(week):
    """Extract numeric week index from a folder name like 'semana0'.

    Args:
        week: Week folder name ending in digits.

    Returns:
        Integer week index.
    """
    return int(re.search(r"(\d+)$", week).group(1))


def build_day(task):
    """Process one (week, day) directory of Longitudinal and write its daily connections file.

    Args:
        task: Tuple (week_folder_name, day_int).

    Returns:
        Tuple (day, date_str_or_None, visit_count, unique_site_count).
    """
    week, day = task
    base = os.path.join(LONG_DIR, week, str(day))
    rows, t0s, urls, visits = [], [], {}, 0
    # scan every visit capture in this day directory
    for cnx in sorted(glob.glob(os.path.join(base, "cnxs", "*", "cnx_*.txt_tcp_"))):
        site = int(os.path.basename(os.path.dirname(cnx)))
        visit = int(re.search(r"cnx_(\d+)\.txt_tcp_$", cnx).group(1))
        visits += 1
        conns = []
        for line in open(cnx):
            c = line.split()
            if len(c) < 354:
                continue
            # Grab the first-packet epoch timestamp to assign this daily crawl to its UTC calendar date.
            try:
                t0s.append(float(c[9]))
            except ValueError:
                pass
            # indices 323/353/319 correspond to 1-based awk fields 324 (ALPN), 354 (next_proto), 320 (TLS version)
            if is_h2_tls13(c[323], c[353], c[319]):
                conns.append((c[221], c[3], c[5], strip_brackets(c[315])))
        if not conns:
            continue
        lt = os.path.join(base, "logtls", str(site), f"logtls_{visit}.txt")
        nst = read_nst(open(lt)) if os.path.exists(lt) else {}
        url = urls.setdefault(site, site_url(week, day, site))
        # build output rows with synthetic file_id encoding week, day, site, and visit
        for conn, sport, dst, name in conns:
            rows.append(row(site, visit, url, f"s{week_number(week)}d{day}_{site}_{visit}", conn, sport, dst, name, nst.get(conn), entities))
    if not t0s:
        return day, None, visits, len(urls)
    date = datetime.fromtimestamp(min(t0s), tz=timezone.utc).strftime("%Y%m%d")
    with open(os.path.join(OUT_DIR, f"connections_{date}_d{day}.txt"), "w") as out:
        out.write(HEADER)
        out.writelines(rows)
    return day, date, visits, len(urls)


if __name__ == "__main__":
    os.makedirs(OUT_DIR, exist_ok=True)
    # enumerate all (week, day) pairs sorted chronologically by day number
    tasks = sorted(((w, int(d)) for w in os.listdir(LONG_DIR) if os.path.isdir(os.path.join(LONG_DIR, w))
                    for d in os.listdir(os.path.join(LONG_DIR, w)) if d.isdigit()), key=lambda t: t[1])
    with Pool(int(os.environ.get("PROCESSES", 8))) as pool:
        for day, date, visits, sites in pool.map(build_day, tasks):
            print(f"day {day:2d}: {date} | {sites} sites, {visits} visits")
