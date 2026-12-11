Datasets
========

The scripts read the processed connection tables of the three crawls from
here, or from the folder in NST_DATA. They are not in the repository but on
Zenodo (https://doi.org/10.5281/zenodo.25102003), in processed_data.tar.zst,
together with a sample of the raw Deep captures. To download and unpack them:

  ./get_data.sh

or, with a copy downloaded by hand:

  ./get_data.sh /path/to/processed_data.tar.zst

After that this folder holds:

  deep/connections.txt                     Deep: connections of every visit
  deep/ja4s_nst.txt                        Deep: JA4S and JA4S_NST of each connection
  deep/captures.txt                        Deep: index of all the captures of the crawl
  deep/lut.txt                             Deep: LUT of NST signatures (built by build/build_lut.py)
  wide/connections.txt                     Wide: connections of every visit
  long/connections_<YYYYMMDD>_d<day>.txt   Longitudinal: one file per crawl day
  long/excluded_sites.txt                  Longitudinal sites left out of every analysis
  sites/tranco_urls.txt                    Tranco list used for Deep and Wide
  lab/                                     lab captures and signatures (already in the repository)

The README.txt inside processed_data.tar.zst describes every column. The
first time a table is read, the code saves a .pkl copy next to it, so later
runs load in a few seconds.


Lab captures (lab/)
-------------------

One pcapng per lab configuration, made by lab/run_lab.sh: two Chrome visits
(full handshake, then resumed) to one server on loopback. The TLS secrets are
embedded in each file, so Wireshark or tshark decrypt it without a key log.
They contain only lab traffic and lab keys.

  lab/pcaps/direct/       Table III, <library>_<server>_<mode>_p<port>.pcapng
  lab/pcaps/proxy/        Table IV, <edge>_<tenant>_p<port>.pcapng
  lab/pcaps/sni/          server-name test (direct/measure_sni.py), stateless
                          mode, x.local (7 chars) and a 48-char name
  lab/pcaps/SHA256SUMS    checksums
  lab/*_matrix.txt        signatures measured during the same run
  lab/pcap_signatures.txt signatures read back from the pcaps (they match)
  lab/versions.txt        software versions of the run

Run of 4 December 2026, Ubuntu 24.04, Google Chrome for Testing
146.0.7680.165 and Selenium 4.36, libraries at the commits pinned in
lab/setup/build_libraries.sh. Against lab/results/reference/ (the run behind
Tables III and IV), 65 of 72 cells are identical and 7 differ. The
differences are the OpenSSL cells that already moved between repetitions
(see repeated_unstable_cells.txt) and the 0-RTT cells, where Chrome sometimes
sends early data and sometimes does not, so the resumed NST record moves from
index 5 to 6 or an extra connection without tickets shows up.

To print the signature of every capture:

  python3 lab/parse_pcaps.py data/lab/pcaps
