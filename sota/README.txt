Website fingerprinting baselines (Table VI and Fig. 11)
=======================================================

Our reimplementation of three website fingerprinting attacks, run on the
same captures, visits and train/test splits as the NST classifiers.

CUMUL (Panchenko et al., NDSS 2016)
  104 features (packet and byte counts in each direction plus 100 points of
  the cumulative size trace) and an RBF SVM, features scaled to [-1, 1].
  It uses IP packet sizes by default, or TLS record sizes with
  CUMUL_LAYER=tls, and removes per-site outliers in incoming bytes
  (CUMUL_IQR=1). C and gamma are chosen with 10-fold cross-validation over
  C in {2^11, 2^13, 2^15, 2^17} and gamma in {2^-3, 2^-1, 2^1, 2^3}. To keep
  that search affordable it runs on 100 random sites (CUMUL_GRID_SITES), and
  the final SVM is trained on the whole training set.

FineWP (Shen et al., IEEE TIFS 2021)
  Algorithm 1 of the paper on the packet lengths of the web flows: the
  cumulative downlink series, the K largest uplink blocks in packets 20-100,
  and the statistical features with Gini importance above 0.04. Everything is
  fitted on the training split only. A 100-tree forest with ~1,600 classes
  does not fit in memory, so forest.py trains the trees one at a time
  (FINEWP_TREES changes the number of trees).

Holmes & Watson (Cheng et al., WWW 2025)
  The HOLMES state machines and the WATSON 1-NN (0.5 Wasserstein + 0.5 LCSS),
  written on top of parse.py with numba for the LCSS. We kept the way the
  reference code handles h1 entries (they only enter the LCSS; set
  H1_IN_WASSERSTEIN=True in watson.py to follow Eq. 1 of their paper). All
  training visits are used as references (WATSON_REFS=n keeps n per site).


Running
-------

Install dpkt and numba on top of the root requirements, then:

  PCAP_DIR=/path/to/deep/pcaps ./sota/run_sota.sh          Table VI (Deep)
  LONG_PCAP_DIR=/path/to/days ./sota/run_sota.sh long      Fig. 11 (Longitudinal)

run_sota.sh does three things:
  1. extract.py computes the features of each visit once and caches them in
     results/sota_cache_ech/ (it can resume; about 0.1 s per visit and core)
  2. run_closed_world.py (Deep) and run_drift.py (Longitudinal) write
     results/sota_closed_world.csv and results/sota_drift.csv
  3. it reruns analysis/sec08_table_vi.py and analysis/sec08_drift.py

SOTA_JOBS sets the number of workers (default: all cores) and ATTACKS or
--attacks picks a subset of attacks. For the times in Table VI run
run_closed_world.py with SOTA_JOBS=1, like our random forest.


How visits are matched to captures
----------------------------------

Visits in data/ point to their pcap through file_id (column 4). For Deep,
extract.py looks for <PCAP_DIR>/<file_id>.pcap, also in subfolders. For
Longitudinal the default path is
semana<week>/datos/<day>/pcap/<site>/captura_<site:07d>_<visit:04d>_<site>.pcap;
change it with LONG_TEMPLATE or give a CSV with file_id,pcap rows through
--index. Missing pcaps are reported and skipped.

The splits are the same as in sec08_closed_world.py (seed 42 stratified
80/20, and visits 1-80 vs 81-100) and sec08_drift.py (train on day 1, same
excluded sites). run_drift.py writes the list of visits it used to
results/drift_visits.txt, and sec08_drift.py uses that list so all the
curves of Fig. 11 are computed on the same visits.


ECH emulation
-------------

Our captures are plain TLS 1.3, so the ClientHello size gives away the
length of the SNI. With SOTA_ECH=1 (the default) the client handshake records
and their packets are removed before computing CUMUL and FineWP. Neither the
NST signatures nor Holmes & Watson look at client handshakes. SOTA_ECH=0
keeps them and caches to results/sota_cache_plain/.

All TCP and UDP flows on ports 80 and 443 are kept, including Chrome
background traffic, since it cannot be told apart without the SNI. parse.py
reassembles the TCP streams with dpkt so that record sizes match tshark's
tls.record.length.


Checks against other tools
--------------------------

The scripts in validate/ compare our stream reassembly with tshark and our
Holmes & Watson with the published H123-Website-Fingerprinting code:

  python3 sota/validate/records_vs_tshark.py <pcap> [...]
  python3 sota/validate/holmes_vs_official.py hw/HOLMES hw/HOLMES/HOLMES_unit_test/*.pcap hw/HOLMES/FSM_unit_test/*.pcapng
  python3 sota/validate/watson_vs_official.py hw/WATSON hw/DATASET/H123

(hw is a clone of H123-Website-Fingerprinting; it needs scapy and transitions.)


Files
-----

  parse.py               pcap/pcapng reader, web flows and TLS records
  representations.py     CUMUL, FineWP and H123 features
  holmes.py, watson.py   HOLMES state machines and WATSON 1-NN
  attacks.py, forest.py  fit/predict wrappers and the tree-by-tree forest
  visits.py, extract.py  matching visits to pcaps, feature cache
  run_closed_world.py, run_drift.py, run_sota.sh   entry points
  validate/              comparisons with tshark and the reference code
