#!/usr/bin/env bash
# Download the processed tables of the paper from Zenodo and unpack them into data/.
#
#   ./get_data.sh              download processed_data.tar.zst (71 MB, 1.4 GB unpacked) and unpack it
#   ./get_data.sh file.tar.zst unpack a copy downloaded by hand
#
# Needs curl (or wget), zstd and tar. data/README.txt and data/lab/ of the repository are kept.
set -euo pipefail
cd "$(dirname "$0")"

ZENODO_RECORD="25102003"   # Zenodo record id, as in https://zenodo.org/records/<id>
FILE=processed_data.tar.zst
SHA256=cd222ec3b6aa52345257bf2a6b4f0e2a77c90ab6b9383e688915f45ee6e66e72

if [ $# -gt 0 ]; then
    ARCHIVE=$1
else
    [ "$ZENODO_RECORD" != "XXXXXXX" ] || { echo "The Zenodo record id is not set in $0" >&2; exit 1; }
    ARCHIVE=$FILE
    URL="https://zenodo.org/records/$ZENODO_RECORD/files/$FILE?download=1"
    echo "downloading $URL"
    if command -v curl >/dev/null; then curl -fL -o "$ARCHIVE" "$URL"; else wget -O "$ARCHIVE" "$URL"; fi
fi

if ! echo "$SHA256  $ARCHIVE" | sha256sum -c --status -; then
    if head -c 1024 "$ARCHIVE" | grep -qiE '<!doctype|<html'; then
        echo "Zenodo returned a web page instead of $FILE: the files of the record are not public yet." >&2
        echo "Download it by hand (e.g. with the access link you were given) and run: $0 /path/to/$FILE" >&2
    else
        echo "$ARCHIVE does not match the expected SHA-256: the download is incomplete or corrupted." >&2
    fi
    [ $# -gt 0 ] || rm -f "$ARCHIVE"
    exit 1
fi
echo "$ARCHIVE: checksum OK"
# the archive holds processed_data/<files>: drop that folder, and its README and checksums, which describe the record
zstd -dc "$ARCHIVE" | tar -xf - -C data --strip-components=1 \
    --exclude=processed_data/README.txt --exclude=processed_data/SHA256SUMS
echo "tables unpacked into data/"
[ $# -gt 0 ] || rm -f "$ARCHIVE"
