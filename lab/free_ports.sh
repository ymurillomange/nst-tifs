#!/bin/bash
# Kill any leftover processes still listening on lab ports (86xx-88xx and 9001-9003).
# Useful when s2nd --parallelize children or background servers survive an interrupted run.
ss -ltnpH 2>/dev/null \
  | awk '{n=split($4,a,":"); p=a[n]+0; if ((p>=8600 && p<8900) || (p>=9001 && p<=9003)) print $0}' \
  | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u | xargs -r kill 2>/dev/null
sleep 1
exit 0
