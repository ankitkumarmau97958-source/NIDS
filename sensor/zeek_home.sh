#!/bin/sh
# Home sensor (Zeek): turns each capture file from tools/home_capture.ps1 into JSON protocol logs.
#
# Files are processed oldest first. Zeek writes into a scratch folder; each log is then appended to
# /logs/<name>.log, where Vector (vector-home) ships it. The capture file is deleted afterwards.
set -eu

mkdir -p /logs /pcaps /work
echo "[zeek_home.sh] watching /pcaps"
while true; do
  done_any=0
  for f in $(ls -1tr /pcaps/*.pcap 2>/dev/null); do
    rm -rf /work/run; mkdir -p /work/run
    if (cd /work/run && zeek -C -r "$f" local LogAscii::use_json=T >/work/zeek.out 2>&1); then
      for log in /work/run/*.log; do
        [ -e "$log" ] || continue
        cat "$log" >> "/logs/$(basename "$log")"
      done
    else
      echo "[zeek_home.sh] zeek failed on $(basename "$f"):"; tail -3 /work/zeek.out
    fi
    rm -f "$f"
    done_any=1
  done
  [ "$done_any" = 1 ] || sleep 2
done
