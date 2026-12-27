#!/bin/sh
# Run Suricata offline over every PCAP in /pcaps, one output folder per PCAP.
set -eu

RULES=/rules/local.rules
OUT=/output

suricata -V
suricata -T -S "$RULES" -k none -l /tmp >/dev/null 2>&1 || {
  echo "RULE VALIDATION FAILED"; suricata -T -S "$RULES" -k none -l /tmp; exit 2; }
echo "rules OK: $RULES"

status=0
for pcap in /pcaps/*.pcap; do
  name=$(basename "$pcap" .pcap)
  dir="$OUT/$name"
  rm -rf "$dir"; mkdir -p "$dir"
  if suricata -r "$pcap" -S "$RULES" -k none -l "$dir" --runmode single >"$dir/suricata.stdout" 2>&1; then
    echo "processed $name"
  else
    echo "FAILED $name (see $dir/suricata.stdout)"; status=1
  fi
done
exit $status
