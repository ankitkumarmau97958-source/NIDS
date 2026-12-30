#!/bin/sh
# Home sensor (Suricata): analyses the capture files that tools/home_capture.ps1 drops into /pcaps.
#
# Docker Desktop cannot sniff the Windows host's Wi-Fi/Ethernet, so the host captures with Npcap
# (dumpcap, 30 s files) and moves every finished file here. Suricata watches the folder
# (--pcap-file-continuous), keeps flow state across files, and deletes each file when done.
# Packet timestamps are kept, so alerts carry the real time of the traffic.
set -eu

ETDIR=/var/lib/suricata/rules           # ET Open, downloaded by sensor-live (read-only here)
RULEDIR=/etc/suricata/rules-home         # this sensor's own combined file (never shared mid-write)
mkdir -p /var/log/suricata /pcaps "$RULEDIR"

# Wait for ET Open and until its file stops changing (sensor-live may be updating it right now).
echo "[home.sh] waiting for the ET Open ruleset from sensor-live"
i=0; last=-1
while :; do
  size=$(stat -c %s "$ETDIR/suricata.rules" 2>/dev/null || echo 0)
  [ "$size" -gt 0 ] && [ "$size" = "$last" ] && break
  last=$size; i=$((i + 1))
  [ "$i" -gt 120 ] && { echo "[home.sh] no ET Open ruleset after 10 min: local rules only"; break; }
  sleep 5
done
: > "$RULEDIR/nids-all.rules"
[ -s "$ETDIR/suricata.rules" ] && cat "$ETDIR/suricata.rules" >> "$RULEDIR/nids-all.rules"
cat /rules/local.rules >> "$RULEDIR/nids-all.rules"
# custom rules from the console: only a bundle signed by the pinned fleet key (as on the lab sensors)
if [ -s /custom/custom.rules ]; then
  if python3 /opt/nids/rulesig.py verify /custom/custom.rules /custom/custom.rules.sig /trust/rules-ed25519.pub; then
    cat /custom/custom.rules >> "$RULEDIR/nids-all.rules"
  else
    echo "[home.sh] custom rules NOT loaded: signature check failed"
  fi
fi
echo "[home.sh] rules: $(grep -cE '^(alert|drop|pass|reject)' "$RULEDIR/nids-all.rules")"

HOME_NET="${SENSOR_HOME_NET:-[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]}"
echo "[home.sh] HOME_NET=$HOME_NET"
CONF=/etc/suricata/nids-home.yaml
sed -e "s|^    HOME_NET: \".*\"|    HOME_NET: \"$HOME_NET\"|" \
    -e "s|community-id: false|community-id: true|" \
    -e "s|^default-rule-path: .*|default-rule-path: $RULEDIR|" \
    -e "s|^  - suricata.rules$|  - nids-all.rules|" \
    /etc/suricata/suricata.yaml > "$CONF"
for want in "HOME_NET: \"$HOME_NET\"" "community-id: true" "  - nids-all.rules"; do
  grep -qF "$want" "$CONF" || { echo "[home.sh] FATAL: config generation failed: missing '$want'"; exit 3; }
done

# Wi-Fi and loopback captures often have offloaded (wrong) checksums: do not drop those packets.
exec suricata -c "$CONF" -r /pcaps --pcap-file-continuous --pcap-file-delete -k none \
  -l /var/log/suricata
