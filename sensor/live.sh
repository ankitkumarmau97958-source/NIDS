#!/bin/sh
# Live sensor: Suricata on AF_PACKET with ET Open + local + custom rules.
set -eu

IFACE="${SENSOR_IFACE:-eth0}"
RULEDIR=/var/lib/suricata/rules
mkdir -p "$RULEDIR" /var/log/suricata /var/run/suricata /custom
rm -f /var/run/suricata/suricata-command.socket   # stale socket on the shared volume (v1.5 agent sidecar)

if [ "${ET_OPEN:-1}" = "1" ]; then
  if [ ! -s "$RULEDIR/suricata.rules" ] || [ -n "$(find "$RULEDIR/suricata.rules" -mmin +1440 2>/dev/null)" ]; then
    echo "[live.sh] updating ET Open ruleset"
    suricata-update --no-test --no-reload -q || echo "[live.sh] WARN: suricata-update failed, using cached rules if any"
  fi
fi

# Combined ruleset: ET Open (if present) + local rules + custom (uploaded) rules.
: > "$RULEDIR/nids-all.rules"
[ -s "$RULEDIR/suricata.rules" ] && cat "$RULEDIR/suricata.rules" >> "$RULEDIR/nids-all.rules"
cat /rules/local.rules >> "$RULEDIR/nids-all.rules"
# v4.3: custom rules only if they are a bundle signed by the pinned fleet key (nids_core/rulesig.py)
if [ -s /custom/custom.rules ]; then
  if python3 /opt/nids/rulesig.py verify /custom/custom.rules /custom/custom.rules.sig "${NIDS_RULES_PUBKEY:-/trust/rules-ed25519.pub}"; then
    cat /custom/custom.rules >> "$RULEDIR/nids-all.rules"
  else
    echo "[live.sh] custom rules NOT loaded: signature check failed"
  fi
fi
echo "[live.sh] rules in combined file: $(grep -cE '^(alert|drop|pass|reject)' "$RULEDIR/nids-all.rules")"

# HOME_NET must list only the protected networks; everything else is EXTERNAL_NET.
# ET Open rules are written $EXTERNAL_NET -> $HOME_NET, so a too-wide HOME_NET silences them.
HOME_NET="${SENSOR_HOME_NET:-[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]}"
echo "[live.sh] HOME_NET=$HOME_NET"

# Generate the sensor config as a real file. A live rule reload re-reads the YAML from disk and
# drops command-line --set overrides, so every setting the sensor depends on must live in the file.
# Rules come from rule-files (not -S): Suricata refuses live reload when -S is used.
CONF=/etc/suricata/nids.yaml
sed -e "s|^    HOME_NET: \".*\"|    HOME_NET: \"$HOME_NET\"|" \
    -e "s|community-id: false|community-id: true|" \
    -e "/^unix-command:/,/enabled:/ s|enabled: auto|enabled: yes|" \
    -e "s|^default-rule-path: .*|default-rule-path: $RULEDIR|" \
    -e "s|^  - suricata.rules$|  - nids-all.rules|" \
    /etc/suricata/suricata.yaml > "$CONF"
for want in "HOME_NET: \"$HOME_NET\"" "community-id: true" "  - nids-all.rules" "default-rule-path: $RULEDIR"; do
  grep -qF "$want" "$CONF" || { echo "[live.sh] FATAL: config generation failed: missing '$want'"; exit 3; }
done
awk '/^unix-command:/{f=1} f&&/enabled:/{print; exit}' "$CONF" | grep -q "enabled: yes" \
  || { echo "[live.sh] FATAL: unix-command not enabled"; exit 3; }
echo "[live.sh] config $CONF generated"

# custom-rule validation + hot reload agent (talks to Suricata over the unix socket)
SURICATA_CONF="$CONF" python3 /sensor/rule_sync.py &

exec suricata -c "$CONF" --af-packet="$IFACE" -k none -l /var/log/suricata
