#!/bin/sh
# v3.5 inline IPS engine: Suricata on NFQUEUE 0 in the gateway's network namespace.
# Verdicts: drop rules drop, everything else is accepted. nfq fail-open: when the queue is full, the kernel
# accepts instead of dropping. The ips-guard sidecar handles the engine stopping or hanging (fail-open).
set -eu
RULEDIR=/var/lib/suricata/rules
mkdir -p "$RULEDIR" /var/log/suricata /var/run/suricata
rm -f /var/run/suricata/suricata-command.socket
cat /rules/ips.rules > "$RULEDIR/nids-ips.rules"
HOME_NET="${SENSOR_HOME_NET:-[172.31.0.0/24]}"
CONF=/etc/suricata/nids-ips.yaml
sed -e "s|^    HOME_NET: \".*\"|    HOME_NET: \"$HOME_NET\"|" \
    -e "s|community-id: false|community-id: true|" \
    -e "/^unix-command:/,/enabled:/ s|enabled: auto|enabled: yes|" \
    -e "s|^default-rule-path: .*|default-rule-path: $RULEDIR|" \
    -e "s|^  - suricata.rules$|  - nids-ips.rules|" \
    /etc/suricata/suricata.yaml > "$CONF"
# nfq section: accept mode (a verdict per packet), fail-open when the queue overflows
sed -i -e "/^nfq:/,/^[a-z]/ { s|^#  mode: accept|  mode: accept|; s|^#  fail-open: yes|  fail-open: yes| }" "$CONF"
grep -q "^  fail-open: yes" "$CONF" || printf 'nfq:\n  mode: accept\n  fail-open: yes\n' >> "$CONF"
for want in "HOME_NET: \"$HOME_NET\"" "  - nids-ips.rules" "fail-open: yes"; do
  grep -qF "$want" "$CONF" || { echo "[ips.sh] FATAL: config generation failed: missing '$want'"; exit 3; }
done
echo "[ips.sh] rules: $(grep -cE '^(alert|drop|pass|reject)' "$RULEDIR/nids-ips.rules"), HOME_NET=$HOME_NET"
exec suricata -c "$CONF" -q "${IPS_QUEUE:-0}" -k none -l /var/log/suricata
