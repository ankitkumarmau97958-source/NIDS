#!/bin/sh
# v0.5 Zeek: JSON protocol logs from the live interface into /logs.
set -eu
cd /logs
exec zeek -C -i "${SENSOR_IFACE:-eth0}" local \
  LogAscii::use_json=T \
  Log::default_rotation_interval=0secs
