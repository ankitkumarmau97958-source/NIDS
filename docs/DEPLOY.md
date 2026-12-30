# Deploying the NIDS on this machine

The deployment runs the full lab **and** a third sensor, `sensor-home`, that watches this computer's real
network traffic. Unlike `tools/lab.py up`, which wipes data on every start, the deployment keeps all data
between restarts.

## One-time setup

| Step | Who | What |
|---|---|---|
| 1 | you | Install **Wireshark** from https://www.wireshark.org/download.html. In the installer, keep **Npcap** ticked. On the Npcap screen, leave "Restrict Npcap driver's access to Administrators only" **unticked**. |
| 2 | you | Docker Desktop > Settings > General > tick **Start Docker Desktop when you sign in**. The Npcap installer may restart Windows, and without this setting Docker stays off after a restart. |
| 3 | you | `.venv/Scripts/python tools/deploy.py autostart` starts the NIDS each time you sign in to Windows. Optional. |

## Daily use

```bash
.venv/Scripts/python tools/deploy.py start     # start or resume (data kept)
.venv/Scripts/python tools/deploy.py status    # containers + home sensor numbers
.venv/Scripts/python tools/deploy.py stop      # stop everything (data kept)
```

Console: http://127.0.0.1:18080. Alerts from your real network show sensor **sensor-home**. The lab's
own sensors are `sensor-lab-01` and `sensor-lab-02`.

> **Important:** do not run `tools/lab.py up` or the release gate against the deployment. Both start a
> fresh lab and **delete stored alerts, cases and events**.

## How the home sensor works

```
Wi-Fi / Ethernet --Npcap--> dumpcap (tools/home_capture.ps1, 30 s files)
     data/home-pcaps/incoming --> suricata/ --> sensor-home (Suricata, ET Open + local rules)
                              \-> zeek/     --> zeek-home   (Zeek JSON logs)
                                                  \--> vector-home --> Redpanda --> the normal pipeline
```

- Docker Desktop runs containers inside a Linux VM, which cannot sniff the Windows network adapters.
  So Windows captures the packets and the containers analyse the files.
- Detections appear **about 30-60 seconds after the traffic**, which is the length of one capture file.
  Alert times are the real packet times.
- Each file is deleted once both engines have read it. If the NIDS is stopped, at most 240 files
  (2 hours) wait per engine, and older ones are dropped, so the disk never fills.
- The capture follows the adapter with the default route, so it switches when you change from Wi-Fi
  to Ethernet. To pick one yourself, use `-Interface "Wi-Fi"` in `tools/home_capture.ps1`.

## What it can and cannot see

- On Wi-Fi, a laptop sees **only its own traffic**: other devices' packets are not delivered to it. To
  watch a whole home network, run the sensor on a machine connected to a switch **mirror (SPAN) port**,
  or on the router itself.
- Most web traffic is HTTPS. The NIDS sees who you talk to (IPs, DNS, TLS server names, certificates)
  but not page contents.
- **Monitor only networks you own or are allowed to monitor.**

## Expect some false positives

The ML and anomaly models were trained on lab traffic, so normal home use (updates, streaming, video
calls) can raise low-severity alerts at first. Mark them as false positives in the console: your labels
are added to the training data, and you can add suppression rules for recurring noise.

## Security notes

- Every port is bound to `127.0.0.1`, so nothing is reachable from other devices on your network.
- The passwords are lab defaults, so change at least the console admin password. Vault and Keycloak run
  in development mode, which is fine for a personal laptop and not acceptable for a shared server.

## Troubleshooting

| Symptom | Check |
|---|---|
| `status` shows 0 home Zeek records | Is Wireshark/Npcap installed? Look at `data/home-pcaps/capture.log` and `dumpcap.err`. |
| Files pile up in `data/home-pcaps/suricata` | `docker compose -p nids logs sensor-home` |
| Nothing after sign-in | `data/home-pcaps/autostart.log`; is Docker Desktop set to start at sign-in? |
| Laptop slept | Docker pauses; run `deploy.py start` again (data kept). |
