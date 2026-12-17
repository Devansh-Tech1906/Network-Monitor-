# Network Monitor (v0.6)

A real-time network security monitoring and incident detection system built in Python using Scapy, SQLite, and a built-in HTTP web dashboard.

## Features

- **Live Packet Capture & Parsing**: Captures network traffic via Scapy ([capture/sniffer.py](capture/sniffer.py)) and parses packet metadata ([parser/packet_parser.py](parser/packet_parser.py)).
- **Threat & Anomaly Detection** ([detection/engine.py](detection/engine.py)):
  - Port scan detection (`PortScanDetector`)
  - ARP anomaly monitoring (`ARPMonitor`)
  - DNS monitoring & domain intelligence/scoring (`DNSMonitor`, `domain_intelligence.py`, `domain_scoring.py`)
  - Network sweep detection (`NetworkSweepDetector`)
  - SYN flood detection (`SYNFloodDetector`)
- **Correlation & Incident Lifecycle**: Correlates alerts (`CorrelationEngine`), groups/deduplicates incidents, scores severity (`incident_scorer.py`), and manages incident lifecycle & auto-resolution (`IncidentEngine`).
- **SQLite Persistence** ([storage/database.py](storage/database.py)): Stores packets, DNS queries, alerts, and incidents in `data/network.db` using SQLite WAL mode.
- **Built-in Web Dashboard** ([dashboard/server.py](dashboard/server.py)): Serves a web UI and JSON API endpoints (`/api/overview`, `/api/incidents/<id>`) for monitoring stats, incidents, alerts, DNS queries, and recent packets.

## Project Structure

```text
network-monitor/
├── main.py                  # CLI entry point
├── requirements.txt         # Python dependencies (scapy>=2.5.0)
├── capture/
│   └── sniffer.py           # Live Scapy sniffer & event pipeline
├── parser/
│   └── packet_parser.py     # Packet field extraction
├── detection/
│   ├── engine.py            # DetectionEngine orchestrator
│   ├── port_scan.py         # PortScanDetector
│   ├── arp_monitor.py       # ARPMonitor
│   ├── dns_monitor.py       # DNSMonitor
│   ├── domain_intelligence.py
│   ├── domain_scoring.py
│   ├── network_sweep.py     # NetworkSweepDetector
│   ├── syn_flood.py         # SYNFloodDetector
│   ├── correlation_engine.py
│   ├── incident_engine.py
│   └── incident_scorer.py
├── storage/
│   └── database.py          # SQLite schema, WAL setup, queries
├── dashboard/
│   ├── server.py            # ThreadingHTTPServer & API handlers
│   └── templates/
│       └── index.html       # Dashboard UI
└── test_*.py                # Standalone test scripts
```

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Packet capture typically requires root/elevated privileges (`sudo`):

```bash
sudo .venv/bin/python main.py -i eth0 -p 8080
```

Options:
- `-i`, `--iface`: Network interface to capture on (default: `eth0`)
- `-p`, `--port`: Web dashboard port (default: `8080`)
- `--no-dashboard`: Disable the built-in web dashboard

Once started, open `http://127.0.0.1:8080` in your browser to view the dashboard.

## Running Tests

Each `test_*.py` file is a standalone Python script. For example:

```bash
.venv/bin/python test_arp_detector.py
.venv/bin/python test_detection_engine.py
.venv/bin/python test_incident_lifecycle_integration.py
```
