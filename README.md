# NetScope — Network Monitoring Dashboard

A powerful, dual-stack network discovery and monitoring tool that maps local networks in real-time. NetScope scans both IPv4 and IPv6 subnets, detects active connections, visualizes network topology, and flags physical anomalies like ARP spoofing or unprecedented data spikes.

## Features
- **Dual-Stack Discovery Engine**: Automatically tracks devices regardless of IP format using native ARP (IPv4) and NDP (IPv6) cache sweeps. Works robustly even on AP-isolated mobile hotspots!
- **Live Topology Visualization**: A responsive node graph visualizing devices on the network and active traffic links traveling between them.
- **Real-time Packet Deep Inspection**: Parses TCP connections across the wire dynamically. Intelligently falls back onto native OS `lsof`/`netstat` to bypass Wi-Fi Client Isolation restrictions for mapping external destination links.
- **Anomaly Detection**: Warns the user of suspect behavior like MAC spoofing or suspicious topology changes.
- **Latency Tracking**: Pings network nodes and populates a timeline heatmap to analyze round-trip time volatility.

## Installation & Setup

1. **Clone the Repository**
   Ensure you're inside the project folder.

2. **Set up the Virtual Environment**
   
   **Mac / Linux**:
   ```bash
   python3 -m venv mac_venv
   source mac_venv/bin/activate
   ```
   
   **Windows**:
   ```powershell
   python -m venv venv
   .\venv\Scripts\activate
   ```

3. **Install Dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Install Packet Capture Requirements**
   - **Mac / Linux**: No additional drivers required (uses `/dev/bpf` natively).
   - **Windows**: Npcap must be installed for raw packet sniffing. Download it from [npcap.com](https://npcap.com).

## Running the Dashboard

### On macOS

> **Note**: Capturing local traffic and resolving `/dev/bpf` frames requires `sudo` privileges. macOS also has Eventlet socket restrictions that require standard `selects` polling.

Run the server using:
```bash
sudo EVENTLET_HUB=selects python server_main.py
```
*(When prompted, enter your computer login password to grant permission)*

### On Windows

> **Note**: Running the server requires Administrator privileges for packet capture access.

Run PowerShell as **Administrator**, activate your environment, and run:
```powershell
python server_main.py
```

### Accessing the Dashboard
Once the server is running, the scanners will fire off a sweep. Wait for the `Network sweep complete` log, then open your browser to:
**[http://localhost:5000](http://localhost:5000)**

## Architecture Under the Hood
- **Discovery**: A background worker aggregating results from custom ping sweeps, combined with raw shell-outs to `arp -an` and `ndp -an` for immediate local cache ingestion without ICMP replies.
- **Topology Linking**: Uses `scapy` to parse physical layer frames when operating loosely; elegantly drops down to `lsof -i -n -P` (Mac) and `netstat -n` (Windows) when AP Isolation blocks frame replication to the host.
- **Push Telemetry**: A Flask-SocketIO backend aggressively pushes incremental updates to the DOM.
- **Frontend Stack**: Built with Vanilla JS. Graph layouts are computed by `vis.js`, and `d3.js` handles the dense D3 heatmap aggregations natively.
