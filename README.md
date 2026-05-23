# NetRecon - Network Reconnaissance Tool

A lightweight network reconnaissance tool for authorized security assessments. Discovers hosts, open ports, and services on a network.

## Features

- Host discovery on local networks
- Port scanning with service detection
- OS fingerprinting hints
- JSON/CSV output export
- Multi-threaded scanning

## Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/netrecon.git
cd netrecon

# Install dependencies
pip3 install -r requirements.txt

# Make executable
chmod +x netrecon.py
```

### Requirements

- Python 3.8+
- Root/Admin privileges recommended for full functionality

### Dependencies

```
scapy>=2.5.0
requests>=2.28.0
colorama>=0.4.6
python-nmap>=0.7.1
```

## Usage

### Basic Host Discovery
```bash
# Discover hosts on a subnet
sudo python3 netrecon.py discover 192.168.1.0/24

# Discover with custom timeout
sudo python3 netrecon.py discover 192.168.1.0/24 --timeout 3
```

### Port Scanning
```bash
# Scan common ports on a target
python3 netrecon.py scan 192.168.1.1

# Scan specific port range
python3 netrecon.py scan 192.168.1.1 --ports 1-1024

# Scan all ports (1-65535)
sudo python3 netrecon.py scan 192.168.1.1 --ports all

# Scan multiple targets
python3 netrecon.py scan 192.168.1.1,192.168.1.2 --ports 22,80,443
```

### Service Detection
```bash
# Scan with service banner grabbing
python3 netrecon.py scan 192.168.1.1 --services --ports 1-1024
```

### Export Results
```bash
# Export to JSON
python3 netrecon.py scan 192.168.1.1 --output json --file results.json

# Export to CSV
python3 netrecon.py scan 192.168.1.1 --output csv --file results.csv
```

### Full Network Map
```bash
# Complete network reconnaissance
sudo python3 netrecon.py full 192.168.1.0/24 --output json --file network_map.json
```

## Legal Disclaimer

This tool is for **authorized security testing only**. Always obtain written permission before scanning networks you do not own. Unauthorized network scanning is illegal in most jurisdictions.

## License

MIT License - See [LICENSE](LICENSE) for details.
