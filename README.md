# CodeAlpha - Basic Network Sniffer

A Python-based network packet sniffer built using **Scapy** as part of my **Cyber Security Internship at CodeAlpha**.

## Features
- Captures live IPv4 network traffic packets in real time.
- Identifies transport protocols (**TCP**, **UDP**, **ICMP**, and others).
- Displays **Source IP**, **Destination IP**, **Source/Destination Ports**, and timestamps.
- Extracts and previews packet payloads from the `Raw` layer.

## Tech Stack
- **Language:** Python 3.x
- **Library:** Scapy

## How to Run
1. Install Scapy:
   ```bash
   pip install scapy
   ```
2. Run your terminal or IDE as **Administrator** (Windows) or with `sudo` (Linux/macOS).
3. Execute the script:
   ```bash
   python network_sniffer.py
   ```
