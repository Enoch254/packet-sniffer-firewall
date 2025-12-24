# Packet Sniffer & Firewall Simulator

A real-time network traffic visualizer and firewall simulator using Python (Scapy) and Streamlit.

## ⚠️ Windows Requirement
**You MUST have Npcap installed.**
1. Download [Npcap](https://npcap.com/).
2. During installation, verify that **"Install Npcap in WinPcap API-compatible Mode"** is CHECKED.
3. If Scapy fails to find interfaces, run your terminal/IDE as **Administrator**.

## Quick Start
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Run the application:
   ```bash
   streamlit run app.py
   ```

## Architecture
- **firewall_engine.py**: Background process that sniffs packets and logs them to CSV.
- **app.py**: Dashboard that visualizes the CSV log in real-time.
- **firewall_rules.json**: Configuration file for Allow/Block rules.
