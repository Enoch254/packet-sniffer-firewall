import scapy.all as scapy
from scapy.layers.inet import TCP, UDP, ICMP, IP
import threading
import logging
from database import init_db, log_packet, check_threat, get_db_connection
import time

# Configure Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class FirewallEngine:
    def __init__(self):
        self.running = False
        init_db() # Ensure DB is ready

    def check_packet(self, packet):
        if not packet.haslayer(IP):
            return "ALLOW" 
            
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = "OTHER"
        port = 0
        
        if packet.haslayer(TCP):
            protocol = "TCP"
            port = packet[TCP].dport
        elif packet.haslayer(UDP):
            protocol = "UDP"
            port = packet[UDP].dport
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            port = 0

        # 1. THREAT INTEL CHECK (Simulating FIPS/Reputation DB)
        if check_threat(src_ip) or check_threat(dst_ip):
            action = "BLOCK"
            # Log it immediately to avoid rule processing
            log_packet(src_ip, dst_ip, protocol, port, "BLOCK (INTEL)")
            return
            
        # 2. RULE CHECK
        action = "ALLOW" # Default
        
        # Connect to DB locally to avoid sharing connection across threads issues
        try:
            conn = get_db_connection()
            c = conn.cursor()
            c.execute("SELECT * FROM rules")
            rules = c.fetchall()
            
            for r in rules:
                # r = (id, action, protocol, target_ip, target_port)
                r_action, r_proto, r_ip, r_port = r[1], r[2], r[3], r[4]
                
                # Protocol Match
                if r_proto != "*" and r_proto != protocol: continue
                # Port Match
                if r_port != "*" and str(r_port) != str(port): continue
                # IP Match
                if r_ip != "*" and r_ip not in [src_ip, dst_ip]: continue
                
                action = r_action
                break
            conn.close()
        except Exception as e:
            logging.error(f"Rule Logic Error: {e}")

        # 3. LOG
        log_packet(src_ip, dst_ip, protocol, port, action)

    def packet_callback(self, packet):
        if not self.running: return
        self.check_packet(packet)

    def start_sniffer(self):
        self.running = True
        logging.info("Sniffer Started...")
        scapy.sniff(prn=self.packet_callback, store=0, stop_filter=lambda x: not self.running)

    def stop_sniffer(self):
        self.running = False
        logging.info("Sniffer Stopped.")

engine = FirewallEngine()

if __name__ == "__main__":
    engine.start_sniffer()
