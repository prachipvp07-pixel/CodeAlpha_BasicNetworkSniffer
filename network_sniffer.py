from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, conf
from datetime import datetime

def get_protocol_name(packet):
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    else:
        return "OTHER"

def process_packet(packet):
    if packet.haslayer(IP):
        timestamp = datetime.now().strftime("%H:%M:%S")
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = get_protocol_name(packet)
        
        ports = ""
        if packet.haslayer(TCP):
            ports = f" | Ports: {packet[TCP].sport} -> {packet[TCP].dport}"
        elif packet.haslayer(UDP):
            ports = f" | Ports: {packet[UDP].sport} -> {packet[UDP].dport}"

        print(f"[{timestamp}] {protocol} | {src_ip} -> {dst_ip}{ports}")

        if packet.haslayer(Raw):
            payload = packet[Raw].load
            decoded_payload = payload.decode('utf-8', errors='ignore').strip()
            if decoded_payload:
                preview = decoded_payload[:80].replace('\n', ' ')
                print(f"    └── Payload: {preview}...")

def start_sniffer(packet_count=20):
    print("=" * 60)
    print("Starting Basic Network Sniffer...")
    print(f"Capturing {packet_count} packets. Browse a website to generate traffic.")
    print("=" * 60)
    
    # L2socket=conf.L3socket lets Scapy capture IP packets on Windows without Npcap
    sniff(prn=process_packet, count=packet_count, store=False, L2socket=conf.L3socket)
    
    print("=" * 60)
    print("Capture complete.")

if __name__ == "__main__":
    start_sniffer(packet_count=20)

