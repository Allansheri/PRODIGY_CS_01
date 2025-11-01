from scapy.all import *

def packet_callback(packet):
    print(f"\n--- New Packet ---")
    if packet.haslayer(Ether): # type: ignore
        print(f"Ethernet Frame:")
        print(f"    Source MAC: {packet[Ether].src}, Destination MAC: {packet[Ether].dst}") # pyright: ignore[reportUndefinedVariable]
        print(f"    EtherType: {hex(packet[Ether].type)}") # type: ignore # e.g., 0x800 for IPv4

    if packet.haslayer(IP): # pyright: ignore[reportUndefinedVariable]
        print(f"IPv4 Packet:")
        print(f"    Source IP: {packet[IP].src}, Destination IP: {packet[IP].dst}") # pyright: ignore[reportUndefinedVariable]
        print(f"    Protocol: {packet[IP].proto}") # pyright: ignore[reportUndefinedVariable] # 6=TCP, 17=UDP, 1=ICMP

        if packet.haslayer(TCP):
            print(f"    TCP Segment:")
            print(f"        Source Port: {packet[TCP].sport}, Destination Port: {packet[TCP].dport}")
            print(f"        Flags: {packet[TCP].flags}")
            if packet[TCP].payload:
                print(f"        Payload (first 20 bytes): {bytes(packet[TCP].payload)[:20].hex()}...")
        elif packet.haslayer(UDP):
            print(f"    UDP Segment:")
            print(f"        Source Port: {packet[UDP].sport}, Destination Port: {packet[UDP].dport}")
            if packet[UDP].payload:
                print(f"        Payload (first 20 bytes): {bytes(packet[UDP].payload)[:20].hex()}...")
        elif packet.haslayer(ICMP):
            print(f"    ICMP Packet:")
            print(f"        Type: {packet[ICMP].type}, Code: {packet[ICMP].code}")
            if packet[ICMP].payload:
                print(f"        Payload (first 20 bytes): {bytes(packet[ICMP].payload)[:20].hex()}...")
    else:
        print(f"    Non-IP Packet or unknown layer structure.")

print("Scapy Packet Sniffer started. Press Ctrl+C to stop.")
# Sniff 0 for infinite packets, prn for callback function
# iface='en0' or 'en1' etc. might be needed on macOS to specify interface
sniff(prn=packet_callback, store=0)  
