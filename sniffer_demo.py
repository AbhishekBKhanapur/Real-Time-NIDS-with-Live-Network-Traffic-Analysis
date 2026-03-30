import random
import time

def generate_packet():
    src_ip = f"192.168.1.{random.randint(1, 255)}"
    dst_ip = f"192.168.1.{random.randint(1, 255)}"
    protocol = random.choice(["TCP", "UDP", "ICMP"])
    size = random.randint(40, 2000)

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "size": size
    }

print("📡 Simulated Packet Sniffer Started...\n")

while True:
    packet = generate_packet()
    print(f"Src: {packet['src_ip']} -> Dst: {packet['dst_ip']} | Protocol: {packet['protocol']} | Size: {packet['size']} bytes")
    time.sleep(1)