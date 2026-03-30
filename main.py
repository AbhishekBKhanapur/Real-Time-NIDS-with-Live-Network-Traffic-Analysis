import random
import time
from collections import defaultdict

traffic_count = defaultdict(int)

SUSPICIOUS_PACKET_SIZE = 1500
SUSPICIOUS_LIMIT = 5

def generate_packet():
    src_ip = f"192.168.1.{random.randint(1, 20)}"
    dst_ip = f"192.168.1.{random.randint(21, 40)}"
    protocol = random.choice(["TCP", "UDP", "ICMP"])
    size = random.randint(40, 2000)

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "size": size
    }

def detect_intrusion(packet):
    reasons = []

    if packet["size"] > SUSPICIOUS_PACKET_SIZE:
        reasons.append("Large packet size")

    traffic_count[packet["src_ip"]] += 1

    if traffic_count[packet["src_ip"]] > SUSPICIOUS_LIMIT:
        reasons.append("Too many packets from same source")

    if packet["protocol"] == "ICMP" and packet["size"] > 1000:
        reasons.append("Suspicious ICMP traffic")

    return reasons

print("🚀 AI-Based NIDS Started...\n")

while True:
    packet = generate_packet()
    reasons = detect_intrusion(packet)

    print(f"Packet: {packet['src_ip']} -> {packet['dst_ip']} | {packet['protocol']} | {packet['size']} bytes")

    if reasons:
        print("🚨 ALERT! Intrusion Detected")
        for reason in reasons:
            print("   -", reason)
    else:
        print("✅ Normal Traffic")

    print("-" * 50)
    time.sleep(1)