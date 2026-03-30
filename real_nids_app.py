import time
from collections import defaultdict
from datetime import datetime

import pandas as pd
import requests
import streamlit as st
from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list, IFACES

st.set_page_config(page_title="Real-Time NIDS", layout="wide")

# ---------------------------------
# SESSION STATE
# ---------------------------------
if "traffic_count" not in st.session_state:
    st.session_state.traffic_count = defaultdict(int)

if "total_packets" not in st.session_state:
    st.session_state.total_packets = 0

if "intrusions" not in st.session_state:
    st.session_state.intrusions = 0

if "normal_packets" not in st.session_state:
    st.session_state.normal_packets = 0

if "monitoring" not in st.session_state:
    st.session_state.monitoring = False

if "log_rows" not in st.session_state:
    st.session_state.log_rows = []

if "selected_iface" not in st.session_state:
    st.session_state.selected_iface = None

# ---------------------------------
# INTERFACE HELPERS
# ---------------------------------
def get_interface_map():
    iface_map = {}
    try:
        for name in get_if_list():
            try:
                desc = IFACES[name].description
            except Exception:
                desc = name
            label = f"{desc} | {name}"
            iface_map[label] = name
    except Exception:
        for name in get_if_list():
            iface_map[name] = name
    return iface_map

# ---------------------------------
# IP ANALYZER
# ---------------------------------
@st.cache_data(show_spinner=False, ttl=3600)
def analyze_ip(ip):
    try:
        ip = ip.strip()
        if not ip:
            return None

        if ip.startswith(("10.", "192.168.", "127.")):
            return {
                "IP": ip,
                "Country": "Local / Private IP",
                "City": "-",
                "Organization": "-",
                "Type": "Private"
            }

        url = f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,org,query,message"
        response = requests.get(url, timeout=5)
        data = response.json()

        if data.get("status") != "success":
            return {
                "IP": ip,
                "Country": "Not found",
                "City": "-",
                "Organization": data.get("message", "-"),
                "Type": "Unknown"
            }

        org = (data.get("org") or data.get("isp") or "").strip().lower()

        if any(x in org for x in ["google", "cloudflare", "amazon", "microsoft", "akamai", "meta"]):
            ip_type = "Trusted"
        else:
            ip_type = "Unknown"

        return {
            "IP": data.get("query"),
            "Country": data.get("country"),
            "City": data.get("city"),
            "Organization": data.get("org") or data.get("isp") or "-",
            "Type": ip_type
        }

    except Exception:
        return {
            "IP": ip,
            "Country": "Error",
            "City": "-",
            "Organization": "-",
            "Type": "Unknown"
        }

# ---------------------------------
# STYLING
# ---------------------------------
st.markdown("""
<style>
.main-title {
    font-size: 34px;
    font-weight: 800;
    text-align: center;
    margin-bottom: 6px;
}
.sub-title {
    text-align: center;
    color: #666;
    margin-bottom: 18px;
}
.alert-box {
    background: #ffe8e8;
    color: #a00000;
    border: 1px solid #ffb3b3;
    padding: 12px;
    border-radius: 12px;
    font-weight: 600;
}
.normal-box {
    background: #e9ffe9;
    color: #087408;
    border: 1px solid #b8efb8;
    padding: 12px;
    border-radius: 12px;
    font-weight: 600;
}
.section-box {
    border: 1px solid #e6e6e6;
    border-radius: 12px;
    padding: 14px;
    margin-top: 8px;
    margin-bottom: 8px;
    background: #fafafa;
}
</style>
""", unsafe_allow_html=True)

st.markdown(
    '<div class="main-title">🚨 Real-Time Network Intrusion Detection System</div>',
    unsafe_allow_html=True
)
st.markdown(
    '<div class="sub-title">Scapy + Streamlit | Live Packet Capture Dashboard</div>',
    unsafe_allow_html=True
)

# ---------------------------------
# SIDEBAR
# ---------------------------------
st.sidebar.header("Control Panel")

iface_map = get_interface_map()
iface_labels = list(iface_map.keys())

if iface_labels:
    default_index = 0
    if st.session_state.selected_iface is not None:
        for idx, label in enumerate(iface_labels):
            if iface_map[label] == st.session_state.selected_iface:
                default_index = idx
                break

    selected_label = st.sidebar.selectbox(
        "Select network interface",
        iface_labels,
        index=default_index
    )
    selected_iface = iface_map[selected_label]
    st.sidebar.caption(f"Selected: {selected_label}")
else:
    selected_iface = None

packet_size_threshold = st.sidebar.slider(
    "Large packet threshold (bytes)",
    1000, 5000, 2500
)

repeat_limit = st.sidebar.slider(
    "Repeated source IP limit",
    50, 500, 150
)

capture_seconds = st.sidebar.slider(
    "Capture window (seconds)",
    1, 5, 2
)

start_btn = st.sidebar.button("▶ Start Monitoring")
stop_btn = st.sidebar.button("⏹ Stop Monitoring")
clear_btn = st.sidebar.button("🗑 Clear Logs")

st.sidebar.markdown("---")
st.sidebar.subheader("🌍 IP Intelligence Tool")

single_ip = st.sidebar.text_input(
    "Paste one IP address",
    placeholder="Example: 8.8.8.8"
)

analyze_btn = st.sidebar.button("Analyze IP")

# ---------------------------------
# HELPERS
# ---------------------------------
def packet_to_dict(pkt):
    if not pkt.haslayer(IP):
        return None

    if pkt.haslayer(TCP):
        proto = "TCP"
    elif pkt.haslayer(UDP):
        proto = "UDP"
    elif pkt.haslayer(ICMP):
        proto = "ICMP"
    else:
        proto = "OTHER"

    return {
        "Time": datetime.now().strftime("%H:%M:%S"),
        "Source IP": pkt[IP].src,
        "Destination IP": pkt[IP].dst,
        "Protocol": proto,
        "Length": len(pkt),
    }

def detect_intrusion(packet_info):
    reasons = []

    src_ip = packet_info["Source IP"]
    proto = packet_info["Protocol"]
    length = packet_info["Length"]

    st.session_state.traffic_count[src_ip] += 1

    if length > packet_size_threshold:
        reasons.append("Large packet size")

    if st.session_state.traffic_count[src_ip] > repeat_limit:
        reasons.append("Too many packets from same source")

    if proto == "ICMP" and length > 1000:
        reasons.append("Suspicious ICMP traffic")

    return reasons

def capture_and_process_packets(iface_name, timeout_seconds):
    try:
        packets = sniff(iface=iface_name, timeout=timeout_seconds, store=True)

        for pkt in packets:
            packet_info = packet_to_dict(pkt)
            if packet_info is None:
                continue

            reasons = detect_intrusion(packet_info)

            if reasons:
                packet_info["Status"] = "ALERT"
                packet_info["Reason"] = ", ".join(reasons)
                st.session_state.intrusions += 1
            else:
                packet_info["Status"] = "NORMAL"
                packet_info["Reason"] = "-"
                st.session_state.normal_packets += 1

            st.session_state.total_packets += 1
            st.session_state.log_rows.insert(0, packet_info)

        st.session_state.log_rows = st.session_state.log_rows[:500]

    except Exception as e:
        st.error(f"Capture error: {e}")

# ---------------------------------
# BUTTON ACTIONS
# ---------------------------------
if start_btn and selected_iface:
    st.session_state.monitoring = True
    st.session_state.selected_iface = selected_iface

if stop_btn:
    st.session_state.monitoring = False

if clear_btn:
    st.session_state.monitoring = False
    st.session_state.traffic_count = defaultdict(int)
    st.session_state.total_packets = 0
    st.session_state.intrusions = 0
    st.session_state.normal_packets = 0
    st.session_state.log_rows = []
    st.success("Logs cleared.")

# ---------------------------------
# LIVE CAPTURE
# ---------------------------------
if st.session_state.monitoring and st.session_state.selected_iface:
    capture_and_process_packets(st.session_state.selected_iface, capture_seconds)

# ---------------------------------
# KPI CARDS
# ---------------------------------
c1, c2, c3, c4 = st.columns(4)
c1.metric("📦 Total Packets", st.session_state.total_packets)
c2.metric("🚨 Intrusions", st.session_state.intrusions)
c3.metric("✅ Normal", st.session_state.normal_packets)
c4.metric("🖧 Interface", st.session_state.selected_iface or "Not started")

st.markdown("---")

# ---------------------------------
# STATUS
# ---------------------------------
if st.session_state.monitoring:
    st.markdown('<div class="normal-box">✅ Live capture is running</div>', unsafe_allow_html=True)
else:
    st.markdown('<div class="alert-box">⏸ Capture is stopped</div>', unsafe_allow_html=True)

# ---------------------------------
# ANALYTICS
# ---------------------------------
a1, a2 = st.columns(2)

with a1:
    st.subheader("🔥 Top Active Source IPs")
    if st.session_state.traffic_count:
        top_ips = sorted(
            st.session_state.traffic_count.items(),
            key=lambda x: x[1],
            reverse=True
        )[:5]

        top_ips_df = pd.DataFrame(top_ips, columns=["Source IP", "Packet Count"])
        st.dataframe(top_ips_df, width="stretch", height=220)
    else:
        st.info("No source IP activity available yet.")

with a2:
    st.subheader("📊 Protocol Distribution")
    if st.session_state.log_rows:
        protocol_counts = {}
        for row in st.session_state.log_rows:
            proto = row["Protocol"]
            protocol_counts[proto] = protocol_counts.get(proto, 0) + 1

        protocol_df = pd.DataFrame(
            {
                "Protocol": list(protocol_counts.keys()),
                "Count": list(protocol_counts.values())
            }
        ).set_index("Protocol")

        st.bar_chart(protocol_df)
    else:
        st.info("No protocol data available yet.")

# ---------------------------------
# IP INTELLIGENCE RESULT
# ---------------------------------
if analyze_btn and single_ip.strip():
    st.markdown("---")
    st.subheader("🌍 IP Intelligence Result")

    result = analyze_ip(single_ip)

    if result:
        result_df = pd.DataFrame([result])
        st.dataframe(result_df, width="stretch", height=120)
    else:
        st.warning("Could not analyze the IP address.")

st.markdown("---")

# ---------------------------------
# TABLE
# ---------------------------------
st.subheader("📋 Live Packet Logs")
if st.session_state.log_rows:
    df = pd.DataFrame(st.session_state.log_rows)
    st.dataframe(df, width="stretch", height=500)
else:
    st.info("After clicking Start Monitoring, open YouTube, Google, or refresh websites to generate packets.")

# ---------------------------------
# AUTO REFRESH
# ---------------------------------
if st.session_state.monitoring:
    time.sleep(0.2)
    st.rerun()