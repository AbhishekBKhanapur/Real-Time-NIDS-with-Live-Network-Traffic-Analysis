# 🚨 Real-Time Network Intrusion Detection System (NIDS)

## 📌 Overview

This project is a **Real-Time Network Intrusion Detection System (NIDS)** that captures and analyzes live network traffic to detect suspicious activities.
It uses **Scapy** for packet capture and **Streamlit** for an interactive dashboard.

The system monitors network packets in real-time, identifies abnormal behavior, and provides insights such as top active IPs, protocol distribution, and IP intelligence.

---

## 🎯 Features

* 📡 **Live Packet Capture** using Scapy
* 🚨 **Intrusion Detection** based on rule-based logic
* 📊 **Real-Time Dashboard** with Streamlit
* 🔥 **Top Active Source IP Detection**
* 📈 **Protocol Distribution Visualization (TCP/UDP/ICMP)**
* 🌍 **IP Intelligence Tool** (Location + Organization detection)
* 🧠 **Adjustable Detection Thresholds**

---

## ⚙️ Technologies Used

* **Python**
* **Scapy** (Packet Sniffing)
* **Streamlit** (Dashboard UI)
* **Npcap** (Windows Packet Capture)
* **Pandas** (Data Handling)
* **Requests** (IP Intelligence API)

---

## 🛠️ Installation

### 1️⃣ Clone the repository

```bash
git clone https://github.com/your-username/nids-project.git
cd nids-project
```

### 2️⃣ Install dependencies

```bash
pip install -r requirements.txt
```

Or manually:

```bash
pip install streamlit scapy pandas requests
```

### 3️⃣ Install Npcap (Windows only)

Download and install from:
👉 https://npcap.com/

✔ Enable **WinPcap Compatible Mode** during installation

---

## ▶️ How to Run

```bash
python -m streamlit run real_nids_app.py
```

Then open:
👉 http://localhost:8501

---

## 🚀 How It Works

1. The system captures live packets from the selected network interface
2. Each packet is analyzed for:

   * Source IP
   * Destination IP
   * Protocol
   * Packet size
3. Detection rules identify suspicious activity:

   * Large packet size
   * Repeated traffic from same IP
   * Suspicious ICMP packets
4. Results are displayed in a real-time dashboard

---

## 📊 Detection Logic

* **Large Packet Detection** → Flags unusually large packets
* **Repeated IP Detection** → Identifies excessive traffic from same source
* **Protocol-Based Detection** → Detects suspicious ICMP traffic

---

## 🌍 IP Intelligence Tool

Users can input an IP address to get:

* 🌐 Country & City
* 🏢 Organization (Google, Cloudflare, etc.)
* 🔍 Classification (Trusted / Unknown / Private)

---

## 📸 Screenshots

*(Add screenshots of your dashboard here)*

---

## 🧠 Use Cases

* Network Monitoring
* Basic Cybersecurity Analysis
* Educational Demonstration of NIDS
* Traffic Pattern Analysis

---

## ⚠️ Limitations

* Rule-based detection (not ML-based)
* Limited accuracy for advanced attacks
* Dependent on network permissions

---

## 🚀 Future Improvements

* 🤖 Machine Learning-based intrusion detection
* 🌍 Geo-location visualization (map)
* 📈 Advanced analytics dashboard
* 🔐 Auto blocking of suspicious IPs

---

## 👨‍💻 Author

**ABHISHEK B KHANAPUR**
**BINDU S**

---

## ⭐ Acknowledgements

* Scapy Documentation
* Streamlit Community
* Open-source cybersecurity resources

---

## 📌 Note

This project is built for **educational purposes** to demonstrate real-time network monitoring and intrusion detection concepts.

---
