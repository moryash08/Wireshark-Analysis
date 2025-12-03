# 📡 Network Traffic Analysis Using Wireshark & Python

This project analyzes real-world Wi-Fi network traffic captured with **Wireshark** and processed using **Python + PyShark**.
The goal is to understand protocol usage, packet sizes, header overhead, hop counts, throughput, burstiness, ARP behavior, and general traffic characteristics.


## Overview

During a 9.4-minute capture (45,933 packets / 44.6 MB), YouTube streaming and regular browsing traffic were analyzed.

The project includes:

* **Packet capture** (`trace_wifi.pcapng`)
* **Python analysis scripts**
* **Automated visualizations**
* **A full LaTeX report** (`main.tex`)
* **All generated PNG graphs**


## Project Structure

```bash
📦 network-traffic-analysis
│
├── analyze_trace.py                # Analysis script (statistics)
├── plots.py                        # Generates all graphs
│
├── plots/                          # Generated graphs
│   ├── hopcount_distribution.png
│   ├── interarrival_histogram.png
│   ├── packet_size_cdf.png
│   ├── packet_size_histogram.png
│   ├── protocol_distribution_bytes.png
│   ├── protocol_distribution.png
│   ├── size_class_distribution.png
│   ├── throughput.png
│   └── ttl_distribution.png
│
└── README.md                       # This file
```

## Key Findings

### **Basic Stats**

* **Total packets:** 45,933
* **Total bytes:** 44,574,742
* **Capture duration:** 564.429 seconds
* **Average throughput:** 0.632 Mbps

### **Packet Size Stats**

* **Min:** 42 bytes
* **Max:** 21,008 bytes
* **Mean:** 970.43 bytes
* **Median:** 1294 bytes

### **Protocol Distribution**

| Protocol | Packets | Bytes  |
| -------- | ------- | ------ |
| TCP      | 94.44%  | 98.58% |
| UDP      | 4.64%   | 1.36%  |
| ARP      | 0.70%   | 0.03%  |
| IP/IPv6  | 0.21%   | 0.02%  |
| HTTP     | 0.01%   | 0.00%  |

### **Size Classes**

* Control (≤100B): **20.68%**
* Data (≥1000B): **70.76%**

### **Hop Count (Estimated from TTL)**

* Mean hop count: **6.54**
* Most packets fall in: **6–10 hops** (76.74%)

### **ARP + HTTP**

* ARP Requests: **300**
* ARP Replies: **20**
* HTTP Requests: **2**
* HTTP 200 OK: **1**


## Visualizations

Generated automatically via `plots.py`.

Include them in your repo as images:

* **Protocol Distribution** – `protocol_distribution.png`
* **Packet Size Histogram** – `packet_size_histogram.png`
* **Packet Size CDF** – `packet_size_cdf.png`
* **Size-Class Distribution** – `size_class_distribution.png`
* **Throughput Over Time** – `throughput.png`
* **TTL Distribution** – `ttl_distribution.png`


## Requirements

Install dependencies:

```bash
pip install pyshark matplotlib numpy
```

Ensure **Wireshark** and **tshark** are installed and accessible in your PATH.


## Running the Project

### 1. Add your trace file

Update '`TRACE_FILE`' variable to your trace-file-name in `analyze_trace.py`

### 2. Run full statistical analysis

```bash
python analyze_trace.py
```

This logs:

* Protocol usage (packets + bytes)
* Packet length summary
* Header statistics
* ARP and TCP option counts
* Hop-count estimation
* Inter-arrival time stats

### 3. Generate all graphs

```bash
python plots.py
```

This creates all `.png` figures in the `plots` directory.


## Purpose

This project demonstrates how to:

* Capture traffic using Wireshark
* Process large `.pcapng` traces using Python
* Compute protocol- and network-level statistics
* Visualize complex traffic behavior
* Produce an academic-style technical report from raw trace data



## License

This project is released under the **MIT License**.
You’re free to use, modify, and share it.
