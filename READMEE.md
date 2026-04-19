# ML-Based DDoS Detection System Using Zeek

## Overview

This project implements a real-time DDoS (Distributed Denial of Service) detection system that integrates the Zeek network security monitor with machine learning. The system captures live network traffic, extracts meaningful features from Zeek's connection logs, and uses a trained XGBoost model to classify traffic as normal or malicious.

## Architecture

```
Network Traffic
       ↓
Zeek (captures and structures traffic)
       ↓
conn.log (structured connection records)
       ↓
Feature Extraction (5-second sliding windows)
       ↓
XGBoost ML Model (classifies traffic)
       ↓
NORMAL or DDoS ALERT
```

## Environment

| Component | Details |
|-----------|---------|
| Target Machine | Ubuntu 24.04 LTS (no GUI) |
| Attacker Machine | Kali Linux |
| Network | VirtualBox Host-Only Adapter |
| Network Monitor | Zeek 8.1.1 |
| ML Framework | XGBoost + scikit-learn |
| Language | Python 3 |
| Attack Tool | hping3 |

## Features Extracted (28 Features per Window)

The system extracts 28 features from Zeek's conn.log over 5-second time windows:

**Volume Features:** total connections, connection rate

**Byte Features:** total/average bytes sent and received

**Packet Features:** total packets sent and received

**Distribution Features:** unique source IPs, destination IPs, source ports, destination ports

**Entropy Features:** Shannon entropy of source IPs, destination ports, source ports

**Protocol Ratios:** TCP, UDP, ICMP ratios

**Connection State Features:** S0 (SYN only), SF (successful), REJ (rejected), RSTO (reset by originator), SH (SYN-ACK seen) ratios

**Duration Features:** average, standard deviation, max, min connection duration

**Bytes Ratio:** response bytes to request bytes ratio

## Attack Types Trained On

| Attack Type | Tool | Description |
|-------------|------|-------------|
| SYN Flood | `hping3 -S --flood` | High-speed SYN packets on port 80 |
| Slow SYN Flood | `hping3 -S -i u1000` | Lower-rate SYN flood |
| Multi-Port SYN Flood | `hping3 -S --flood -p ++0` | SYN flood across all ports |
| Large Packet SYN Flood | `hping3 -S --flood -d 1000` | SYN flood with 1000-byte payload |
| Random Source SYN Flood | `hping3 -S --flood --rand-source` | Spoofed source IPs |
| UDP Flood | `hping3 --udp --flood` | High-speed UDP packets |
| ICMP Flood | `hping3 --icmp --flood` | High-speed ICMP packets |

## Normal Traffic Simulated

- HTTP requests (steady and bursty patterns)
- ICMP ping traffic
- SSH connection attempts
- Mixed concurrent traffic from multiple protocols

## Model Performance

```
Accuracy: 99.73%

              precision    recall  f1-score   support
      Normal       1.00      1.00      1.00       317
        DDoS       1.00      0.98      0.99        50

Confusion Matrix:
  True Normal:   317
  False Alarms:  0
  Missed Attacks: 1
  True DDoS:     49
```

**Top Features Used by Model:**
1. sf_ratio (0.4556) — ratio of successful connections
2. avg_resp_bytes (0.3092) — average response bytes
3. total_resp_bytes (0.1058) — total response bytes
4. total_connections (0.0307) — connection count per window
5. conn_rate (0.0156) — connections per second

## Project Files

| File | Description |
|------|-------------|
| `extract_features_v3.py` | Reads Zeek conn.log files and extracts 28 features per time window |
| `train_model_v2.py` | Trains XGBoost classifier with optimized hyperparameters |
| `detect_live_v3.py` | Real-time monitoring script that reads live Zeek logs and detects DDoS |
| `fast_flush.zeek` | Zeek configuration script for faster log writing |
| `training_data.csv` | Extracted features used for model training |
| `ddos_model.pkl` | Trained XGBoost model |
| `scaler.pkl` | Feature scaler for normalization |
| `feature_cols.pkl` | Feature column names for consistent ordering |
| `commands.txt` | Quick reference for all commands |

## How to Run

### Prerequisites

- Ubuntu 24.04 with Zeek 8.1.1 installed
- Kali Linux as attacker machine
- Python 3 with: pandas, scikit-learn, xgboost, numpy, scipy

### Step 1: Extract Features (only needed when adding new training data)

```bash
cd ~/ddos-detection
source venv/bin/activate
python3 extract_features_v3.py
```

### Step 2: Train Model (only needed when adding new training data)

```bash
python3 train_model_v2.py
```

### Step 3: Run Live Detection

**Terminal 1 — Start Zeek:**
```bash
cd ~/ddos-detection
sudo rm -f conn.log dns.log http.log files.log weird.log notice.log packet_filter.log reporter.log dhcp.log ssh.log
sudo /opt/zeek/bin/zeek -i enp0s8 -C fast_flush.zeek
```

**Terminal 2 — Start Detector:**
```bash
cd ~/ddos-detection
source venv/bin/activate
python3 detect_live_v3.py
```

### Step 4: Test from Kali

**Normal traffic:**
```bash
for i in $(seq 1 20); do
    curl -s http://192.168.0.10/ > /dev/null
    sleep 1
done
```

**SYN Flood:**
```bash
sudo hping3 -S --flood -p 80 192.168.0.10
```

**Random Source SYN Flood:**
```bash
sudo hping3 -S --flood --rand-source -p 80 192.168.0.10
```

## Live Detection Output Example

**Normal Traffic:**
```
[2026-04-19 11:19:57]  NORMAL - Conns: 4, Rate: 0.8/sec, Confidence: 99.8%
[2026-04-19 11:20:02]  NORMAL - Conns: 3, Rate: 0.6/sec, Confidence: 99.8%
[2026-04-19 11:20:07]  NORMAL - Conns: 3, Rate: 0.6/sec, Confidence: 99.8%
```

**DDoS Attack Detected:**
```
[2026-04-19 11:20:49] *** ALERT: DDoS DETECTED ***
  Confidence: 99.8%
  Connections: 82176
  Conn Rate: 16435.2/sec
  Unique Sources: 1
  TCP: 100% | UDP: 0% | ICMP: 0%
  RSTO: 0.96 | S0: 0.00 | SF: 0.00
```

**Distributed DDoS (Random Source IPs):**
```
[2026-04-19 11:22:14] *** ALERT: DDoS DETECTED ***
  Confidence: 99.8%
  Connections: 116766
  Conn Rate: 23353.2/sec
  Unique Sources: 116740
  TCP: 100% | UDP: 0% | ICMP: 0%
  RSTO: 0.00 | S0: 1.00 | SF: 0.00
```

## Known Limitations

1. **UDP/ICMP Flood Detection Delay:** Zeek buffers UDP and ICMP connections and only writes them to conn.log after the flow becomes inactive. This means UDP and ICMP floods are detected only after the attack stops, not during. This is a Zeek behavior limitation, not a model limitation.

2. **Single-Connection False Alerts:** Windows with only 1 connection may occasionally trigger false alerts due to unusual feature patterns in very small sample sizes.

3. **Lab Environment Only:** The model was trained on lab-generated traffic. Deployment on a production network would require retraining with real network baseline traffic (fine-tuning).

## Future Improvements

- Integrate with a SIEM platform (Wazuh, Splunk, or ELK Stack) for alerting and visualization
- Add a web-based dashboard for real-time monitoring
- Implement packet-level monitoring for UDP/ICMP flood detection
- Train on public datasets (CIC-DDoS2019) for broader attack coverage
- Add automated mitigation (firewall rule insertion on detection)
- Continuous model retraining with feedback loop from security team
