# CyberEye

CyberEye is an open source Network Intrusion Detection System (NIDS) that uses the unsupervised Isolation Forest algorithm to flag anomalous network traffic in real time. The model is trained only on benign traffic from the public CIC-IDS-2017 dataset, so it needs no labeled attack data and no signature database. Detection relies on how far live traffic drifts from the learned baseline, not on matching known attack patterns.

The project was developed as an undergraduate thesis in Computer Networks at Instituto Federal Catarinense (IFC), Campus Sombrio.

---

## Results

The paper evaluates CyberEye against three attacks simulated in a controlled virtual lab (see [Test environment](#test-environment)):

| Attack scenario         | Windows captured | Detected | Missed | False alarms | Detection rate |
|-------------------------|-----------------:|---------:|-------:|-------------:|---------------:|
| ICMP Flood (`hping3`)   | 11               | 11       | 0      | 0            | 100%           |
| SYN Flood (`hping3`)    | 13               | 13       | 0      | 0            | 100%           |
| Port Scan (`nmap -sS`)  | 8                | 8        | 0      | 0            | 100%           |

- **Zero false positives.** No benign test window scored below the detection threshold.
- **ROC AUC of 1.00.** The benign and attack score distributions did not overlap.
- **Threshold of -0.1203**, derived from the benign training baseline. Benign test windows scored between +0.16 and +0.17. Attack windows scored between -0.20 and -0.13.

These numbers come from a small, controlled experiment. Read them together with the [Limitations](#limitations) section.

---

## How it works

### 1. Capture

`analyzer.py` uses Scapy's `AsyncSniffer` to capture packets on one interface in fixed **3-second windows** (`window_time = 3` in `config.py`). Each packet that has an Ethernet and an IP layer is reduced to its source IP, destination IP, protocol number, length, timestamp, TCP flags and destination port.

### 2. Feature extraction

Each window becomes a vector of **15 statistical features**:

| Feature            | Description                                          | Detection role                                      |
|--------------------|------------------------------------------------------|-----------------------------------------------------|
| `num_packets`      | Packets in the window                                | Abnormal volume suggests a flood or exfiltration   |
| `total_bytes`      | Bytes in the window                                  | Abnormal volume suggests a flood or exfiltration   |
| `unique_src_ips`   | Distinct source IPs                                  | Many sources can indicate DDoS                      |
| `unique_dst_ips`   | Distinct destination IPs                             | Many destinations can indicate a sweep              |
| `tcp_count`        | TCP packets (IP proto 6)                             | A shift in the protocol mix signals scans and floods |
| `udp_count`        | UDP packets (IP proto 17)                            | A shift in the protocol mix signals scans and floods |
| `icmp_count`       | ICMP packets (IP proto 1)                            | A shift in the protocol mix signals scans and floods |
| `packet_rate`      | Packets per second                                   | Bursts typical of DoS                               |
| `byte_rate`        | Bytes per second                                     | Bursts typical of DoS                               |
| `syn_count`        | Packets with the SYN flag set                        | SYN without matching ACK/FIN indicates a SYN flood or scan |
| `fin_count`        | Packets with the FIN flag set                        | Context for SYN/ACK ratios                          |
| `ack_count`        | Packets with the ACK flag set                        | Context for SYN/ACK ratios                          |
| `unique_dst_ports` | Distinct destination ports (TCP/UDP)                 | High cardinality in a short window indicates a port scan |
| `mean_packet_size` | Mean packet length                                   | Small, uniform packets suggest synthetic floods     |
| `std_packet_size`  | Standard deviation of packet length                  | Small, uniform packets suggest synthetic floods     |

An earlier version with 7 volume-only features did not detect any of the three test scenarios. Adding `packet_rate`, `byte_rate`, `syn_count` and `unique_dst_ports` made the difference.

### 3. Scaling

Features are scaled with scikit-learn's **`RobustScaler`**, which uses the median and interquartile range and is less sensitive to outliers than mean/variance scaling. Before scaling, infinite values are replaced with NaN, NaN is filled with 0, and rows with any negative value are dropped.

### 4. Model

An **Isolation Forest** is fitted on the scaled benign data:

```python
IsolationForest(n_estimators=200, max_samples='auto', contamination='auto', random_state=42, n_jobs=-1)
```

Isolation Forest builds random binary trees and measures how quickly each sample is isolated. Anomalies are isolated in fewer splits. CyberEye uses `decision_function()`, where a higher score means more normal.

### 5. Threshold

The detection threshold is the **2.5th percentile of the anomaly scores on the benign training data** (`threshold_percentile = 97.5` in `config.py`, applied as `np.percentile(scores, 100 - 97.5)`). By construction, about 2.5% of benign training records fall below it, so it accepts an expected false positive rate of about 2.5% on traffic similar to the training set. In live mode, a window whose score is below the threshold is reported as an anomaly.

### Training data

`train_model.py` loads the 8 CIC-IDS-2017 CSV files, keeps only the rows labeled `BENIGN` (2,273,097 records), and maps the dataset's per-flow columns to the 15 features. For example, `Flow Packets/s` becomes `packet_rate` and `SYN Flag Count` becomes `syn_count`. Some features have no equivalent in the CIC-IDS-2017 flow records: `unique_src_ips` and `unique_dst_ips` are set to 1, and the three protocol counters are set to 0. See [Limitations](#limitations).

---

## Architecture

```
                       +-------------------+
 CIC-IDS-2017 CSVs --> |  train_model.py   | --> artifacts/anomaly_model.pkl
 (or artifacts/        |  map -> scale ->  | --> artifacts/scaler.pkl
  vector.csv)          |  fit -> threshold | --> artifacts/threshold.txt
                       +-------------------+
                                                         |
 network interface                                       v
        |              +-------------------+    +-------------------+
        +------------> |   analyzer.py     | -> |  alert_system.py  | --> terminal
                       | 3 s capture +     |    | scale -> score -> |
                       | 15 features       |    | compare threshold |
                       +-------------------+    +-------------------+
                                                         |
                                                         v
                                                   logger.py --> logs/alerts.csv
                                                                        |
                                                                        v
                                                                  evaluate.py --> logs/*.png
```

| Module             | Role |
|--------------------|------|
| `config.py`        | Central configuration as a frozen `Settings` dataclass: capture interface, window length, threshold percentile, artifact and log paths, dataset location, training mode, and the ordered list of 15 feature names. |
| `analyzer.py`      | The `Analyzer` class. `capture_window()` sniffs one live window with `AsyncSniffer`. `compute_vector()` turns a list of packets into the 15-feature vector. `close_window()` appends a vector to `artifacts/vector.csv` for local baseline training. |
| `train_model.py`   | Training pipeline: load data (CIC-IDS-2017 or `artifacts/vector.csv`), filter benign rows and map dataset columns, preprocess with `RobustScaler`, fit the Isolation Forest, compute the threshold, print a score summary, and save the model, scaler and threshold. |
| `alert_system.py`  | Real-time detector. Loads the three artifacts and loops: capture a window, compute features, scale, score with `decision_function()`, compare with the threshold, log the result, and print `ANOMALIA DETECTADA` (anomaly detected) or `Normal` with the score. Stops on Ctrl+C. |
| `logger.py`        | `log_event()` appends one row per window to `logs/alerts.csv`: timestamp, classification (`ANOMALIA` or `NORMAL`), score and the 15 feature values. Creates the file and header if needed. |
| `evaluate.py`      | Offline analysis of `logs/alerts.csv`. Labels each window with a scenario using simple rules (`icmp_count > 1000` is ICMP Flood, `tcp_count > 1000` is SYN Flood, `unique_dst_ports > 50` is Port Scan, otherwise Normal), prints per-scenario detection counts, and saves three charts to `logs/`. |
| `data_handler.py`  | The `PacketCapture` class, used to build a local baseline. Captures for a set duration, writes every packet's raw fields (timestamp, MACs, IPs, protocol, length, ports, TCP flags) to a CSV, and passes packets to an `Analyzer`, which saves one feature vector when the capture ends. Run on its own, it is an interactive single capture. |
| `batch_capture.py` | Runs `PacketCapture` `num_runs` times (default 10) for `capture_duration` seconds each (default 420), on the configured interface. Each run adds one row to `artifacts/vector.csv`. |

---

## Installation

Requirements:

- Linux. The project was tested on Fedora. Live capture needs root or the `CAP_NET_RAW` capability.
- Python 3.11. The evaluation used Python 3.11, Scapy 2.5 and scikit-learn 1.4.

```bash
git clone https://github.com/igor-boenavides/cyber-eye.git
cd cyber-eye

python3 -m venv .venv
source .venv/bin/activate
pip install scapy scikit-learn pandas numpy matplotlib joblib

# artifacts/ is in .gitignore and train_model.py does not create it
mkdir -p artifacts
```

All paths in `config.py` are relative, so run every script from the repository root.

---

## Usage

### 1. Configure

Edit `config.py`:

```python
interface: str = "vboxnet0"         # interface to monitor
window_time: int = 3                # seconds per detection window
threshold_percentile: float = 97.5  # threshold = 2.5th percentile of benign scores
use_dataset: bool = True            # True: CIC-IDS-2017, False: artifacts/vector.csv
```

To list the interface names Scapy can see:

```bash
python -c "import scapy.all as scapy; print(scapy.get_if_list())"
```

### 2. Train

**With CIC-IDS-2017 (the setup used in the paper).** Download the CSV release (`MachineLearningCSV.zip`) from the [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html) and extract the 8 CSV files to `dataset/MachineLearningCVE/`. With `use_dataset = True`, run:

```bash
python train_model.py
```

The script prints the minimum, maximum and mean benign scores and the threshold, then writes `artifacts/anomaly_model.pkl`, `artifacts/scaler.pkl` and `artifacts/threshold.txt`. Training loads all 2.8 million rows into memory.

**With a baseline from your own network.** Set `use_dataset = False`, then capture benign traffic and train:

```bash
sudo .venv/bin/python batch_capture.py   # writes artifacts/vector.csv and packets.csv
python train_model.py
```

`batch_capture.py` produces one feature vector per run, so the default settings give 10 training rows. Increase `num_runs` or lower `capture_duration` in `config.py` to get more rows.

### 3. Monitor

```bash
sudo .venv/bin/python alert_system.py
```

Each 3-second window prints one line with its score: `Normal | score= ...` or `ANOMALIA DETECTADA | score= ...` (anomaly detected). Every window is appended to `logs/alerts.csv`. Press Ctrl+C to stop.

### 4. Evaluate

```bash
python evaluate.py
```

This prints a per-scenario summary (window count, mean and minimum score, detections) and saves three charts:

- `logs/grafico_timeline.png`: anomaly score per window, with the threshold and colored attack windows
- `logs/grafico_histograma.png`: score distribution per scenario
- `logs/grafico_features.png`: mean of selected features per scenario, on a log scale

The scenario labels come from the rules in `evaluate.py`, not from ground truth. The confusion matrix and ROC curve in the paper are not generated by this script.

---

## Test environment

The paper's evaluation ran on two machines connected by a **VirtualBox 7.0 Host-Only network** (`vboxnet0`, `192.168.56.0/24`). Traffic between them is switched by the hypervisor and never crosses a physical network.

| Role     | System                                   | Address          | Notes |
|----------|------------------------------------------|------------------|-------|
| Defender | Fedora Linux host (16 GB RAM, 8 cores)   | `192.168.56.1`   | Runs CyberEye on `vboxnet0` in promiscuous mode, MTU 1500, capture only |
| Attacker | Kali Linux VM (2 GB RAM, 2 cores, VirtIO NIC) | `192.168.56.101` | Only source of attack traffic |

Attacks were run from the Kali VM against the host, from a single source with no IP spoofing:

| Scenario   | Tool                    | Command                                      | Duration |
|------------|-------------------------|----------------------------------------------|----------|
| ICMP Flood | hping3 0.0.20051105     | `sudo hping3 --icmp --flood 192.168.56.1`    | 60 s     |
| SYN Flood  | hping3 0.0.20051105     | `sudo hping3 -S --flood -p 80 192.168.56.1`  | 60 s     |
| Port Scan  | nmap 7.94               | `nmap -sS -p 1-5000 -T4 192.168.56.1`        | until complete |

Benign test traffic was periodic ICMP echo (ping) between the host and the VM: about 6 packets per window, about 2.9 packets per second, and a mean score of +0.1644.

---

## Limitations

- **Virtualized environment.** All tests ran on an isolated Host-Only network with one attacker, three high-intensity attacks and homogeneous benign traffic (ping). The results do not show how the system performs on a production network with varied legitimate traffic, low-and-slow attacks or evasion.
- **2017 dataset.** CIC-IDS-2017 predates widespread TLS 1.3, QUIC, DNS over HTTPS, streaming and IoT traffic. Its labeling and flow extraction also have documented issues (Engelen et al., 2021). On a modern network, the gap between the learned baseline and real traffic (concept drift) is likely to raise the false positive rate. The test traffic already scored far from the threshold, which points to a mismatch between training and test distributions.
- **Flow-to-window feature mapping.** The model trains on per-flow CIC-IDS-2017 records but scores per-window live features. Five features have no equivalent in the dataset and are filled with constants, and `unique_dst_ports` is mapped from the `Destination Port` value rather than a count.
- **Single threshold.** Only the 2.5th percentile was evaluated, and it was not optimized. The paper did not measure how other thresholds change the false positive and false negative rates. The margin between the threshold (-0.1203) and the highest attack score (about -0.13) was only about 0.01.
- **Fixed 3-second window.** Attacks spread over many windows can stay under the threshold. Other window sizes (5 s, 10 s) were not tested.
- **No encrypted or application-layer analysis.** CyberEye only sees packet and flow metadata. It does not inspect payloads, so it cannot detect application-layer attacks or look inside encrypted traffic.
- **Capture performance.** Scapy runs in Python and is not designed for high-speed links.
- **No baseline comparison.** The paper does not compare CyberEye with Snort, Suricata or other ML algorithms.
- **Small sample.** The evaluation covers dozens of windows, not a long-running deployment.

---

## Future work

- Compare Isolation Forest with One-Class SVM and Local Outlier Factor on accuracy and efficiency.
- Add more attack scenarios: slow-rate attacks, evasion techniques and application-layer attacks.
- Validate on real networks with heterogeneous traffic.
- Train on newer datasets or on benign traffic captured on the monitored network.
- Build a real-time monitoring dashboard.
- Use adaptive learning to update the normal profile continuously and reduce concept drift.

---

## Paper

**CyberEye: Sistema de Detecção de Intrusão em Redes com Integração de Inteligência Artificial** (in Portuguese, with an English abstract)
Ígor Moreno Boenavides, Jardel Batista Gonçalves, Matheus Lorenzato Braga. Instituto Federal Catarinense, Campus Sombrio, 2026.

[Read the paper (PDF)](TCC_Igor_Moreno_Boenavides.pdf)
