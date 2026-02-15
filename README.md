# 🛡️ Network Log Analyzer & Security Insights

A professional, high-performance Python engine designed to parse network traffic logs, identify security threats, and provide deep statistical insights into network behavior.

## 🚀 Key Features

* **Modular Threat Detection:**
    * **External IP & Sensitive Port Monitoring:** Flags unauthorized access patterns and potential intrusions.
    * **Temporal & Volumetric Analysis:** Detects "Night Activity" and identifies "Large Packet" anomalies.
    * **Frequent Access Detection:** Identifies potential DDoS or scanning patterns using high-frequency counters.
* **Advanced Statistical Engine:**
    * **95% Confidence Intervals:** Establishes a statistical baseline for "normal" packet size distribution.
    * **Linear Regression:** Least-squares modeling of traffic trends (Slope analysis) to detect shifts in volume.
    * **Peak Volume Identification:** Locates high-bandwidth windows based on cumulative data volume rather than just event count.
* **Scalable Architecture:**
    * **Single-pass Algorithms:** Optimized for large datasets by calculating metrics during stream processing ($O(n)$ complexity).
    * **Robust File Handling:** Built-in safeguards for missing, empty, or malformed log files.
* **Professional Reporting:** Interactive terminal dashboards using the `Rich` library alongside persistent text-based logs.

---

## 🧩 Project Architecture

The system follows a decoupled, modular design to ensure high maintainability and clarity:

- **`main.py`**: The orchestration layer that manages the overall analysis workflow.
- **`config.py`**: Centralized configuration management (security thresholds, port lists, and file paths).
- **`reader.py`**: High-performance CSV streaming generator for memory-efficient I/O.
- **`analyzer.py`**: The core processing engine that manages the analysis lifecycle and data aggregation.
- **`checks.py`**: A modular and extensible library of security threat detection rules.
- **`stats_utils.py`**: The mathematical engine for Regression, CI, and Variance computations.
- **`reporter.py`**: Multi-format report generation (Rich UI Dashboard + Persistent Text Logs).

---

## 🎓 Academic Integration & Mathematical Rigor

This project serves as a practical implementation of core concepts from my **Statistical Inference** course at **The Open University of Israel**. 

Key mathematical applications include:
* **Anomaly Detection:** Utilizing **Normal Distribution** properties to establish a network baseline and flag statistically significant deviations in traffic.
* **Trend Analysis:** Manual implementation of the **Least Squares Method** for linear regression, featuring safeguards against zero-variance (division by zero) scenarios.
* **Memory Optimization:** Utilizing **Single-Pass Variance** formulas to allow processing of massive datasets without storing individual data points in RAM.

---

## 🛠️ Technology Stack

* **Language:** Python 3.12+
* **Libraries:** `Rich` (UI), `Collections` (Data Aggregation), `Math`.
* **Version Control:** Professional workflow managed via **GitKraken**.

---

## 🚀 Quick Start

1. **Install dependencies**:
   ```bash
   pip install rich
