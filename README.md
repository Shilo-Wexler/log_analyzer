# 🛡️ Network Traffic Log Analyzer

A modular Python-based security tool designed to analyze network traffic logs, identify suspicious patterns, and generate visual security reports.

## 🚀 About This Project
This project is a major milestone in my journey as a Computer Science student at **The Open University of Israel**. After starting my Python studies in **December 2025**, this tool serves as a capstone project that demonstrates my progress in building professional-grade software using industry best practices in just two months.

The analyzer follows the **Single Responsibility Principle (SRP)**, ensuring that logic, data retrieval, and presentation are completely decoupled.

## ✨ Features
* **Security Analysis**: Detects multiple types of suspicious activity including Large Packets, Night Activity, Sensitive Port access, and External IP communication.
* **Frequent Access Detection (Bonus)**: Implements logic to flag potential DDoS or scanning attempts (IPs with >10 requests).
* **Memory Efficiency**: Utilizes Python **Generators** to stream large log files without overloading system memory.
* **Rich Dashboard (Bonus)**: Provides a professional, color-coded terminal interface using the `Rich` library.
* **Automated Reporting**: Generates both a text-based report and a visual table for the operator.

## 🛠️ Technical Highlights
* **Modularity**: Split into distinct modules (`analyzer.py`, `checks.py`, `reader.py`, `reporter.py`, `main.py`).
* **Data Structures**: Leverages dictionaries and `collections.Counter` for efficient data aggregation.
* **Clean Code**: Follows Pythonic conventions and emphasizes code readability and maintainability.

## ⚙️ Installation & Usage

1. **Install dependencies**:
   ```bash
   pip install rich
