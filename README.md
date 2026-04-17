# Defensive Vulnerability Scanner

A lightweight Python-based scanner for **authorized defensive security assessments**, designed for lab environments and controlled testing scenarios.

---

##  Overview

This tool provides a simple and transparent way to perform basic security checks on network services while enforcing strict scope limitations.

It is intentionally designed with a **defensive mindset**, focusing on:

* visibility
* misconfiguration detection
* safe and authorized usage

---

##  Features

* TCP port scanning
* Basic service/banner detection
* HTTP/HTTPS service identification (including custom ports)
* Security header analysis
* TLS certificate summary (HTTPS)
* JSON report export
* CLI interface
* **Scope enforcement via allowlist (`scope.txt`)**

---

##  Security Philosophy

This tool enforces **strict scope-based scanning** using an allowlist mechanism (`scope.txt`).

Only targets explicitly defined in the scope file will be scanned.

This prevents:

* accidental scans on unauthorized systems
* misuse in uncontrolled environments
* unintended legal or ethical violations

---

##  Project Structure

```text
defensive-vuln-scanner/
├── scanner.py
├── requirements.txt
├── scope.txt
├── sample_report.json
├── README.md
└── LICENSE
```

---

##  Technologies Used

* Python 3.11
* Standard networking libraries (`socket`, `ssl`)
* Requests (HTTP analysis)

---

##  Getting Started

### Installation

```bash
pip install -r requirements.txt
```

---

### Configure Scope

Edit `scope.txt` and define allowed targets:

```text
127.0.0.1
localhost
192.168.1.0/24
example.internal
```

---

### Run the scanner

```bash
python scanner.py 127.0.0.1
```

---

### Custom scan example

```bash
python scanner.py 127.0.0.1 --ports 80,443,8080 --http-ports 8080 --json report.json
```

---

##  Example Output

```bash
============================================================
Defensive Vulnerability Scanner
============================================================
Target:       127.0.0.1
Resolved IP:  127.0.0.1
Ports tested: 3

Open ports:
 - Port 80/tcp
   HTTP status: 200
   Missing security headers: Content-Security-Policy

 - Port 443/tcp
   TLS subject: {'commonName': 'localhost'}
```

---

##  JSON Report

The scanner can export structured results:

```bash
python scanner.py target --json report.json
```

---

##  Intended Use

This tool is designed exclusively for:

* authorized penetration testing
* defensive security assessments
* lab environments
* educational purposes

---

##  Disclaimer

This software is provided for **ethical and authorized use only**.

* Do **NOT** scan systems without explicit permission
* Do **NOT** use against public infrastructure without authorization
* The author is not responsible for misuse

---

##  License

This project is licensed under the MIT License.

---

##  Author

Roberto Sangermano
Ethical Hacker | Security Researcher

---

## Future Improvements

* Service fingerprinting enhancements
* Rate limiting and throttling options
* Additional protocol checks (safe scope)
* Output formats (CSV, HTML reports)

---
