# Defensive Vulnerability Scanner

A lightweight Python scanner for **authorized** defensive assessments and lab environments.

## Features
- TCP port scanning on selected ports
- Basic service/banner detection
- Flexible HTTP/HTTPS checks on known or user-specified web ports
- HTTP security header review
- TLS certificate summary for HTTPS targets
- JSON report export
- Mandatory scope validation using `scope.txt`

## Scope Enforcement
This scanner only runs against targets listed in `scope.txt`.
If the target is not in scope, the scan is blocked.

Supported scope entries:
- exact hostnames, e.g. `example.com`
- exact IP addresses, e.g. `192.168.1.10`
- CIDR ranges, e.g. `192.168.1.0/24`

## Intended Use
This tool is designed for:
- authorized security testing
- defensive assessments
- lab environments
- educational use

## Safety Notes
- Use only on systems you own or are explicitly authorized to test.
- Do not use against public targets without permission.
- This tool performs basic detection only. It does not exploit vulnerabilities.

## Installation
```bash
pip install -r requirements.txt
```

## Required File
Create a `scope.txt` file in the same directory as `scanner.py`.
Example:

```text
127.0.0.1
localhost
192.168.1.0/24
example.internal
```

## Examples
```bash
python scanner.py 127.0.0.1
python scanner.py example.com --ports 80,443,8080 --json report.json
python scanner.py 127.0.0.1 --ports 8080 --http-ports 8080 --timeout 1.0
```

## Output
The scanner prints a human-readable summary and can optionally save a JSON report.

## Files
```text
defensive-vuln-scanner/
├── scanner.py
├── scope.txt
├── requirements.txt
├── README.md
├── LICENSE
└── sample_report.json
```

## License
MIT
