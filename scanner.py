import argparse
import ipaddress
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

COMMON_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443]
DEFAULT_HTTP_PORTS = {80, 443, 8000, 8080, 8443}
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
]


def parse_ports(port_arg):
    if not port_arg:
        return COMMON_PORTS

    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start = int(start_s)
            end = int(end_s)
            if start > end:
                start, end = end, start
            for p in range(start, end + 1):
                if 1 <= p <= 65535:
                    ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


def load_scope(scope_path):
    path = Path(scope_path)
    if not path.exists():
        raise FileNotFoundError(f"Scope file not found: {scope_path}")

    entries = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        entries.append(line)
    if not entries:
        raise ValueError("Scope file is empty.")
    return entries


def resolve_target(target):
    return socket.gethostbyname(target)


def target_in_scope(target, resolved_ip, scope_entries):
    normalized_target = target.strip().lower()
    for entry in scope_entries:
        candidate = entry.strip()
        if normalized_target == candidate.lower():
            return True
        try:
            network = ipaddress.ip_network(candidate, strict=False)
            if ipaddress.ip_address(resolved_ip) in network:
                return True
        except ValueError:
            pass
        try:
            if ipaddress.ip_address(candidate) == ipaddress.ip_address(resolved_ip):
                return True
        except ValueError:
            pass
    return False


def tcp_connect_scan(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def detect_banner(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in DEFAULT_HTTP_PORTS:
                try:
                    sock.sendall(b"HEAD / HTTP/1.0\r\nHost: test\r\n\r\n")
                    data = sock.recv(512)
                    if data:
                        return data.decode(errors="ignore").splitlines()[0][:200]
                    return None
                except OSError:
                    return None
            if port == 443:
                return "HTTPS service detected"
            data = sock.recv(128)
            if data:
                return data.decode(errors="ignore").strip()[:200]
            return None
    except OSError:
        return None


def get_http_urls(target, port):
    urls = []
    if port in (443, 8443):
        urls.append(f"https://{target}" if port == 443 else f"https://{target}:{port}")
    elif port in (80, 8000, 8080):
        urls.append(f"http://{target}" if port == 80 else f"http://{target}:{port}")
    else:
        urls.append(f"http://{target}:{port}")
        urls.append(f"https://{target}:{port}")
    return urls


def check_http_security(url, timeout):
    result = {
        "url": url,
        "reachable": False,
        "status_code": None,
        "server": None,
        "missing_security_headers": [],
        "present_security_headers": {},
    }

    try:
        response = requests.get(url, timeout=timeout, verify=False, allow_redirects=True)
        result["reachable"] = True
        result["status_code"] = response.status_code
        result["server"] = response.headers.get("Server")

        for header in SECURITY_HEADERS:
            if header in response.headers:
                result["present_security_headers"][header] = response.headers.get(header)
            else:
                result["missing_security_headers"].append(header)
    except requests.RequestException as exc:
        result["error"] = str(exc)

    return result


def tls_summary(host, port, timeout):
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                return {
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "version": cert.get("version"),
                }
    except Exception as exc:
        return {"error": str(exc)}


def scan_target(target, ports, timeout, http_ports, scope_entries):
    ip_address = resolve_target(target)
    if not target_in_scope(target, ip_address, scope_entries):
        raise PermissionError(f"Target '{target}' ({ip_address}) is not listed in scope.txt")

    findings = []
    http_findings = []

    for port in ports:
        if tcp_connect_scan(ip_address, port, timeout):
            entry = {
                "port": port,
                "state": "open",
                "banner": detect_banner(ip_address, port, timeout),
            }

            if port in http_ports:
                http_candidates = []
                for url in get_http_urls(target, port):
                    http_result = check_http_security(url, timeout)
                    http_candidates.append(http_result)
                    if http_result.get("reachable"):
                        entry["http"] = http_result
                        http_findings.append(http_result)
                        break
                else:
                    entry["http"] = http_candidates[0]

                if entry["http"]["url"].startswith("https://"):
                    entry["tls"] = tls_summary(target, port, timeout)

            findings.append(entry)

    return {
        "target": target,
        "resolved_ip": ip_address,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "ports_scanned": ports,
        "http_ports_checked": sorted(http_ports),
        "open_ports": findings,
        "summary": {
            "open_port_count": len(findings),
            "http_services_found": len(http_findings),
        },
    }


def print_report(report):
    print("=" * 60)
    print("Defensive Vulnerability Scanner")
    print("=" * 60)
    print(f"Target:       {report['target']}")
    print(f"Resolved IP:  {report['resolved_ip']}")
    print(f"Scanned at:   {report['scanned_at']}")
    print(f"Ports tested: {len(report['ports_scanned'])}")
    print()

    if not report["open_ports"]:
        print("No open ports detected in the selected range.")
        return

    print("Open ports:")
    for item in report["open_ports"]:
        print(f" - Port {item['port']}/tcp")
        if item.get("banner"):
            print(f"   Banner: {item['banner']}")
        http_info = item.get("http")
        if http_info:
            print(f"   HTTP checked: {http_info.get('url')}")
            print(f"   HTTP status: {http_info.get('status_code')}")
            missing = http_info.get("missing_security_headers", [])
            if missing:
                print(f"   Missing security headers: {', '.join(missing)}")
        tls = item.get("tls")
        if tls and "error" not in tls:
            print(f"   TLS subject: {tls.get('subject', {})}")
            print(f"   TLS issuer:  {tls.get('issuer', {})}")
        elif tls and "error" in tls:
            print(f"   TLS error: {tls['error']}")
        print()


def main():
    parser = argparse.ArgumentParser(
        description="Lightweight scanner for authorized defensive assessments with mandatory scope validation."
    )
    parser.add_argument("target", help="Hostname or IP address")
    parser.add_argument(
        "--ports",
        help="Comma-separated ports or ranges, e.g. 80,443,8000-8080. Defaults to common ports.",
        default=None,
    )
    parser.add_argument(
        "--http-ports",
        help="Ports to treat as HTTP/HTTPS services, e.g. 80,443,8765. Defaults to 80,443,8000,8080,8443.",
        default=None,
    )
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket/HTTP timeout in seconds")
    parser.add_argument("--json", dest="json_path", help="Optional path to save JSON report")
    parser.add_argument("--scope-file", default="scope.txt", help="Path to scope file (default: scope.txt)")
    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)
        http_ports = set(parse_ports(args.http_ports)) if args.http_ports else set(DEFAULT_HTTP_PORTS)
        scope_entries = load_scope(args.scope_file)
        report = scan_target(args.target, ports, args.timeout, http_ports, scope_entries)
        print_report(report)

        if args.json_path:
            with open(args.json_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
            print(f"JSON report saved to: {args.json_path}")

        return 0
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except PermissionError as exc:
        print(f"Scope error: {exc}", file=sys.stderr)
        return 2
    except socket.gaierror:
        print("Error: unable to resolve target.", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Error: invalid port specification: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nScan interrupted.")
        return 130
    except Exception as exc:
        print(f"Unexpected error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
