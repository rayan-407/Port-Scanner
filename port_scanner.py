"""
TCP Port Scanner
----------------
A multi-threaded port scanner written in Python for educational and
authorized security-testing purposes.

WARNING: Only scan systems/networks you own or have explicit written
permission to test. Unauthorized scanning is illegal in most countries,
including Pakistan (PECA 2016).
"""

import socket
import sys
import argparse
import threading
from datetime import datetime
from queue import Queue

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    3306: "MySQL", 3389: "RDP", 8080: "HTTP-Alt"
}

print_lock = threading.Lock()
open_ports = []
queue = Queue()


def grab_banner(sock):
    """Try to read a service banner from an open socket."""
    try:
        sock.settimeout(1)
        banner = sock.recv(1024).decode(errors="ignore").strip()
        return banner if banner else "No banner"
    except Exception:
        return "No banner"


def scan_port(target, port, timeout, verbose):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "Unknown")
            banner = grab_banner(sock) if verbose else ""
            with print_lock:
                line = f"[+] Port {port:<6} OPEN   ({service})"
                if verbose and banner != "No banner":
                    line += f"  -> {banner}"
                print(line)
                open_ports.append(port)
        sock.close()
    except socket.error:
        pass


def worker(target, timeout, verbose):
    while not queue.empty():
        port = queue.get()
        scan_port(target, port, timeout, verbose)
        queue.task_done()


def main():
    parser = argparse.ArgumentParser(
        description="A simple multi-threaded TCP port scanner (for authorized use only)."
    )
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument("-p", "--ports", default="1-1024",
                         help="Port range to scan, e.g. 1-1024 (default: 1-1024)")
    parser.add_argument("-t", "--threads", type=int, default=100,
                         help="Number of threads to use (default: 100)")
    parser.add_argument("--timeout", type=float, default=0.5,
                         help="Socket timeout in seconds (default: 0.5)")
    parser.add_argument("-v", "--verbose", action="store_true",
                         help="Try to grab service banners from open ports")
    parser.add_argument("-o", "--output", help="Save results to a file (e.g. results.txt)")

    args = parser.parse_args()

    try:
        start_port, end_port = map(int, args.ports.split("-"))
    except ValueError:
        print("[!] Invalid port range format. Use e.g. -p 1-1024")
        sys.exit(1)

    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print("[!] Hostname could not be resolved.")
        sys.exit(1)

    print("=" * 55)
    print(f"Scanning target : {args.target} ({target_ip})")
    print(f"Port range      : {start_port}-{end_port}")
    print(f"Threads         : {args.threads}")
    print(f"Started at      : {datetime.now()}")
    print("=" * 55)

    for port in range(start_port, end_port + 1):
        queue.put(port)

    threads = []
    for _ in range(args.threads):
        t = threading.Thread(target=worker, args=(target_ip, args.timeout, args.verbose))
        t.daemon = True
        t.start()
        threads.append(t)

    queue.join()

    print("=" * 55)
    print(f"Scan completed at : {datetime.now()}")
    print(f"Total open ports  : {len(open_ports)}")
    print("=" * 55)

    if args.output:
        with open(args.output, "w") as f:
            f.write(f"Port scan results for {args.target} ({target_ip})\n")
            f.write(f"Scanned at: {datetime.now()}\n\n")
            for p in sorted(open_ports):
                f.write(f"Port {p} - {COMMON_PORTS.get(p, 'Unknown')}\n")
        print(f"[+] Results saved to {args.output}")


if __name__ == "__main__":
    main()
