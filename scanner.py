import socket
import requests
from datetime import datetime

# PORT SCANNER
def scan_ports(target):

    ports = [21, 22, 23, 25, 53, 80, 443, 445, 8080]

    open_ports = []

    print(f"\nScanning {target}...\n")

    for port in ports:

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)

        result = s.connect_ex((target, port))

        if result == 0:
            print(f"[OPEN] Port {port}")
            open_ports.append(port)

        s.close()

    return open_ports


# SECURITY HEADER CHECK
def check_headers(url):

    security_headers = [
        "X-Frame-Options",
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Content-Type-Options"
    ]

    missing = []

    print("\nChecking Security Headers...\n")

    try:

        response = requests.get(url)

        for header in security_headers:

            if header in response.headers:
                print(f"[FOUND] {header}")

            else:
                print(f"[MISSING] {header}")
                missing.append(header)

    except Exception as e:
        print("Error:", e)

    return missing


# REPORT GENERATOR
def generate_report(target, ports, headers):

    with open("vulnerability_report.txt", "w") as file:

        file.write("=== Vulnerability Report ===\n\n")

        file.write(f"Target: {target}\n")
        file.write(f"Date: {datetime.now()}\n\n")

        file.write("OPEN PORTS:\n")

        for port in ports:
            file.write(f"Port {port} OPEN\n")

        file.write("\nMISSING SECURITY HEADERS:\n")

        for header in headers:
            file.write(f"{header}\n")

    print("\nReport Saved Successfully")


# MAIN
target = input("Enter Target IP or Website: ")

open_ports = scan_ports(target)

url = input("\nEnter Website URL: ")

missing_headers = check_headers(url)

generate_report(target, open_ports, missing_headers)

print("\nScanning Completed")