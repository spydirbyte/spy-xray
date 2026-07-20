"""
Checks a short list of common ports on a confirmed exposed IP. Plain
TCP connect only, nothing more, no banner grabbing beyond what a
connection attempt itself reveals, no service interaction. Only ever
run against IPs the scan has already confirmed as your exposed origin,
never a general sweep.
"""

import socket

COMMON_PORTS = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    80: "http",
    443: "https",
    3306: "mysql",
    3389: "rdp",
    8080: "http-alt",
    8443: "https-alt",
}


def check_open_ports(ip: str, timeout: float = 2.0) -> list:
    open_ports = []
    for port, name in COMMON_PORTS.items():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            result = sock.connect_ex((ip, port))
            if result == 0:
                open_ports.append({"port": port, "service": name})
        except Exception:
            pass
        finally:
            sock.close()
    return open_ports
