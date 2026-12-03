"""Container entry point for one OpenVPN tunnel and two TCP proxies."""
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time


def firewall(*args):
    subprocess.run(["iptables", "-w", *args], check=True)


def main():
    payload = json.loads(sys.stdin.buffer.readline())
    host, port, protocol = payload["endpoint"]
    user, password = payload["proxy_auth"]

    firewall("-P", "OUTPUT", "DROP")
    firewall("-A", "OUTPUT", "-o", "tun0", "-j", "ACCEPT")
    # Docker DNS can DNAT 127.0.0.11 requests. Only allow ordinary local IPC.
    firewall("-A", "OUTPUT", "-o", "lo", "-d", "127.0.0.1", "-j", "ACCEPT")
    firewall("-A", "OUTPUT", "-m", "conntrack", "--ctdir", "REPLY",
             "--ctstate", "ESTABLISHED", "-j", "ACCEPT")
    firewall("-A", "OUTPUT", "-p", protocol, "-d", host, "--dport", str(port),
             "-m", "owner", "--uid-owner", "0", "-j", "ACCEPT")

    os.umask(0o077)
    Path("/run/auth").write_text("\n".join(payload["auth"]) + "\n", encoding="utf-8")
    Path("/run/client.ovpn").write_text(
        payload["config"] + f"\ndev tun0\nproto {'tcp-client' if protocol == 'tcp' else 'udp'}\n"
        f"remote {host} {port}\nredirect-gateway def1\npull-filter ignore \"route\"\n"
        "pull-filter ignore \"redirect-gateway\"\npull-filter ignore \"dhcp-option\"\n"
        "pull-filter ignore \"block-outside-dns\"\nremote-cert-tls server\n"
        "auth-user-pass /run/auth\nauth-nocache\nscript-security 1\nverb 3\n", encoding="utf-8")
    http_cfg = Path("/run/tinyproxy.conf")
    http_cfg.write_text(
        "Port 3128\nListen 0.0.0.0\nTimeout 120\nLogLevel Warning\nMaxClients 100\n"
        + (f"BasicAuth {user} {password}\n" if user else ""), encoding="utf-8")
    http_cfg.chmod(0o644)
    os.umask(0o022)
    socks = ["microsocks", "-i", "0.0.0.0", "-p", "1080"]
    if user:
        socks += ["-u", user, "-P", password]
    processes = []
    try:
        processes.append(subprocess.Popen(["openvpn", "--config", "/run/client.ovpn"]))
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if processes[0].poll() is not None:
                raise RuntimeError("OpenVPN disconnected during startup")
            if select.select([sys.stdin], [], [], 0.5)[0]:
                return
            route = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"],
                                   capture_output=True, text=True).stdout.split()
            if "dev" in route and route[route.index("dev") + 1] == "tun0":
                break
        else:
            raise RuntimeError("No VPN route after 90 seconds")
        processes.append(subprocess.Popen(socks, user="nobody", group="nogroup"))
        processes.append(subprocess.Popen(["tinyproxy", "-d", "-c", str(http_cfg)], user="nobody", group="nogroup"))
        while not select.select([sys.stdin], [], [], 1)[0]:
            if any(proc.poll() is not None for proc in processes):
                raise RuntimeError("OpenVPN or proxy process exited")
    finally:
        for proc in processes:
            if proc.poll() is None:
                proc.terminate()
        for proc in processes:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    main()
