"""OpenVPN profile validation and isolated Docker runner."""
import ipaddress
import json
import re
import shlex
import shutil
import socket
import subprocess

IMAGE = "surfproxy-openvpn:local"
PROVIDERS = {"expressvpn", "hma"}
INLINE = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"}
OPTIONS = {
    "client", "tls-client", "dev", "dev-type", "proto", "remote", "remote-random",
    "resolv-retry", "nobind", "persist-key", "persist-tun", "auth", "cipher",
    "data-ciphers", "data-ciphers-fallback", "key-direction", "remote-cert-tls",
    "verify-x509-name", "tls-version-min", "tls-version-max", "tls-cipher",
    "tls-ciphersuites", "reneg-sec", "fast-io", "pull", "mute", "verb", "tun-mtu",
    "mssfix", "sndbuf", "rcvbuf", "explicit-exit-notify", "auth-nocache",
    "connect-retry", "connect-retry-max", "hand-window", "ping", "ping-restart",
}
CONTROLLED = {"auth-user-pass", "redirect-gateway", "block-outside-dns"}


def parse_profile(content):
    if len(content) > 256_000 or "\x00" in content:
        raise ValueError("File .ovpn không hợp lệ hoặc quá lớn.")
    blocks, options, remotes = [], [], []
    protocol = "udp"
    block = None
    for raw in content.lstrip("\ufeff").splitlines():
        line = raw.strip()
        if block:
            blocks.append(line)
            if line == f"</{block}>":
                block = None
            continue
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("<"):
            block = line[1:-1]
            if line != f"<{block}>" or block not in INLINE:
                raise ValueError("Khối dữ liệu .ovpn không được hỗ trợ.")
            blocks.append(line)
            continue
        try:
            fields = shlex.split(line, comments=True)
        except ValueError:
            raise ValueError("Dòng cấu hình .ovpn không hợp lệ.") from None
        name, args = fields[0], fields[1:]
        if name in CONTROLLED:
            continue
        if name in INLINE and args == ["[inline]"]:
            continue
        if name not in OPTIONS:
            raise ValueError(f"Tùy chọn OpenVPN chưa được hỗ trợ: {name}")
        if name == "remote":
            if not 1 <= len(args) <= 3 or not re.fullmatch(r"[A-Za-z0-9.-]+", args[0]):
                raise ValueError("Địa chỉ máy chủ OpenVPN không hợp lệ.")
            port = int(args[1]) if len(args) > 1 else 1194
            if not 1 <= port <= 65535:
                raise ValueError("Cổng máy chủ OpenVPN không hợp lệ.")
            remotes.append((args[0], port, args[2] if len(args) == 3 else None))
        elif name == "proto":
            if len(args) != 1:
                raise ValueError("Giao thức OpenVPN không hợp lệ.")
            protocol = args[0]
        elif name not in {"dev", "dev-type", "remote-random", "verb"}:
            options.append(line)
        elif name in {"dev", "dev-type"} and args != ["tun"]:
            raise ValueError("Chỉ hỗ trợ cấu hình OpenVPN kiểu TUN.")
    if block or not remotes or "<ca>" not in blocks:
        raise ValueError("File .ovpn cần máy chủ remote và chứng chỉ CA nhúng.")
    endpoints = []
    for host, port, override in remotes:
        proto = override or protocol
        if proto in {"udp", "udp4"}:
            endpoints.append((host, port, "udp"))
        elif proto in {"tcp", "tcp-client", "tcp4", "tcp4-client"}:
            endpoints.append((host, port, "tcp"))
        else:
            raise ValueError("Chỉ hỗ trợ máy chủ OpenVPN IPv4 TCP hoặc UDP.")
    return "\n".join(options + blocks) + "\n", endpoints


def choose_endpoint(endpoints, offset):
    for index in range(len(endpoints)):
        host, port, protocol = endpoints[(index + offset) % len(endpoints)]
        try:
            kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
            address = socket.getaddrinfo(host, port, socket.AF_INET, kind)[0][4][0]
            if ipaddress.IPv4Address(address).is_global:
                return address, port, protocol
        except OSError:
            continue
    raise ValueError("Không phân giải được địa chỉ IPv4 công khai của máy chủ OpenVPN.")


def launch(tunnel, profile, credentials, offset, log, creationflags):
    docker = shutil.which("docker")
    if not docker:
        raise ValueError("Chưa tìm thấy Docker. Cài Docker Desktop và dựng image OpenVPN theo README.")
    config, endpoints = parse_profile(profile)
    endpoint = choose_endpoint(endpoints, offset)
    name = "surfproxy-ovpn-" + tunnel["id"]
    command = [
        docker, "run", "--rm", "--interactive", "--pull=never", "--name", name,
        "--network=bridge", "--dns=1.1.1.1", "--cap-add=NET_ADMIN", "--device=/dev/net/tun", "--sysctl=net.ipv6.conf.all.disable_ipv6=1",
        "--security-opt=no-new-privileges", "--read-only", "--tmpfs=/run:rw,noexec,nosuid,nodev,mode=0755",
        "--publish", f"127.0.0.1:{tunnel['socks_port']}:1080",
        "--publish", f"127.0.0.1:{tunnel['http_port']}:3128",
        IMAGE,
    ]
    payload = {
        "config": config, "endpoint": endpoint, "auth": credentials,
        "proxy_auth": [tunnel["username"], tunnel["password"]],
    }
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT,
                               creationflags=creationflags)
    try:
        process.stdin.write(json.dumps(payload).encode("utf-8") + b"\n")
        process.stdin.flush()
    except OSError:
        # Closing the input also stops the container worker if Docker started it.
        process.stdin.close()
        process.terminate()
        raise ValueError("Docker không nhận được cấu hình OpenVPN. Xem nhật ký tunnel.") from None
    return process, f"{endpoint[0]}:{endpoint[1]}"


def stop(process, tid, creationflags):
    if process.stdin and not process.stdin.closed:
        process.stdin.close()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        docker = shutil.which("docker")
        if docker:
            try:
                subprocess.run([docker, "stop", "--time", "2", "surfproxy-ovpn-" + tid],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=5, creationflags=creationflags)
            except (OSError, subprocess.TimeoutExpired):
                pass
