"""Private Internet Access WireGuard provisioning."""
import base64
import http.client
import ipaddress
import json
import secrets
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request


SERVERLIST = "https://serverlist.piaservers.net/vpninfo/servers/v6"
TOKEN_URL = "https://www.privateinternetaccess.com/api/client/v2/token"
TIMEOUT = 12


def regions():
    try:
        with urllib.request.urlopen(SERVERLIST, timeout=TIMEOUT) as response:
            items = json.loads(response.readline())["regions"]
        return sorted(
            (item for item in items if item.get("servers", {}).get("wg")),
            key=lambda item: item["name"].casefold(),
        )
    except (OSError, ValueError, KeyError):
        raise ValueError("Không tải được danh sách khu vực PIA.") from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _token(username, password):
    boundary = secrets.token_hex(24)
    body = "".join(
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'
        for name, value in (("username", username), ("password", password))
    ) + f"--{boundary}--\r\n"
    request = urllib.request.Request(
        TOKEN_URL, body.encode("utf-8"),
        {
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": "SurfProxyManager/1.0",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.build_opener(_NoRedirect()).open(request, timeout=TIMEOUT) as response:
            payload = json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise ValueError("Máy chủ PIA không xác thực thông tin VPN (HTTP 401). Dùng tên đăng nhập PIA dạng p1234567 và mật khẩu VPN.") from None
        if exc.code == 403:
            raise ValueError("Cổng đăng nhập PIA chặn yêu cầu (HTTP 403).") from None
        if exc.code == 429:
            raise ValueError("PIA tạm giới hạn số lần đăng nhập (HTTP 429). Hãy thử lại sau.") from None
        raise ValueError(f"Dịch vụ đăng nhập PIA trả về HTTP {exc.code}.") from None
    except OSError:
        raise ValueError("Không kết nối được dịch vụ đăng nhập PIA.") from None
    except ValueError:
        raise ValueError("Dịch vụ đăng nhập PIA trả về dữ liệu không hợp lệ.") from None
    token = payload.get("token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token:
        raise ValueError("Dịch vụ đăng nhập PIA không trả về token VPN.")
    return token


def _register(server, token, public_key, context):
    server_ip = str(ipaddress.IPv4Address(server["ip"]))
    hostname = server["cn"]
    query = urllib.parse.urlencode({"pt": token, "pubkey": public_key})
    # Connect to the advertised IP while verifying the server's certificate name.
    with socket.create_connection((server_ip, 1337), timeout=TIMEOUT) as raw:
        with context.wrap_socket(raw, server_hostname=hostname) as tls:
            request = f"GET /addKey?{query} HTTP/1.1\r\nHost: {hostname}:1337\r\nConnection: close\r\n\r\n"
            tls.sendall(request.encode("ascii"))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                if response.status != 200:
                    raise ValueError("PIA WireGuard API rejected the request")
                result = json.loads(response.read())
    if result.get("status") != "OK":
        raise ValueError("PIA WireGuard registration failed")
    return result, server_ip


def generate_configs(username, password, region_id, ca_file, count=1):
    if type(count) is not int or not 1 <= count <= 10:
        raise ValueError("Số lượng proxy PIA phải là số nguyên từ 1 đến 10.")
    if not username or not password:
        raise ValueError("Vui lòng nhập tài khoản và mật khẩu VPN của PIA.")
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except ImportError:
        raise ValueError("Thiếu thư viện tạo khóa PIA. Hãy chạy install_pia.bat rồi khởi động lại.") from None

    region = next((item for item in regions() if item["id"] == region_id), None)
    if region is None:
        raise ValueError("Khu vực PIA đã chọn không còn khả dụng.")
    try:
        context = ssl.create_default_context(cafile=ca_file)
    except OSError:
        raise ValueError("Không đọc được chứng chỉ CA của PIA.") from None

    token = _token(username, password)
    servers = region["servers"]["wg"]
    configs = []
    for index in range(count):
        key = X25519PrivateKey.generate()
        private_key = base64.b64encode(key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption(),
        )).decode("ascii")
        public_key = base64.b64encode(key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )).decode("ascii")
        offset = index % len(servers)
        candidates = (servers[offset:] + servers[:offset])[:3]
        configs.append(_generate_config(candidates, token, private_key, public_key, context))
    return configs


def _generate_config(servers, token, private_key, public_key, context):
    for server in servers:
        try:
            result, endpoint = _register(server, token, public_key, context)
            address = ipaddress.IPv4Interface(result["peer_ip"])
            dns = [str(ipaddress.ip_address(ip)) for ip in result["dns_servers"]]
            port = int(result["server_port"])
            peer_key = result["server_key"]
            if not dns or not 1 <= port <= 65535 or len(base64.b64decode(peer_key, validate=True)) != 32:
                raise ValueError("Invalid WireGuard parameters")
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
            continue
        return (
            f"[Interface]\nPrivateKey = {private_key}\nAddress = {address}\nDNS = {', '.join(dns)}\n\n"
            f"[Peer]\nPublicKey = {peer_key}\nAllowedIPs = 0.0.0.0/0\n"
            f"Endpoint = {endpoint}:{port}\n"
        )
    raise ValueError("Không đăng ký được khóa WireGuard với máy chủ PIA ở khu vực đã chọn.")
