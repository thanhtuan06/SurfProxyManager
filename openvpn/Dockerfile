FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends openvpn iptables iproute2 microsocks tinyproxy-bin python3 && rm -rf /var/lib/apt/lists/*
COPY worker.py /usr/local/lib/surfproxy-worker.py
ENTRYPOINT ["python3", "-u", "/usr/local/lib/surfproxy-worker.py"]
