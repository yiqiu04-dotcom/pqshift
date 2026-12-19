#!/bin/bash
# Lightsail launch script (Amazon Linux 2023): installs Python + Caddy, runs PQShift as a systemd service.
# App code is uploaded afterwards via scp to /opt/pqshift.
set -eux
dnf -y install python3.11 python3.11-pip tar
fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
echo '/swapfile none swap sw 0 0' >> /etc/fstab
curl -fsSL -o /usr/local/bin/caddy "https://caddyserver.com/api/download?os=linux&arch=amd64"
chmod +x /usr/local/bin/caddy
useradd --system --home /opt/pqshift --shell /sbin/nologin pqshift || true
useradd --system --home /var/lib/caddy --create-home --shell /sbin/nologin caddy || true
mkdir -p /opt/pqshift /etc/caddy
chown pqshift:pqshift /opt/pqshift
echo ':80 {
	encode gzip
	reverse_proxy 127.0.0.1:8787
}' > /etc/caddy/Caddyfile
touch /var/lib/cloud/pqshift-bootstrap-done
