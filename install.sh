#!/bin/bash
set -e

REPO="ТВОЙ_НИК/hysteria-stealth"
VERSION="latest"

echo "=== Hysteria Stealth Installer ==="

# Detect OS
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)

case "$OS" in
    linux)  BINARY="hysteria-stealth-linux" ;;
    darwin) BINARY="hysteria-stealth-mac" ;;
    *)      echo "Unsupported OS: $OS"; exit 1 ;;
esac

# Download URL
if [ "$VERSION" = "latest" ]; then
    URL="https://github.com/$REPO/releases/latest/download/$BINARY"
else
    URL="https://github.com/$REPO/releases/download/$VERSION/$BINARY"
fi

echo "Downloading $URL..."
curl -L -o /usr/local/bin/hysteria-stealth "$URL"
chmod +x /usr/local/bin/hysteria-stealth

# Create config directory
mkdir -p /etc/hysteria-stealth

# Create default server config
cat > /etc/hysteria-stealth/server.yaml << EOF
listen: :443
tls:
  cert: /etc/hysteria-stealth/cert.pem
  key: /etc/hysteria-stealth/key.pem
auth:
  password: $(openssl rand -base64 16)
EOF

# Create systemd service
cat > /etc/systemd/system/hysteria-stealth.service << EOF
[Unit]
Description=Hysteria Stealth Server
After=network.target

[Service]
ExecStart=/usr/local/bin/hysteria-stealth server --config /etc/hysteria-stealth/server.yaml
Restart=always

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable hysteria-stealth
systemctl start hysteria-stealth

echo "=== Done! ==="
echo "Server running on port 443"
echo "Config: /etc/hysteria-stealth/server.yaml"
echo "Password: $(grep password /etc/hysteria-stealth/server.yaml | awk '{print \$2}')"
