# Hysteria Stealth (Experimental)
**⚠️ Experimental research project. Not production-ready. Use at your own risk.**
A modified Hysteria 2 with TCP fallback, padding obfuscation, and silent mode.
## Quick Install
bash <(curl -Ls https://raw.githubusercontent.com/derrzaI/hysteria-stealth/main/install.sh)
## Build
git clone https://github.com/derrzaI/hysteria-stealth.git && cd hysteria-stealth && go build ./core/...
## Usage
Server: ./hysteria-stealth server --config server.yaml
Client: ./hysteria-stealth client --config client.yaml
## Credits
Forked from apernet/hysteria. MIT license.
