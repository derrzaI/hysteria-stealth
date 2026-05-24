# Hysteria Stealth (Experimental)

**⚠️ Experimental — use at your own risk. This is a research project, not production-ready.**

A fork of Hysteria 2 with TCP fallback, padding obfuscation, silent mode, and built-in health checks. Survives aggressive DPI and active probing.

## Features
- QUIC + TCP fallback
- Padding obfuscation (Naive-style)
- Silent Mode
- Health checks
- Same config format as Hysteria 2

## Install
```bash
bash <(curl -Ls https://raw.githubusercontent.com/derrzaI/hysteria-stealth/main/install.sh)
