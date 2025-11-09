#!/usr/bin/env bash
set -euo pipefail
echo "[+] Installing common dependencies (may need sudo)..."

if ! command -v go >/dev/null 2>&1; then
  echo "Installing golang..."
  sudo apt update
  sudo apt install -y golang-go
fi
sudo apt update
sudo apt install -y git curl wget jq nmap python3-pip build-essential unzip

# install projectdiscovery tools via go
export PATH="$HOME/go/bin:$PATH"
mkdir -p "$HOME/go/bin"
echo "Installing amass, subfinder, assetfinder, httpx, nuclei..."
GO111MODULE=on go install -v github.com/OWASP/Amass/v3/...@latest || true
GO111MODULE=on go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest || true
go install github.com/tomnomnom/assetfinder@latest || true
GO111MODULE=on go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest || true
GO111MODULE=on go install -v github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest || true
echo 'export PATH="$HOME/go/bin:$PATH"' >> ~/.profile
echo "[+] Done. Remember to 'source ~/.profile' or reopen your shell to update PATH."
