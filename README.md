# GhostSub

GhostSub is a simple interactive subdomain discovery + safe scanning toolkit.

**Important**: Use this tool only on targets you have explicit written permission for.

## Features
- Passive subdomain discovery (amass, subfinder, assetfinder)
- Safe live check (HEAD-only using curl)
- Optional vulnerability scanning (nuclei, nmap) **requires explicit confirmation**
- Simple Markdown report generation

## Quickstart
1. Extract the repo and run:
   ```bash
   chmod +x ghostsub.sh install-deps.sh
   ./ghostsub.sh
   ```
2. Use menu options: Passive discovery -> Live check -> (if allowed) Vulnerability scan -> Generate report

## Install dependencies
Run `./install-deps.sh` (may require sudo) to install go, amass, subfinder, assetfinder, httpx, nuclei and other utilities.

## License
MIT
