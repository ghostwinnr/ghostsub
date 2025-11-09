#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULTS_DIR="$BASE_DIR/results"
mkdir -p "$RESULTS_DIR"
TOOLNAME="ghostsub"
VERSION="1.0"

function header() {
  clear
  cat <<'EOF'
 ██████╗ ██╗  ██╗ ██████╗███████╗███████╗██████╗ ██╗   ██╗
██╔═══██╗██║  ██║██╔════╝██╔════╝██╔════╝██╔══██╗╚██╗ ██╔╝
██║   ██║███████║██║     █████╗  █████╗  ██████╔╝ ╚████╔╝ 
██║   ██║██╔══██║██║     ██╔══╝  ██╔══╝  ██╔══██╗  ╚██╔╝  
╚██████╔╝██║  ██║╚██████╗███████╗███████╗██║  ██║   ██║   
 ╚═════╝ ╚═╝  ╚═╝ ╚═════╝╚══════╝╚══════╝╚═╝  ╚═╝   ╚═╝   

GhostSub - Subdomain discovery + safe scanning (v1.0)
EOF
  echo
}

function usage() {
  echo "Usage: ./ghostsub.sh"
  echo "Then choose actions from the interactive menu."
  exit 0
}

function ensure_tools() {
  local miss=()
  for t in amass subfinder assetfinder httpx nuclei nmap curl jq; do
    if ! command -v "$t" >/dev/null 2>&1; then
      miss+=("$t")
    fi
  done
  if [ ${#miss[@]} -ne 0 ]; then
    echo "[!] Eksik araçlar bulundu: ${miss[*]}"
    echo "    Lütfen 'install-deps.sh' çalıştırarak gerekli araçları kur."
    sleep 2
  fi
}

function get_target() {
  read -rp "Hedef domain (örn: example.com): " TARGET
  TARGET="${TARGET##*( )}"
  if [[ -z "$TARGET" ]]; then
    echo "Hedef belirtilmedi."
    return 1
  fi
  OUTDIR="$RESULTS_DIR/$TARGET"
  mkdir -p "$OUTDIR"
  echo "$TARGET" > "$OUTDIR/.target"
}

function passive_discovery() {
  get_target || return
  echo "[+] Passive discovery başlıyor..."
  OUTDIR="$RESULTS_DIR/$TARGET"
  SUBS_RAW="$OUTDIR/subdomains_raw.txt"
  : > "$SUBS_RAW"
  if command -v amass >/dev/null 2>&1; then
    echo "[*] amass (passive) çalıştırılıyor..."
    amass enum -passive -d "$TARGET" -o "$OUTDIR/amass.txt" 2>/dev/null || true
    cat "$OUTDIR/amass.txt" >> "$SUBS_RAW" 2>/dev/null || true
  fi
  if command -v subfinder >/dev/null 2>&1; then
    echo "[*] subfinder çalıştırılıyor..."
    subfinder -silent -d "$TARGET" -o "$OUTDIR/subfinder.txt" 2>/dev/null || true
    cat "$OUTDIR/subfinder.txt" >> "$SUBS_RAW" 2>/dev/null || true
  fi
  if command -v assetfinder >/dev/null 2>&1; then
    echo "[*] assetfinder çalıştırılıyor..."
    assetfinder --subs-only "$TARGET" > "$OUTDIR/assetfinder.txt" 2>/dev/null || true
    cat "$OUTDIR/assetfinder.txt" >> "$SUBS_RAW" 2>/dev/null || true
  fi
  # normalize
  SUBS_CLEAN="$OUTDIR/subdomains.txt"
  cat "$SUBS_RAW" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$' | sort -u > "$SUBS_CLEAN"
  echo "[+] Passive discovery tamam. $(wc -l < "$SUBS_CLEAN") subdomain bulundu."
  ls -la "$SUBS_CLEAN"
}

function live_check_safe() {
  get_target || return
  OUTDIR="$RESULTS_DIR/$TARGET"
  SUBS="$OUTDIR/subdomains.txt"
  if [ ! -f "$SUBS" ]; then
    echo "[!] Önce passive discovery yapmalısın."
    return 1
  fi
  LIVE="$OUTDIR/live.txt"
  : > "$LIVE"
  echo "[+] Live check (HEAD-only, non-intrusive) başlatılıyor..."
  while read -r host; do
    host=$(echo "$host" | sed 's#https\?://##' | sed 's:/$::')
    code=$(curl -I -m 6 -s --connect-timeout 5 "https://$host" -o /dev/null -w "%{http_code}" || echo "")
    scheme="https"
    if [ -z "$code" ] || [ "$code" = "000" ]; then
      code=$(curl -I -m 6 -s --connect-timeout 5 "http://$host" -o /dev/null -w "%{http_code}" || echo "")
      scheme="http"
    fi
    if [ -n "$code" ]; then
      printf "%s %s %s\n" "$scheme://$host" "$code" "$(date -Iseconds)" >> "$LIVE"
    else
      printf "%s %s %s\n" "http(s)://$host" "NO_RESP" "$(date -Iseconds)" >> "$LIVE"
    fi
  done < "$SUBS"
  echo "[+] Live check tamamlandı. Kaydedildi: $LIVE"
  sed -n '1,120p' "$LIVE"
}

function vuln_scan_prompt() {
  get_target || return
  OUTDIR="$RESULTS_DIR/$TARGET"
  LIVE="$OUTDIR/live.txt"
  if [ ! -f "$LIVE" ]; then
    echo "[!] Önce live check yapmalısın."
    return 1
  fi
  echo "!!! ÖNEMLİ !!!"
  echo "Bu adım daha intrusiv olabilir (nuclei, nmap)."
  echo "Hedef için **yazılı izin** olduğunu ve hiçbir dosya/servisi değiştirmeyeceğini onaylıyor musun?"
  read -rp "Onaylamak için 'yes' yaz: " CONFIRM
  if [[ "$CONFIRM" != "yes" ]]; then
    echo "Onay verilmedi. İşlem iptal edildi."
    return 1
  fi
  echo "Seçenekler:\n 1) nuclei (varsayılan templates)\n 2) nmap quick\n 3) both\n 4) cancel"
  read -rp "Seçiminiz (1/2/3/4): " CHOICE
  case "$CHOICE" in
    1) run_nuclei;;
    2) run_nmap;;
    3) run_nuclei; run_nmap;;
    *) echo "İptal edildi.";;
  esac
}

function run_nuclei() {
  OUTDIR="$RESULTS_DIR/$TARGET"
  LIVE="$OUTDIR/live.txt"
  echo "[*] nuclei taraması başlatılıyor (JSONL çıktı)..."
  # use -j for JSONL; fallback to text if unsupported
  if nuclei -version >/dev/null 2>&1; then
    cat "$LIVE" | awk '{print $1}' | sed 's#https?://##' | nuclei -list - -j -o "$OUTDIR/nuclei-results.jsonl" 2>"$OUTDIR/nuclei.err" || true
    if [ -s "$OUTDIR/nuclei-results.jsonl" ]; then
      echo "[+] nuclei sonuçları kaydedildi: $OUTDIR/nuclei-results.jsonl"
    else
      echo "[!] nuclei JSONL çıkışı yok, düz text fallback alınıyor..."
      cat "$LIVE" | awk '{print $1}' | sed 's#https?://##' | nuclei -list - -o "$OUTDIR/nuclei-results.txt" 2>>"$OUTDIR/nuclei.err" || true
      echo "[+] nuclei text sonucu: $OUTDIR/nuclei-results.txt"
    fi
  else
    echo "[!] nuclei yüklü değil veya PATH'te değil."
  fi
}

function run_nmap() {
  OUTDIR="$RESULTS_DIR/$TARGET"
  LIVE="$OUTDIR/live.txt"
  HOSTS_FILE="$OUTDIR/live_hosts.txt"
  awk '{print $1}' "$LIVE" | sed -E 's#https?://##' | sed 's/:.*$//' | sort -u > "$HOSTS_FILE"
  if [ -s "$HOSTS_FILE" ]; then
    echo "[*] nmap quick scan başlatılıyor (sS -sV -Pn) ..."
    nmap -sS -sV -Pn -iL "$HOSTS_FILE" -oX "$OUTDIR/nmap.xml" || true
    echo "[+] nmap sonucu: $OUTDIR/nmap.xml"
  else
    echo "[!] canlı host listesi boş; nmap atlanıyor."
  fi
}

function generate_report() {
  get_target || return
  OUTDIR="$RESULTS_DIR/$TARGET"
  if command -v python3 >/dev/null 2>&1; then
    python3 "$BASE_DIR/report_generator.py" "$OUTDIR" || true
  else
    echo "[!] python3 bulunamadı; rapor üretilemiyor."
  fi
}

function show_results() {
  get_target || return
  OUTDIR="$RESULTS_DIR/$TARGET"
  ls -la "$OUTDIR" || true
  echo "------- sample output (first 50 lines of report if exists) -------"
  if [ -f "$OUTDIR/report.md" ]; then
    sed -n '1,60p' "$OUTDIR/report.md"
  fi
}

# interactive menu
ensure_tools
while true; do
  header
  echo "GhostSub v$VERSION"
  echo "1) Passive subdomain discovery (amass/subfinder/assetfinder)"
  echo "2) Live check (HEAD-only, non-intrusive)"
  echo "3) Vulnerability scan (nuclei/nmap) — REQUIRES explicit 'yes' confirmation"
  echo "4) Generate report (report_generator.py)"
  echo "5) Show results folder"
  echo "6) Install dependencies (install-deps.sh)"
  echo "7) Exit"
  echo
  read -rp "Seçiminiz: " CH
  case "$CH" in
    1) passive_discovery; read -rp "Devam için Enter" tmp;;
    2) live_check_safe; read -rp "Devam için Enter" tmp;;
    3) vuln_scan_prompt; read -rp "Devam için Enter" tmp;;
    4) generate_report; read -rp "Devam için Enter" tmp;;
    5) show_results; read -rp "Devam için Enter" tmp;;
    6) bash install-deps.sh; read -rp "Devam için Enter" tmp;;
    7) echo "Çıkılıyor..."; exit 0;;
    *) echo "Geçersiz seçim"; sleep 1;;
  esac
done
