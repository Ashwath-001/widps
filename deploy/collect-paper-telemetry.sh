#!/usr/bin/env bash
# Collect live Raspberry Pi 5 / ARM64 hardware, throughput, memory, and benchmark telemetry
# for the WCSC 2027 Springer camera-ready paper revision.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "=== 1. HARDWARE & ADAPTER INVENTORY ==="
uname -a
lscpu | grep -E "Model name|Architecture|CPU\(s\)|CPU max MHz" || true
free -m
iw dev || true
lsusb | grep -iE "wireless|atheros|realtek|ralink|mediatek|wifi|802\.11" || lsusb
if [ -f /sys/class/thermal/thermal_zone0/temp ]; then
  awk '{printf "SoC Temp: %.1f C\n", $1/1000}' /sys/class/thermal/thermal_zone0/temp
fi

echo
echo "=== 2. LIVE WIDPS SERVICE, BINARY & MEMORY FOOTPRINT ==="
ls -lh widps-backend/target/release/widps || true
systemctl status widps --no-pager | head -n 18 || true
ps -eo pid,ppid,comm,%cpu,rss,vsz,etimes,args | awk 'NR==1 || /widps|inference\.py|nginx/'
journalctl -u widps -n 25 --no-pager | tail -n 15 || true

echo
echo "=== 3. LIVE API STATUS & INTEGRITY CHECK ==="
curl -sk https://127.0.0.1/healthz || echo "healthz unreachable"
echo

echo
echo "=== 4. RUST RELEASE-MODE RULE PIPELINE BENCHMARK (ARM64) ==="
if [ -f "$HOME/.cargo/env" ]; then
  # shellcheck source=/dev/null
  source "$HOME/.cargo/env"
fi
(cd widps-backend && cargo test --release -- rule_pipeline_latency_and_scenario_eval --nocapture)

echo
echo "=== 5. PYTHON ML / ONNX EDGE BENCHMARK (ARM64) ==="
if [ -x ml/.venv/bin/python ]; then
  ml/.venv/bin/python ml/bench_pi5_live.py || echo "Run scp/extract_mgmt_features first if ml/output_mgmt is missing."
else
  echo "ml/.venv missing"
fi
