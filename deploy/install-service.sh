#!/bin/bash
# ============================================================================
# WIDPS Systemd Service Installer
# ============================================================================
# Installs WIDPS as a system daemon that starts on boot.
#
# Usage: sudo bash deploy/install-service.sh
# ============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
SERVICE_FILE="$SCRIPT_DIR/widps.service"
USER=$(logname 2>/dev/null || echo "pi")

if [ "$EUID" -ne 0 ]; then
    echo "[ERROR] Run with sudo: sudo bash deploy/install-service.sh"
    exit 1
fi

echo "[1/4] Configuring service for user '$USER' at '$PROJECT_DIR'..."
sed "s|/home/ashh/widps|$PROJECT_DIR|g" "$SERVICE_FILE" > /etc/systemd/system/widps.service

echo "[2/4] Systemd unit installed at /etc/systemd/system/widps.service"

# Create unprivileged service account and data directories
echo "[3/4] Creating unprivileged 'widps' user and data directories..."
id -u widps >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d "$PROJECT_DIR/widps-backend" widps
mkdir -p "$PROJECT_DIR/widps-backend/data/logs" "$PROJECT_DIR/widps-backend/data/honeypot_forensics" "$PROJECT_DIR/widps-backend/data/archive"
chmod o+x "$(dirname "$PROJECT_DIR")" "$PROJECT_DIR"
chmod -R a+rX "$PROJECT_DIR/ml"
chmod a+rx "$PROJECT_DIR/widps-backend/target" "$PROJECT_DIR/widps-backend/target/release" 2>/dev/null || true
chown -R widps:widps "$PROJECT_DIR/widps-backend/data" "$PROJECT_DIR/widps-backend/config" "$PROJECT_DIR/ml/output_mgmt"
chown widps:widps "$PROJECT_DIR/widps-backend"

# Enable and start
echo "[4/4] Enabling service..."
systemctl daemon-reload
systemctl enable widps.service

echo ""
echo "============================================"
echo " WIDPS Service Installed!"
echo "============================================"
echo ""
echo " Commands:"
echo "   sudo systemctl start widps     # Start now"
echo "   sudo systemctl stop widps      # Stop"
echo "   sudo systemctl restart widps   # Restart"
echo "   sudo systemctl status widps    # Check status"
echo "   journalctl -u widps -f         # View live logs"
echo ""
echo " The service will auto-start on every boot."
echo ""
