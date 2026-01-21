#!/usr/bin/env bash
set -euo pipefail

# ========= CONFIG =========
# export DIST_LOGGER="0xPASTE_DISTANCE_LOGGER_ADDRESS"

export ATECC_IFACE="i2c"

# Python binary
PYTHON_BIN="python3"

# Script
SCRIPT="sensor_reader.py"
# ==========================

echo "=== Sensor AA Runner ==="
#echo "DistanceLogger: $DIST_LOGGER"
#echo "ATECC iface:    $ATECC_IFACE"
echo

# --- sanity checks ---
command -v $PYTHON_BIN >/dev/null || { echo "python3 not found"; exit 1; }
[ -f "$SCRIPT" ] || { echo "$SCRIPT not found"; exit 1; }

if [ "$ATECC_IFACE" = "i2c" ]; then
  if [ ! -e /dev/i2c-1 ]; then
    echo "ERROR: /dev/i2c-1 not found. Enable I2C in raspi-config."
    exit 1
  fi
fi

echo "Starting sensor reader..."
echo "------------------------"

exec $PYTHON_BIN "$SCRIPT"
