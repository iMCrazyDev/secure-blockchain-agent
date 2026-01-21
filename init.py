#!/usr/bin/env python3
"""
ATECC608 Initial Setup Utility

Use this script to inspect and configure ATECC608 device for the first time.
Reads config zone, checks private methods available in the library.
"""
import board
import busio
import time
from adafruit_atecc.adafruit_atecc import ATECC

i2c = busio.I2C(board.SCL, board.SDA)
dev = ATECC(i2c, address=0x60, debug=False)

def wake():
    try:
        dev.wakeup()
    except:
        pass
    time.sleep(0.02)

print("=== Private methods ===")
for name in sorted(dir(dev)):
    if name.startswith('_') and not name.startswith('__'):
        print(f"  {name}")

print("\n=== Reading config zone ===")
wake()

# Config zone = zone 0, 128 bytes (4 blocks of 32 bytes)
if hasattr(dev, '_read'):
    try:
        import inspect
        print("_read signature:", inspect.signature(dev._read))
    except Exception as e:
        print("_read inspect ERROR:", e)

    # Try reading first config block
    try:
        wake()
        data = dev._read(0, 0, 32)  # zone=0 (config), addr=0, len=32
        print("config[0:32]:", data.hex() if data else data)
    except Exception as e:
        print("_read ERROR:", e)

print("\n=== Library source path ===")
import adafruit_atecc
print("Path:", adafruit_atecc.__file__)
