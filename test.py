#!/usr/bin/env python3
import argparse
import hashlib
from cryptoauthlib import *
from common import *

ATCA_SUCCESS = 0x00

def init_device(iface='i2c', **kwargs):
    load_cryptoauthlib()
    cfg = eval('cfg_ateccx08a_{}_default()'.format(atca_names_map.get(iface)))

    if kwargs is not None:
        for k, v in kwargs.items():
            icfg = getattr(cfg.cfg, 'atca{}'.format(iface))
            setattr(icfg, k, int(v, 16))

    if iface == 'i2c' and check_if_rpi():
        cfg.cfg.atcai2c.bus = 1

    assert atcab_init(cfg) == ATCA_SUCCESS

def sign_digest(slot: int, digest32: bytes) -> bytes:
    sig = bytearray(64)  # r||s
    assert atcab_sign(slot, digest32, sig) == ATCA_SUCCESS
    return bytes(sig)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--iface", default="i2c", choices=["i2c", "hid"])
    p.add_argument("--slot", type=int, default=0)
    p.add_argument("--message", required=True, help="Message string (will be UTF-8 encoded)")
    p.add_argument("--address", help="I2C address hex, e.g. 0xC0 (optional)")
    args = p.parse_args()

    kwargs = {}
    if args.address:
        kwargs["address"] = args.address

    # Solidity: sha256(bytes(message))
    msg_bytes = args.message.encode("utf-8")
    digest = hashlib.sha256(msg_bytes).digest()

    init_device(args.iface, **kwargs)
    try:
        sig = sign_digest(args.slot, digest)
    finally:
        atcab_release()

    r = sig[:32]
    s = sig[32:]

    print("message:", args.message)
    print("sha256(message bytes): 0x" + digest.hex())
    print("r: 0x" + r.hex())
    print("s: 0x" + s.hex())
    print("r||s: 0x" + sig.hex())

if __name__ == "__main__":
    main()
