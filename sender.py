import os
import time
import json
import hashlib
import requests

from eth_abi import encode, decode
from eth_utils import keccak, to_checksum_address

from dotenv import load_dotenv
from cryptoauthlib import *
from common import *

load_dotenv()

CHAIN_ID = 42161
ENTRYPOINT = "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789"
ACCOUNT = os.environ["ACCOUNT"]
TESTER = os.environ.get("DIST_LOGGER", "0xe3C5B8A5A51484E7dEc20e3a8E5caa9b5Fd88D64")

RPC_URL = os.environ["RPC_URL"]
BUNDLER_URL = os.environ["BUNDLER_URL"]

ATECC_SLOT = 0
ATECC_IFACE = os.environ.get("ATECC_IFACE", "i2c")
ATCA_SUCCESS = 0x00


def rpc(url: str, method: str, params):
    r = requests.post(
        url,
        headers={"content-type": "application/json"},
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
        timeout=30,
    )
    j = r.json()
    if "error" in j:
        raise RuntimeError(f"{method} error: {j['error']}")
    return j["result"]


def rpc_raw(url: str, method: str, params):
    r = requests.post(
        url,
        headers={"content-type": "application/json"},
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
        timeout=30,
    )
    return r.json()


def selector(sig: str) -> bytes:
    return keccak(text=sig)[:4]


def abi_encode_execute(dest: str, value_wei: int, data: bytes) -> bytes:
    sel = selector("execute(address,uint256,bytes)")
    args = encode(["address", "uint256", "bytes"], [to_checksum_address(dest), value_wei, data])
    return sel + args


def abi_encode_submit_signed_message(message: str, r: bytes, s: bytes) -> bytes:
    sel = selector("submitSignedMessage(string,bytes32,bytes32)")
    args = encode(["string", "bytes32", "bytes32"], [message, r, s])
    return sel + args


def eth_call_bytes(to_addr: str, data_bytes: bytes) -> bytes:
    res = rpc(
        RPC_URL,
        "eth_call",
        [{"to": to_checksum_address(to_addr), "data": "0x" + data_bytes.hex()}, "latest"],
    )
    return bytes.fromhex(res[2:])


def abi_encode_get_userop_hash(userop: dict) -> bytes:
    sel = selector("getUserOpHash((address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes))")
    tup = (
        to_checksum_address(userop["sender"]),
        int(userop["nonce"], 16),
        bytes.fromhex(userop["initCode"][2:]),
        bytes.fromhex(userop["callData"][2:]),
        int(userop["callGasLimit"], 16),
        int(userop["verificationGasLimit"], 16),
        int(userop["preVerificationGas"], 16),
        int(userop["maxFeePerGas"], 16),
        int(userop["maxPriorityFeePerGas"], 16),
        bytes.fromhex(userop["paymasterAndData"][2:]),
        bytes.fromhex(userop["signature"][2:]),
    )
    args = encode(["(address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes)"], [tup])
    return sel + args


def get_userop_hash(userop: dict) -> bytes:
    out = eth_call_bytes(ENTRYPOINT, abi_encode_get_userop_hash(userop))
    if len(out) != 32:
        raise RuntimeError(f"bad getUserOpHash output len={len(out)}")
    return out


def abi_encode_simulate_validation(userop: dict) -> bytes:
    sel = selector("simulateValidation((address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes))")
    tup = (
        to_checksum_address(userop["sender"]),
        int(userop["nonce"], 16),
        bytes.fromhex(userop["initCode"][2:]),
        bytes.fromhex(userop["callData"][2:]),
        int(userop["callGasLimit"], 16),
        int(userop["verificationGasLimit"], 16),
        int(userop["preVerificationGas"], 16),
        int(userop["maxFeePerGas"], 16),
        int(userop["maxPriorityFeePerGas"], 16),
        bytes.fromhex(userop["paymasterAndData"][2:]),
        bytes.fromhex(userop["signature"][2:]),
    )
    args = encode(["(address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes)"], [tup])
    return sel + args


def decode_validation_result(revert_data_hex: str):
    if revert_data_hex.startswith("0x"):
        revert_data_hex = revert_data_hex[2:]
    sel = revert_data_hex[:8]
    if sel != "e0cff05f":
        raise RuntimeError(f"unexpected simulateValidation selector: 0x{sel}")

    payload = bytes.fromhex(revert_data_hex[8:])
    (returnInfo, senderInfo, factoryInfo, paymasterInfo) = decode(
        [
            "(uint256,uint256,bool,uint48,uint48,bytes)",
            "(uint256,uint256)",
            "(uint256,uint256)",
            "(uint256,uint256)",
        ],
        payload,
    )
    preOpGas, prefund, sigFailed, validAfter, validUntil, payCtx = returnInfo
    return {
        "preOpGas": preOpGas,
        "prefund": prefund,
        "sigFailed": bool(sigFailed),
        "validAfter": validAfter,
        "validUntil": validUntil,
        "paymasterContextLen": len(payCtx),
        "senderStake": senderInfo[0],
        "senderUnstakeDelay": senderInfo[1],
    }


def simulate_validation_debug(userop: dict):
    data = abi_encode_simulate_validation(userop)
    resp = rpc_raw(RPC_URL, "eth_call", [{"to": to_checksum_address(ENTRYPOINT), "data": "0x" + data.hex()}, "latest"])
    if "error" not in resp:
        return {"note": "simulateValidation did not revert (unexpected)"}
    err = resp["error"]
    rev = err.get("data")
    if not isinstance(rev, str) or not rev.startswith("0x"):
        raise RuntimeError(f"simulateValidation error (no revert data): {err}")
    return decode_validation_result(rev)


def init_atecc(iface: str = "i2c"):
    load_cryptoauthlib()
    cfg = eval("cfg_ateccx08a_{}_default()".format(atca_names_map.get(iface)))
    if iface == "i2c" and check_if_rpi():
        cfg.cfg.atcai2c.bus = 1
        cfg.cfg.atcai2c.address = 0x6a
    assert atcab_init(cfg) == ATCA_SUCCESS


def atecc_sign_digest(slot: int, digest32: bytes) -> bytes:
    sig = bytearray(64)
    assert atcab_sign(slot, digest32, sig) == ATCA_SUCCESS
    return bytes(sig)


def sign_digest_with_atecc(digest32: bytes) -> bytes:
    if len(digest32) != 32:
        raise ValueError("digest must be 32 bytes")
    init_atecc(ATECC_IFACE)
    try:
        return atecc_sign_digest(ATECC_SLOT, digest32)
    finally:
        atcab_release()


def sign_userop_with_atecc(userop: dict) -> str:
    userop_hash = get_userop_hash(userop)
    digest = hashlib.sha256(userop_hash).digest()
    sig_rs = sign_digest_with_atecc(digest)
    return "0x" + sig_rs.hex()


def get_account_nonce() -> int:
    res = rpc(RPC_URL, "eth_call", [{
        "to": to_checksum_address(ACCOUNT),
        "data": "0x" + selector("nonce()").hex()
    }, "latest"])
    return int(res, 16)


def estimate_userop_gas(userop: dict) -> dict:
    return rpc(BUNDLER_URL, "eth_estimateUserOperationGas", [userop, to_checksum_address(ENTRYPOINT)])


def send_distance(distance_cm: float, debug: bool = True) -> str:
    if not TESTER:
        raise RuntimeError("Set env TESTER (P256RIP7212Tester address)")

    nonce_int = get_account_nonce()

    ts = int(time.time())
    message = f"dist_cm={distance_cm:.2f};ts={ts}"

    msg_digest = hashlib.sha256(message.encode("utf-8")).digest()
    sig_msg = sign_digest_with_atecc(msg_digest)
    r_msg = sig_msg[:32]
    s_msg = sig_msg[32:]

    tester_calldata = abi_encode_submit_signed_message(message, r_msg, s_msg)
    print(message, r_msg.hex(), s_msg.hex())

    call_data_bytes = abi_encode_execute(TESTER, 0, tester_calldata)

    userop = {
        "sender": to_checksum_address(ACCOUNT),
        "nonce": hex(nonce_int),
        "initCode": "0x",
        "callData": "0x" + call_data_bytes.hex(),
        "callGasLimit": hex(300_000),
        "verificationGasLimit": hex(60_000),
        "preVerificationGas": hex(60_000),
        "maxFeePerGas": hex(200_000_000),
        "maxPriorityFeePerGas": hex(200_000_000),
        "paymasterAndData": "0x",
        "signature": "0x" + ("00" * 64),
    }

    userop["signature"] = sign_userop_with_atecc(userop)

    uoh = rpc(BUNDLER_URL, "eth_sendUserOperation", [userop, to_checksum_address(ENTRYPOINT)])
    return uoh


def wait_userop_receipt(userop_hash: str, poll_sec: float = 2.0, timeout_sec: float = 180.0):
    t0 = time.time()
    while True:
        rec = rpc(BUNDLER_URL, "eth_getUserOperationReceipt", [userop_hash])
        if rec:
            return rec
        if time.time() - t0 > timeout_sec:
            raise TimeoutError("timeout waiting userop receipt")
        time.sleep(poll_sec)
