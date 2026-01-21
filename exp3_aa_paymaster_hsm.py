"""
Experiment 3: Account Abstraction (ERC-4337) + HSM + Paymaster

Sends UserOperations through Alchemy bundler with Paymaster sponsorship.
Message signed by ATECC608, UserOp signed by ATECC608.
Gas paid by Paymaster instead of Smart Account.
Calls submitSignedMessage() on target contract.

Variables:
- TX_COUNT: number of UserOperations
- MESSAGE_LENGTH: length of random message string
"""

import os
import json
import time
import random
import string
import hashlib
import re
from datetime import datetime
from dotenv import load_dotenv
import requests

from eth_abi import encode, decode
from eth_utils import keccak, to_checksum_address

from cryptoauthlib import *
from common import *

load_dotenv()

# =====================================================
# CONFIGURATION
# =====================================================

BUNDLER_URL = os.environ["BUNDLER_URL"]
RPC_URL = os.environ["RPC_URL"]

# ERC-4337 EntryPoint v0.6
ENTRYPOINT = "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789"

# Smart Account address (already deployed)
ACCOUNT = os.environ["ACCOUNT"]

# Paymaster address
PAYMASTER = "0x06Ea2c2E314A82D264458191a5D978392B604BdA"

# Target contract for submitSignedMessage
CONTRACT_ADDRESS = "0xe3C5B8A5A51484E7dEc20e3a8E5caa9b5Fd88D64"

# Experiment parameters
TX_COUNT = 30
MESSAGE_LENGTH = 1000  # 10, 100, or 1000

# ATECC608 configuration
ATECC_SLOT = 0
ATECC_I2C_ADDRESS = 0x6a
ATCA_SUCCESS = 0x00

# Output file
RESULTS_FILE = f"exp3_aa_paymaster_len{MESSAGE_LENGTH}.json"


# =====================================================
# JSON-RPC
# =====================================================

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


# =====================================================
# ABI ENCODING
# =====================================================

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


# =====================================================
# ENTRYPOINT HELPERS
# =====================================================

def eth_call_bytes(to_addr: str, data_bytes: bytes) -> bytes:
    res = rpc(
        RPC_URL,
        "eth_call",
        [{"to": to_checksum_address(to_addr), "data": "0x" + data_bytes.hex()}, "latest"],
    )
    return bytes.fromhex(res[2:])


def get_userop_hash(userop: dict) -> bytes:
    out = eth_call_bytes(ENTRYPOINT, abi_encode_get_userop_hash(userop))
    if len(out) != 32:
        raise RuntimeError(f"bad getUserOpHash output len={len(out)}")
    return out


def get_account_nonce() -> int:
    res = rpc(RPC_URL, "eth_call", [{
        "to": to_checksum_address(ACCOUNT),
        "data": "0x" + selector("nonce()").hex()
    }, "latest"])
    return int(res, 16)


# =====================================================
# ATECC608 HSM FUNCTIONS
# =====================================================

def init_atecc():
    load_cryptoauthlib()
    cfg = cfg_ateccx08a_i2c_default()
    cfg.cfg.atcai2c.bus = 1
    cfg.cfg.atcai2c.address = ATECC_I2C_ADDRESS
    status = atcab_init(cfg)
    if status != ATCA_SUCCESS:
        raise RuntimeError(f"atcab_init failed: {hex(status)}")


def atecc_sign_digest(slot: int, digest32: bytes) -> bytes:
    sig = bytearray(64)
    status = atcab_sign(slot, digest32, sig)
    if status != ATCA_SUCCESS:
        raise RuntimeError(f"atcab_sign failed: {hex(status)}")
    return bytes(sig)


def sign_digest_with_hsm(digest32: bytes) -> bytes:
    """Sign 32-byte digest with ATECC608, returns 64-byte signature (r||s)."""
    if len(digest32) != 32:
        raise ValueError("digest must be 32 bytes")
    init_atecc()
    try:
        return atecc_sign_digest(ATECC_SLOT, digest32)
    finally:
        atcab_release()


def sign_message_with_hsm(message: str) -> tuple[bytes, bytes]:
    """Sign message with ATECC608, returns (r, s) each 32 bytes."""
    digest = hashlib.sha256(message.encode("utf-8")).digest()
    sig = sign_digest_with_hsm(digest)
    return sig[:32], sig[32:]


def sign_userop_with_hsm(userop: dict) -> str:
    """Sign UserOp hash with ATECC608 for smart account verification."""
    userop_hash = get_userop_hash(userop)
    digest = hashlib.sha256(userop_hash).digest()
    sig_rs = sign_digest_with_hsm(digest)
    return "0x" + sig_rs.hex()


# =====================================================
# UTILITY FUNCTIONS
# =====================================================

def generate_random_message(length: int) -> str:
    chars = string.ascii_letters + string.digits
    return ''.join(random.choice(chars) for _ in range(length))


def wait_userop_receipt(userop_hash: str, poll_sec: float = 0.5, timeout_sec: float = 180.0):
    """Wait for UserOp receipt with faster polling."""
    t0 = time.time()
    while True:
        res = rpc_raw(BUNDLER_URL, "eth_getUserOperationReceipt", [userop_hash])
        if "result" in res and res["result"]:
            return res["result"]
        if time.time() - t0 > timeout_sec:
            raise TimeoutError("timeout waiting userop receipt")
        time.sleep(poll_sec)


# =====================================================
# MAIN EXPERIMENT
# =====================================================

def main():
    print("=" * 60)
    print("Experiment 3: Account Abstraction + HSM + Paymaster")
    print("=" * 60)
    print(f"RPC: {RPC_URL[:50]}...")
    print(f"Bundler: {BUNDLER_URL[:50]}...")
    print(f"EntryPoint: {ENTRYPOINT}")
    print(f"Smart Account: {ACCOUNT}")
    print(f"Paymaster: {PAYMASTER}")
    print(f"Target Contract: {CONTRACT_ADDRESS}")
    print(f"TX Count: {TX_COUNT}")
    print(f"Message Length: {MESSAGE_LENGTH}")
    print("=" * 60)
    
    # Get chain ID
    chain_id = int(rpc(RPC_URL, "eth_chainId", []), 16)
    print(f"Chain ID: {chain_id}")
    
    # Check current nonce
    current_nonce = get_account_nonce()
    print(f"Starting nonce: {current_nonce}")
    print("=" * 60)
    
    data = {
        "experiment": "exp3_aa_paymaster",
        "started_at": datetime.utcnow().isoformat(),
        "chain_id": chain_id,
        "entrypoint": ENTRYPOINT,
        "smart_account": ACCOUNT,
        "paymaster": PAYMASTER,
        "target_contract": CONTRACT_ADDRESS,
        "tx_count": TX_COUNT,
        "message_length": MESSAGE_LENGTH,
        "transactions": [],
        "summary": {}
    }
    
    total_gas_used = 0
    total_gas_cost_wei = 0
    total_time = 0
    total_msg_sign_time = 0
    total_userop_sign_time = 0
    successful = 0
    failed = 0
    
    for i in range(TX_COUNT):
        tx_data = {
            "index": i,
            "nonce": None,
            "message": None,
            "status": None,
            "userop_hash": None,
            "tx_hash": None,
            "block_number": None,
            "call_gas_limit": None,
            "verification_gas_limit": None,
            "pre_verification_gas": None,
            "actual_gas_used": None,
            "gas_cost_wei": None,
            "gas_cost_eth": None,
            "hsm_msg_sign_time_ms": None,
            "hsm_userop_sign_time_ms": None,
            "hsm_total_sign_time_ms": None,
            "tx_confirm_time_sec": None,
            "error": None
        }
        
        try:
            # Get fresh nonce before each UserOp
            current_nonce = get_account_nonce()
            tx_data["nonce"] = current_nonce
            
            # Generate random message
            message = generate_random_message(MESSAGE_LENGTH)
            tx_data["message"] = message
            
            # Sign message with HSM
            print(f"[{i+1}/{TX_COUNT}] HSM msg... ", end="", flush=True)
            t_msg_sign_start = time.time()
            r_msg, s_msg = sign_message_with_hsm(message)
            t_msg_sign_end = time.time()
            msg_sign_time_ms = (t_msg_sign_end - t_msg_sign_start) * 1000
            tx_data["hsm_msg_sign_time_ms"] = round(msg_sign_time_ms, 2)
            print(f"{msg_sign_time_ms:.0f}ms ", end="", flush=True)
            
            # Build calldata: execute(CONTRACT, 0, submitSignedMessage(...))
            inner_calldata = abi_encode_submit_signed_message(message, r_msg, s_msg)
            call_data_bytes = abi_encode_execute(CONTRACT_ADDRESS, 0, inner_calldata)
            
            # Get current gas prices (same formula as other experiments)
            block = rpc(RPC_URL, "eth_getBlockByNumber", ["latest", False])
            base_fee = int(block["baseFeePerGas"], 16)
            priority_fee = int(rpc(RPC_URL, "eth_maxPriorityFeePerGas", []), 16)
            # Minimum 2M wei for Arbitrum bundler
            priority_fee = max(priority_fee, 2_000_000)
            max_fee = int(base_fee * 1.5) + priority_fee  # 50% buffer on base fee
            
            # Build UserOp with Paymaster
            # paymasterAndData = paymaster address (20 bytes) + optional data
            # For VerifyingPaymaster, typically just the address is enough if no extra validation
            paymaster_and_data = PAYMASTER  # Just the address, no extra data
            
            userop = {
                "sender": to_checksum_address(ACCOUNT),
                "nonce": hex(current_nonce),
                "initCode": "0x",
                "callData": "0x" + call_data_bytes.hex(),
                "callGasLimit": hex(300_000),
                "verificationGasLimit": hex(100_000),  # Higher for paymaster verification
                "preVerificationGas": hex(64_000),
                "maxFeePerGas": hex(max_fee),
                "maxPriorityFeePerGas": hex(priority_fee),
                "paymasterAndData": paymaster_and_data,
                "signature": "0x" + ("00" * 64),
            }
            
            # Sign UserOp with HSM
            print(f"userop... ", end="", flush=True)
            t_userop_sign_start = time.time()
            userop["signature"] = sign_userop_with_hsm(userop)
            t_userop_sign_end = time.time()
            userop_sign_time_ms = (t_userop_sign_end - t_userop_sign_start) * 1000
            tx_data["hsm_userop_sign_time_ms"] = round(userop_sign_time_ms, 2)
            tx_data["hsm_total_sign_time_ms"] = round(msg_sign_time_ms + userop_sign_time_ms, 2)
            print(f"{userop_sign_time_ms:.0f}ms ", end="", flush=True)
            
            total_msg_sign_time += msg_sign_time_ms
            total_userop_sign_time += userop_sign_time_ms
            
            tx_data["call_gas_limit"] = int(userop["callGasLimit"], 16)
            tx_data["verification_gas_limit"] = int(userop["verificationGasLimit"], 16)
            tx_data["pre_verification_gas"] = int(userop["preVerificationGas"], 16)
            
            # Send UserOp with retry on replacement underpriced
            t_tx_start = time.time()
            max_retries = 5
            userop_hash = None
            
            for attempt in range(max_retries):
                try:
                    userop_hash = rpc(BUNDLER_URL, "eth_sendUserOperation", [userop, to_checksum_address(ENTRYPOINT)])
                    break
                except RuntimeError as e:
                    err_str = str(e)
                    if "replacement underpriced" in err_str and attempt < max_retries - 1:
                        # Extract required fees from error and bump by 50%
                        match_priority = re.search(r"currentMaxPriorityFee.*?0x([0-9a-fA-F]+)", err_str)
                        match_max = re.search(r"currentMaxFee.*?0x([0-9a-fA-F]+)", err_str)
                        if match_priority and match_max:
                            current_priority = int(match_priority.group(1), 16)
                            current_max = int(match_max.group(1), 16)
                            # Bump by 50% to replace
                            new_priority = int(current_priority * 1.5)
                            new_max = int(current_max * 1.5)
                            userop["maxPriorityFeePerGas"] = hex(new_priority)
                            userop["maxFeePerGas"] = hex(new_max)
                            # Re-sign with new fees
                            userop["signature"] = sign_userop_with_hsm(userop)
                            print(f"bump({attempt+1})... ", end="", flush=True)
                            continue
                    elif "already known" in err_str.lower():
                        # UserOp already in mempool - wait for it
                        print(f"already pending... ", end="", flush=True)
                        time.sleep(5)
                        continue
                    raise
            
            if userop_hash is None:
                raise RuntimeError("Failed to send UserOp after retries")
            
            tx_data["userop_hash"] = userop_hash
            t_sent = time.time()
            print(f"sent ({(t_sent-t_tx_start)*1000:.0f}ms) {userop_hash[:16]}... ", end="", flush=True)
            
            # Wait for receipt
            receipt = wait_userop_receipt(userop_hash)
            t_tx_end = time.time()
            confirm_time = t_tx_end - t_tx_start
            wait_time = t_tx_end - t_sent
            
            tx_receipt = receipt.get("receipt", {})
            tx_data["status"] = "success" if receipt.get("success", False) else "reverted"
            tx_data["tx_hash"] = tx_receipt.get("transactionHash")
            tx_data["block_number"] = int(tx_receipt.get("blockNumber", "0x0"), 16)
            tx_data["actual_gas_used"] = int(receipt.get("actualGasUsed", "0x0"), 16)
            
            effective_gas_price = int(tx_receipt.get("effectiveGasPrice", "0x0"), 16)
            tx_data["gas_cost_wei"] = tx_data["actual_gas_used"] * effective_gas_price
            tx_data["gas_cost_eth"] = tx_data["gas_cost_wei"] / 1e18
            tx_data["tx_confirm_time_sec"] = round(confirm_time, 2)
            
            total_gas_used += tx_data["actual_gas_used"]
            total_gas_cost_wei += tx_data["gas_cost_wei"]
            total_time += confirm_time
            
            if receipt.get("success", False):
                successful += 1
                print(f"OK blk={tx_data['block_number']} gas={tx_data['actual_gas_used']} wait={wait_time:.1f}s total={confirm_time:.1f}s")
            else:
                failed += 1
                print(f"REVERTED wait={wait_time:.1f}s")
                
        except Exception as e:
            tx_data["status"] = "error"
            tx_data["error"] = str(e)
            failed += 1
            print(f"ERROR: {e}")
        
        data["transactions"].append(tx_data)
        
        # Save intermediate
        with open(RESULTS_FILE, "w") as f:
            json.dump(data, f, indent=2)
    
    # Summary
    data["finished_at"] = datetime.utcnow().isoformat()
    data["summary"] = {
        "successful": successful,
        "failed": failed,
        "total_gas_used": total_gas_used,
        "total_gas_cost_wei": total_gas_cost_wei,
        "total_gas_cost_eth": total_gas_cost_wei / 1e18 if total_gas_cost_wei > 0 else 0,
        "avg_gas_per_tx": round(total_gas_used / successful, 2) if successful > 0 else 0,
        "avg_gas_cost_eth": (total_gas_cost_wei / successful) / 1e18 if successful > 0 else 0,
        "avg_hsm_msg_sign_time_ms": round(total_msg_sign_time / successful, 2) if successful > 0 else 0,
        "avg_hsm_userop_sign_time_ms": round(total_userop_sign_time / successful, 2) if successful > 0 else 0,
        "avg_hsm_total_sign_time_ms": round((total_msg_sign_time + total_userop_sign_time) / successful, 2) if successful > 0 else 0,
        "avg_tx_confirm_time_sec": round(total_time / successful, 2) if successful > 0 else 0,
        "total_time_sec": round(total_time, 2)
    }
    
    with open(RESULTS_FILE, "w") as f:
        json.dump(data, f, indent=2)
    
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Successful: {successful}/{TX_COUNT}")
    print(f"Failed: {failed}")
    print(f"Total gas: {total_gas_used:,}")
    print(f"Total cost (paid by paymaster): {data['summary']['total_gas_cost_eth']:.8f} ETH")
    print(f"Avg gas/tx: {data['summary']['avg_gas_per_tx']:.0f}")
    print(f"Avg HSM sign (msg): {data['summary']['avg_hsm_msg_sign_time_ms']:.2f} ms")
    print(f"Avg HSM sign (userop): {data['summary']['avg_hsm_userop_sign_time_ms']:.2f} ms")
    print(f"Avg HSM sign (total): {data['summary']['avg_hsm_total_sign_time_ms']:.2f} ms")
    print(f"Avg confirm: {data['summary']['avg_tx_confirm_time_sec']:.2f} sec")
    print(f"Output: {RESULTS_FILE}")


if __name__ == "__main__":
    main()