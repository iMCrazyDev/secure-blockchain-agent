"""
Experiment 1: EOA + HSM (ATECC608) Smart Contract Interaction

Sends transactions from EOA to smart contract calling submitSignedMessage().
Message is signed by ATECC608 hardware security module.

Variables:
- TX_COUNT: number of transactions
- MESSAGE_LENGTH: length of random message string
"""

import os
import json
import time
import random
import string
import hashlib
from datetime import datetime
from dotenv import load_dotenv
from web3 import Web3
from eth_abi import encode
from eth_utils import keccak

from cryptoauthlib import *
from common import *

load_dotenv()

# =====================================================
# CONFIGURATION
# =====================================================

PRIVATE_KEY = os.environ["PRIVATE_KEY"]
RPC_URL = os.environ["RPC_URL"]

# Smart contract address
CONTRACT_ADDRESS = "0xe3C5B8A5A51484E7dEc20e3a8E5caa9b5Fd88D64"

# Experiment parameters
TX_COUNT = 30
MESSAGE_LENGTH = 10  # 10, 100, or 1000

# ATECC608 configuration
ATECC_SLOT = 0
ATECC_I2C_ADDRESS = 0x6a
ATCA_SUCCESS = 0x00

# Output file
RESULTS_FILE = f"exp1_eoa_hsm_len{MESSAGE_LENGTH}.json"


# =====================================================
# ABI ENCODING
# =====================================================

def selector(sig: str) -> bytes:
    return keccak(text=sig)[:4]


def abi_encode_submit_signed_message(message: str, r: bytes, s: bytes) -> bytes:
    sel = selector("submitSignedMessage(string,bytes32,bytes32)")
    args = encode(["string", "bytes32", "bytes32"], [message, r, s])
    return sel + args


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


def sign_message_with_hsm(message: str) -> tuple[bytes, bytes]:
    """Sign message with ATECC608, returns (r, s) each 32 bytes."""
    digest = hashlib.sha256(message.encode("utf-8")).digest()
    init_atecc()
    try:
        sig = atecc_sign_digest(ATECC_SLOT, digest)
        return sig[:32], sig[32:]
    finally:
        atcab_release()


# =====================================================
# UTILITY FUNCTIONS
# =====================================================

def generate_random_message(length: int) -> str:
    chars = string.ascii_letters + string.digits
    return ''.join(random.choice(chars) for _ in range(length))


# =====================================================
# MAIN EXPERIMENT
# =====================================================

def main():
    w3 = Web3(Web3.HTTPProvider(RPC_URL))
    account = w3.eth.account.from_key(PRIVATE_KEY)
    contract_addr = Web3.to_checksum_address(CONTRACT_ADDRESS)
    
    print("=" * 60)
    print("Experiment 1: EOA + HSM Smart Contract Calls")
    print("=" * 60)
    print(f"Chain ID: {w3.eth.chain_id}")
    print(f"Sender: {account.address}")
    print(f"Contract: {contract_addr}")
    print(f"Balance: {w3.eth.get_balance(account.address) / 1e18:.6f} ETH")
    print(f"TX Count: {TX_COUNT}")
    print(f"Message Length: {MESSAGE_LENGTH}")
    print("=" * 60)
    
    # Check for pending transactions and get starting nonce
    pending_nonce = w3.eth.get_transaction_count(account.address, 'pending')
    latest_nonce = w3.eth.get_transaction_count(account.address, 'latest')
    if pending_nonce != latest_nonce:
        print(f"WARNING: {pending_nonce - latest_nonce} pending tx in mempool!")
        print("Waiting for them to clear...")
        while w3.eth.get_transaction_count(account.address, 'pending') != w3.eth.get_transaction_count(account.address, 'latest'):
            time.sleep(1)
        print("Mempool clear.")
    
    # Local nonce tracking - no more RPC race conditions
    current_nonce = w3.eth.get_transaction_count(account.address, 'latest')
    print(f"Starting nonce: {current_nonce}")
    
    data = {
        "experiment": "exp1_eoa_hsm",
        "started_at": datetime.utcnow().isoformat(),
        "chain_id": w3.eth.chain_id,
        "sender": account.address,
        "contract": contract_addr,
        "tx_count": TX_COUNT,
        "message_length": MESSAGE_LENGTH,
        "transactions": [],
        "summary": {}
    }
    
    total_gas_used = 0
    total_gas_cost_wei = 0
    total_time = 0
    total_sign_time = 0
    successful = 0
    failed = 0
    
    for i in range(TX_COUNT):
        tx_data = {
            "index": i,
            "nonce": None,
            "message": None,
            "status": None,
            "tx_hash": None,
            "block_number": None,
            "gas_limit": None,
            "gas_used": None,
            "gas_price_gwei": None,
            "gas_cost_wei": None,
            "gas_cost_eth": None,
            "hsm_sign_time_ms": None,
            "tx_confirm_time_sec": None,
            "error": None
        }
        
        try:
            # Use local nonce tracking
            nonce = current_nonce
            tx_data["nonce"] = nonce
            
            # Generate random message
            message = generate_random_message(MESSAGE_LENGTH)
            tx_data["message"] = message
            
            # Sign with HSM
            print(f"[{i+1}/{TX_COUNT}] HSM sign... ", end="", flush=True)
            t_sign_start = time.time()
            r, s = sign_message_with_hsm(message)
            t_sign_end = time.time()
            sign_time_ms = (t_sign_end - t_sign_start) * 1000
            tx_data["hsm_sign_time_ms"] = round(sign_time_ms, 2)
            total_sign_time += sign_time_ms
            print(f"{sign_time_ms:.0f}ms ", end="", flush=True)
            
            # Encode calldata
            calldata = abi_encode_submit_signed_message(message, r, s)
            
            # Estimate gas
            t_est_start = time.time()
            gas_estimate = w3.eth.estimate_gas({
                "from": account.address,
                "to": contract_addr,
                "data": "0x" + calldata.hex()
            })
            t_est_end = time.time()
            gas_limit = int(gas_estimate * 1.2)  # 20% buffer
            print(f"est={t_est_end-t_est_start:.2f}s ", end="", flush=True)
            
            # Gas fee calculation - SAME AS AA EXPERIMENT
            base_fee = w3.eth.get_block('latest')['baseFeePerGas']
            priority_fee = w3.eth.max_priority_fee
            # Minimum 2M wei for consistency with AA/bundler
            priority_fee = max(priority_fee, 2_000_000)
            max_fee = int(base_fee * 1.5) + priority_fee  # 50% buffer on base fee
            
            tx = {
                "nonce": nonce,
                "to": contract_addr,
                "value": 0,
                "gas": gas_limit,
                "maxFeePerGas": max_fee,
                "maxPriorityFeePerGas": priority_fee,
                "chainId": w3.eth.chain_id,
                "data": "0x" + calldata.hex()
            }
            
            tx_data["gas_limit"] = gas_limit
            tx_data["gas_price_gwei"] = float(w3.from_wei(max_fee, 'gwei'))
            
            # Sign and send transaction
            t_tx_start = time.time()
            signed = account.sign_transaction(tx)
            t_signed = time.time()
            print(f"nonce={nonce} ", end="", flush=True)
            
            tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
            t_sent = time.time()
            tx_data["tx_hash"] = tx_hash.hex()
            
            print(f"sent ({(t_sent-t_signed)*1000:.0f}ms) {tx_hash.hex()[:16]}... ", end="", flush=True)
            
            # Wait for confirmation (inclusion in block)
            receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)
            t_tx_end = time.time()
            confirm_time = t_tx_end - t_tx_start
            wait_time = t_tx_end - t_sent
            
            tx_data["status"] = "success" if receipt["status"] == 1 else "reverted"
            tx_data["block_number"] = receipt["blockNumber"]
            tx_data["gas_used"] = receipt["gasUsed"]
            tx_data["gas_cost_wei"] = receipt["gasUsed"] * receipt["effectiveGasPrice"]
            tx_data["gas_cost_eth"] = float(w3.from_wei(tx_data["gas_cost_wei"], 'ether'))
            tx_data["tx_confirm_time_sec"] = round(confirm_time, 2)
            
            total_gas_used += receipt["gasUsed"]
            total_gas_cost_wei += tx_data["gas_cost_wei"]
            total_time += confirm_time
            
            if receipt["status"] == 1:
                successful += 1
                current_nonce += 1  # Increment local nonce after confirmed tx
                print(f"OK blk={receipt['blockNumber']} gas={receipt['gasUsed']} hsm={sign_time_ms:.0f}ms wait={wait_time:.2f}s total={confirm_time:.2f}s")
            else:
                failed += 1
                current_nonce += 1  # Still increment on revert - nonce was used
                print(f"REVERTED wait={wait_time:.2f}s")
                
        except Exception as e:
            tx_data["status"] = "error"
            tx_data["error"] = str(e)
            failed += 1
            print(f"ERROR: {e}")
        
        data["transactions"].append(tx_data)
        
        # Save after each transaction
        with open(RESULTS_FILE, "w") as f:
            json.dump(data, f, indent=2)
    
    # Summary
    data["finished_at"] = datetime.utcnow().isoformat()
    data["summary"] = {
        "successful": successful,
        "failed": failed,
        "total_gas_used": total_gas_used,
        "total_gas_cost_wei": total_gas_cost_wei,
        "total_gas_cost_eth": float(w3.from_wei(total_gas_cost_wei, 'ether')) if total_gas_cost_wei > 0 else 0,
        "avg_gas_per_tx": round(total_gas_used / successful, 2) if successful > 0 else 0,
        "avg_gas_cost_eth": float(w3.from_wei(total_gas_cost_wei // successful, 'ether')) if successful > 0 else 0,
        "avg_hsm_sign_time_ms": round(total_sign_time / successful, 2) if successful > 0 else 0,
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
    print(f"Total cost: {data['summary']['total_gas_cost_eth']:.8f} ETH")
    print(f"Avg gas/tx: {data['summary']['avg_gas_per_tx']:.0f}")
    print(f"Avg HSM sign: {data['summary']['avg_hsm_sign_time_ms']:.2f} ms")
    print(f"Avg confirm: {data['summary']['avg_tx_confirm_time_sec']:.2f} sec")
    print(f"Output: {RESULTS_FILE}")


if __name__ == "__main__":
    main()