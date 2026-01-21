# ERC-4337 Account Abstraction + HSM Experiments

Benchmarking P-256 signature verification on Arbitrum using ATECC608 hardware security module and ERC-4337 smart accounts

## Overview

Three experimental setups comparing gas costs, signing performance, and transaction latency:

| Experiment | Description |
|------------|-------------|
| **exp1** | EOA + HSM — Direct transactions signed by ATECC608 |
| **exp2** | AA + HSM — ERC-4337 UserOperations with P-256 verification via RIP-7212 |
| **exp3** | AA + HSM + Paymaster — Same as exp2 with gas sponsorship |

Each experiment runs 30 transactions with message lengths of 10, 100, and 1000 characters.

## Architecture

```
┌─────────────┐     ┌──────────────┐     ┌─────────────────┐
│  ATECC608   │────▶│  Python      │────▶│  Bundler        │
│  (P-256)    │     │  Script      │     │  (Pimlico)      │
└─────────────┘     └──────────────┘     └────────┬────────┘
                                                  │
                    ┌─────────────────────────────▼────────┐
                    │           Arbitrum One               │
                    │  ┌────────────┐  ┌────────────────┐  │
                    │  │ EntryPoint │  │ SmartAccount   │  │
                    │  │ (v0.6)     │──│ (P-256 verify) │  │
                    │  └────────────┘  └────────────────┘  │
                    │         │        ┌────────────────┐  │
                    │         └───────▶│ Paymaster      │  │
                    │                  │ (whitelist)    │  │
                    │                  └────────────────┘  │
                    └──────────────────────────────────────┘
```

## Smart Contracts

**agent.sol** contains:

- `P256RIP7212Tester` — Simple P-256 signature verification using RIP-7212 precompile
- `P256SmartAccount` — ERC-4337 account with P-256 signature validation
- `P256SmartAccountFactory` — CREATE2 factory for counterfactual deployment
- `WhitelistPaymaster` — Gas sponsorship for whitelisted accounts

## Setup

### Requirements

- Python 3.10+
- ATECC608 connected via I2C
- Arbitrum RPC endpoint
- Bundler API key (Pimlico/Alchemy)

### Installation

```bash
pip install -r requirements.txt
```

### Configuration

Create `.env` file:

```env
RPC_URL=https://arb-mainnet.g.alchemy.com/v2/YOUR_KEY
BUNDLER_URL=https://api.pimlico.io/v2/arbitrum/rpc?apikey=YOUR_KEY
ACCOUNT=0x...  # Your smart account address
PRIVATE_KEY=0x...  # EOA private key (for exp1)
```

## Running Experiments

```bash
# EOA + HSM
python exp1_eoa_send.py

# Account Abstraction + HSM
python exp2.py

# AA + HSM + Paymaster
python exp3_aa_paymaster_hsm.py
```

Results are saved to `exp{N}_{type}_len{L}.json`

## Analysis

```bash
jupyter notebook analysis.ipynb
```

Generates comparison charts for:
- Gas usage
- Transaction costs
- HSM signing latency
- Confirmation times

## Results Structure

```json
{
  "experiment": "exp2_aa_hsm",
  "chain_id": 42161,
  "tx_count": 30,
  "message_length": 10,
  "transactions": [...],
  "summary": {
    "successful": 30,
    "avg_gas_per_tx": 127000,
    "avg_hsm_total_sign_time_ms": 650,
    "avg_tx_confirm_time_sec": 2.1
  }
}
```

## References

- [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337) — Account Abstraction
- [RIP-7212](https://github.com/ethereum/RIPs/blob/master/RIPS/rip-7212.md) — P-256 precompile
- [ATECC608](https://www.microchip.com/en-us/product/atecc608b) — Secure element
