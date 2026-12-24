# EVM Audit Toolkit (MCP server)

First-pass Solidity risk scanning + exact Keccak-256 EVM utilities for AI agents.
Pay per call in USDC on Base via x402 — no signup, no API key for callers.

## Tools

| Tool | What it does | Price/call |
|---|---|---|
| `solidity_risk_scan` | Static heuristic scan of Solidity source: delegatecall, selfdestruct, tx.origin, unchecked low-level calls, block.timestamp dependence, floating pragma, unchecked blocks, assembly, ecrecover, blockhash randomness, transfer stipend, and possible reentrancy (external call before state write). Returns severity, rule, line, snippet, advice. | $0.05 |
| `abi_function_selector` | 4-byte selector for a canonical signature, e.g. `transfer(address,uint256)` → `0xa9059cbb` | $0.01 |
| `evm_event_topic` | topic0 for an event signature, e.g. `Transfer(address,address,uint256)` | $0.01 |
| `evm_address_checksum` | Validate + EIP-55 checksum an address | $0.01 |
| `evm_calldata_decode` | Selector + 32-byte argument words with uint256/address views | $0.01 |

## Why

LLMs cannot reliably compute Keccak-256 hashes, and a deterministic first-pass
scan catches the classic dangerous patterns before a full audit. All tools are
pure computation: no external APIs, no stored user data, stdlib-only Python.

## Example

`solidity_risk_scan` on a vault whose withdraw does an external call before
zeroing the balance flags `possible-reentrancy-cei` (high) plus
`unchecked-low-level-call` and `tx-origin-auth` with exact line numbers.

## Disclaimer

Heuristic first-pass scan only; not a substitute for a full security audit.
