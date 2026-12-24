#!/usr/bin/env python3
"""EVM Audit Toolkit MCP server (stdio, Python stdlib only, zero dependencies).

Tools:
  - solidity_risk_scan : static heuristic scan of Solidity source for known
                         dangerous patterns, with line numbers and severity.
  - abi_function_selector : 4-byte selector for a function signature (Keccak-256).
  - evm_event_topic    : topic0 hash for an event signature (Keccak-256).
  - evm_address_checksum : validate + EIP-55 checksum an EVM address.
  - evm_calldata_decode : split calldata into selector + 32-byte words.

Implements the MCP JSON-RPC 2.0 stdio transport directly (initialize,
notifications/initialized, ping, tools/list, tools/call) so it deploys
without any third-party package.
"""
import json
import re
import sys

# ---------------------------------------------------------------- Keccak-256
# Pure-Python Keccak-f[1600] (original Keccak padding 0x01, NOT NIST SHA3).
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_RHO = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_MASK = (1 << 64) - 1


def _rot(v, n):
    return ((v << n) | (v >> (64 - n))) & _MASK if n else v


def _keccak_f(state):
    for rc in _RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rot(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rot(state[x + 5 * y], _RHO[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = (
                    b[x + 5 * y]
                    ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
                ) & _MASK
        state[0] ^= rc
    return state


def keccak256(data: bytes) -> bytes:
    rate = 136  # 1088 bits for Keccak-256
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        _keccak_f(state)
    out = b""
    while len(out) < 32:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, "little")
        if len(out) < 32:
            _keccak_f(state)
    return out[:32]


# ------------------------------------------------------------------- helpers
def _clean_sig(sig):
    sig = sig.strip()
    # canonical form: no spaces
    return re.sub(r"\s+", "", sig)


def tool_selector(args):
    sig = _clean_sig(str(args.get("signature", "")))
    if not re.match(r"^[A-Za-z_$][\w$]*\(.*\)$", sig):
        raise ValueError("signature must look like transfer(address,uint256)")
    digest = keccak256(sig.encode()).hex()
    return {"signature": sig, "selector": "0x" + digest[:8], "keccak256": "0x" + digest}


def tool_event_topic(args):
    sig = _clean_sig(str(args.get("signature", "")))
    if not re.match(r"^[A-Za-z_$][\w$]*\(.*\)$", sig):
        raise ValueError("signature must look like Transfer(address,address,uint256)")
    return {"signature": sig, "topic0": "0x" + keccak256(sig.encode()).hex()}


def tool_checksum(args):
    addr = str(args.get("address", "")).strip()
    if not re.match(r"^0x[0-9a-fA-F]{40}$", addr):
        raise ValueError("address must be 0x followed by 40 hex characters")
    lower = addr[2:].lower()
    digest = keccak256(lower.encode()).hex()
    checksummed = "0x" + "".join(
        ch.upper() if int(digest[i], 16) >= 8 else ch
        for i, ch in enumerate(lower)
    )
    return {
        "input": addr,
        "checksummed": checksummed,
        "input_was_valid_checksum": addr == checksummed,
        "is_zero_address": lower == "0" * 40,
    }


def tool_calldata(args):
    data = str(args.get("calldata", "")).strip().lower()
    if data.startswith("0x"):
        data = data[2:]
    if not re.match(r"^[0-9a-f]*$", data) or len(data) % 2:
        raise ValueError("calldata must be even-length hex, optionally 0x-prefixed")
    if len(data) < 8:
        raise ValueError("calldata shorter than a 4-byte selector")
    body = data[8:]
    words = [body[i:i + 64] for i in range(0, len(body), 64)]
    decoded = []
    for w in words:
        entry = {"word": "0x" + w.ljust(64, "0")}
        if len(w) == 64:
            entry["as_uint256"] = str(int(w, 16))
            if w.startswith("0" * 24):
                entry["as_address"] = "0x" + w[24:]
        else:
            entry["partial_bytes"] = len(w) // 2
        decoded.append(entry)
    return {
        "selector": "0x" + data[:8],
        "argument_bytes": len(body) // 2,
        "words": decoded,
        "note": "Static words only; dynamic types (bytes/string/arrays) appear as offsets/lengths.",
    }


# ------------------------------------------------------------- Solidity scan
_RULES = [
    ("critical", "delegatecall", r"\.delegatecall\s*\(",
     "delegatecall executes foreign code in this contract's storage context; verify target is immutable/trusted."),
    ("critical", "selfdestruct", r"\b(selfdestruct|suicide)\s*\(",
     "selfdestruct can permanently disable the contract / force-send ETH."),
    ("high", "tx-origin-auth", r"\btx\.origin\b",
     "tx.origin used (often for auth) is phishable via intermediary contracts; use msg.sender."),
    ("high", "unchecked-low-level-call", r"\.(call|send)\s*(\{|\(|;)",
     "Low-level call/send: check the returned success flag and guard against reentrancy."),
    ("high", "block-timestamp-dependence", r"\bblock\.timestamp\b|\bnow\b",
     "block.timestamp is miner-influenceable within a window; avoid for randomness/short deadlines."),
    ("medium", "floating-pragma", r"pragma\s+solidity\s*[\^~>=<]",
     "Floating pragma: pin an exact compiler version for reproducible, audited bytecode."),
    ("medium", "unchecked-arithmetic", r"\bunchecked\s*\{",
     "unchecked block disables overflow checks; verify bounds manually."),
    ("medium", "assembly", r"\bassembly\s*\{",
     "Inline assembly bypasses Solidity safety checks; review memory/storage handling."),
    ("medium", "ecrecover", r"\becrecover\s*\(",
     "ecrecover returns address(0) on failure and is malleable; check zero + s-value / use ECDSA library."),
    ("low", "blockhash-randomness", r"\bblockhash\s*\(",
     "blockhash is predictable to miners; not a secure randomness source."),
    ("low", "transfer-stipend", r"\.transfer\s*\(",
     "transfer forwards only 2300 gas; can break with multisig/contract recipients after gas repricing."),
]


def tool_scan(args):
    source = str(args.get("source", ""))
    if not source.strip():
        raise ValueError("source is empty")
    if len(source) > 200_000:
        raise ValueError("source too large (max 200000 chars per call)")
    lines = source.splitlines()
    findings = []
    for severity, rule, pattern, advice in _RULES:
        rx = re.compile(pattern)
        for i, line in enumerate(lines, 1):
            code = line.split("//")[0]
            if rx.search(code):
                findings.append({
                    "severity": severity, "rule": rule, "line": i,
                    "snippet": line.strip()[:160], "advice": advice,
                })
    # CEI / reentrancy heuristic: external call before a state write in same fn
    ext_call = re.compile(r"\.(call|transfer|send)\s*(\{|\(|;)")
    state_write = re.compile(r"^\s*[A-Za-z_$][\w$]*(\[[^\]]*\])?\s*(\+|-|\*|/)?=(?!=)")
    for i, line in enumerate(lines):
        code = line.split("//")[0]
        m = ext_call.search(code)
        if m:
            # same-line write after the call, or a write within the next 8 lines
            tail = code[m.end():]
            same_line = bool(re.search(
                r";\s*[A-Za-z_$][\w$]*(\[[^\]]*\])?\s*(\+|-|\*|/)?=(?!=)", tail))
            hit = same_line or any(
                state_write.match(lines[j].split("//")[0])
                for j in range(i + 1, min(i + 8, len(lines))))
            if hit:
                if True:
                    findings.append({
                        "severity": "high", "rule": "possible-reentrancy-cei",
                        "line": i + 1, "snippet": line.strip()[:160],
                        "advice": "External call followed by a state write within 8 lines: "
                                  "check checks-effects-interactions ordering / reentrancy guard.",
                    })
                    break
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f["severity"]], f["line"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in order}
    return {
        "lines_scanned": len(lines),
        "finding_counts": counts,
        "findings": findings[:100],
        "disclaimer": "Heuristic first-pass scan only; not a substitute for a full audit.",
    }


TOOLS = [
    {
        "name": "solidity_risk_scan",
        "description": "First-pass static risk scan of Solidity source: flags delegatecall, "
                       "selfdestruct, tx.origin, unchecked calls, timestamp dependence, "
                       "possible reentrancy (CEI) ordering and more, with line numbers. "
                       "Deterministic, no external API.",
        "inputSchema": {"type": "object", "properties": {
            "source": {"type": "string", "description": "Solidity source code (max 200k chars)"}},
            "required": ["source"]},
        "handler": tool_scan,
    },
    {
        "name": "abi_function_selector",
        "description": "Compute the 4-byte ABI function selector (Keccak-256) for a canonical "
                       "signature like transfer(address,uint256).",
        "inputSchema": {"type": "object", "properties": {
            "signature": {"type": "string"}}, "required": ["signature"]},
        "handler": tool_selector,
    },
    {
        "name": "evm_event_topic",
        "description": "Compute topic0 (Keccak-256) for an event signature like "
                       "Transfer(address,address,uint256).",
        "inputSchema": {"type": "object", "properties": {
            "signature": {"type": "string"}}, "required": ["signature"]},
        "handler": tool_event_topic,
    },
    {
        "name": "evm_address_checksum",
        "description": "Validate an EVM address and return its EIP-55 checksummed form.",
        "inputSchema": {"type": "object", "properties": {
            "address": {"type": "string"}}, "required": ["address"]},
        "handler": tool_checksum,
    },
    {
        "name": "evm_calldata_decode",
        "description": "Split EVM calldata into its 4-byte selector and 32-byte argument words, "
                       "with uint256/address interpretations.",
        "inputSchema": {"type": "object", "properties": {
            "calldata": {"type": "string"}}, "required": ["calldata"]},
        "handler": tool_calldata,
    },
]
_HANDLERS = {t["name"]: t["handler"] for t in TOOLS}


def handle(msg):
    method = msg.get("method", "")
    mid = msg.get("id")
    if method == "initialize":
        result = {
            "protocolVersion": msg.get("params", {}).get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "evm-audit-toolkit", "version": "1.0.0"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [{k: t[k] for k in ("name", "description", "inputSchema")}
                            for t in TOOLS]}
    elif method == "tools/call":
        params = msg.get("params", {})
        name = params.get("name", "")
        if name not in _HANDLERS:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32602, "message": f"unknown tool: {name}"}}
        try:
            out = _HANDLERS[name](params.get("arguments") or {})
            result = {"content": [{"type": "text",
                                   "text": json.dumps(out, ensure_ascii=False)}],
                      "isError": False}
        except Exception as exc:  # tool-level error, not protocol error
            result = {"content": [{"type": "text", "text": f"error: {exc}"}],
                      "isError": True}
    elif mid is None:
        return None  # notification, no reply
    else:
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32601, "message": f"method not found: {method}"}}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
