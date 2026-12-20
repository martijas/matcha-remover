#!/usr/bin/env python3
"""Read-only query of the Matcha loader's backup-C2 contract on Base mainnet.

python3 stdlib only. Talks ONLY to a public Base JSON-RPC endpoint (default
https://mainnet.base.org). It never contacts any C2 host: values read from the
contract are decoded and printed, nothing else.

Usage:
    python3 query_contract.py [--rpc URL] [--out raw] [--no-search]

Every request/response pair is saved as JSON in the --out folder.
"""
import argparse, datetime, json, os, sys, time, urllib.request

CONTRACT = "0xCF85AeE0A9D2b98DBAC529A2b25b1d102b20466b"
LOADER_KEY = b"Mk7#xbytC2v1k"          # string at RVA 0x12deff in the loader
KNOWN_C2 = "2.58.56.185:3000"           # from the loader (ws://2.58.56.185:3000/ws)

# Selectors seen in the runtime bytecode's dispatcher, names from public
# signature databases (openchain.xyz / 4byte.directory).
VIEWS = {
    "endpoint()":    "0x5e280f11",
    "getEndpoint()": "0xaed8e967",
    "revision()":    "0x7cc96380",
    "owner()":       "0x8da5cb5b",
}
SET_ENDPOINT = "0xbc856b98"             # setEndpoint(string)
# keccak256("EndpointUpdated(string,uint256,address)")
EV_UPDATED = "0x6b0cc69dc937ce510c65d883f054377013a8c3f2fc54b36b8f28fee150203b2b"

# Transactions found on 2026-12-20 (see BASE-CONTRACT.md). Re-fetched here so
# their raw data can be checked against the chain.
KNOWN_TXS = [
    "0x9a7f85078d213ae746b8ae9737247c01034c5056df59edc00396c9e8bd1bbee9",  # funding of deployer
    "0xb6dba1044f5336dc88120effcfc5a8570aa6bdeaf7a3f97bc121979c9e3236e3",  # contract creation
    "0x5038f6dd572d368ab48e43875d33a4d5ef7bb39eb1c58e0ca4067284e363f2bf",  # setEndpoint(...)
]

ap = argparse.ArgumentParser()
ap.add_argument("--rpc", default="https://mainnet.base.org")
ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "raw"))
ap.add_argument("--no-search", action="store_true", help="skip the binary searches (≈200 requests)")
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)
_n = [0]


def rpc(method, params, save=None):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    for attempt in range(8):
        req = urllib.request.Request(args.rpc, data=json.dumps(body).encode(),
                                     headers={"content-type": "application/json",
                                              "user-agent": "evidence-query/1.0"})
        resp = json.load(urllib.request.urlopen(req, timeout=60))
        if "error" in resp:              # public endpoint rate limit -> back off
            time.sleep(2 + 2 * attempt)
            continue
        if save:
            _n[0] += 1
            with open(os.path.join(args.out, save + ".json"), "w") as f:
                json.dump({"rpc_url": args.rpc,
                           "queried_utc": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
                           "request": body, "response": resp}, f, indent=1)
        time.sleep(0.25)
        return resp["result"]
    raise RuntimeError(f"{method} failed: {resp}")


def abi_string(hexdata, offset_word=0):
    """Decode an ABI-encoded dynamic string whose offset sits at word `offset_word`."""
    b = bytes.fromhex(hexdata[2:] if hexdata.startswith("0x") else hexdata)
    off = int.from_bytes(b[32 * offset_word:32 * offset_word + 32], "big")
    ln = int.from_bytes(b[off:off + 32], "big")
    return b[off + 32:off + 32 + ln].decode("latin1")


def decode_value(s):
    """Plain 'ip:port' is returned as is; a hex string is XORed with the loader key."""
    try:
        raw = bytes.fromhex(s)
    except ValueError:
        return s, "plaintext"
    dec = bytes(c ^ LOADER_KEY[i % len(LOADER_KEY)] for i, c in enumerate(raw))
    return dec.decode("latin1"), "hex, XOR with loader key 'Mk7#xbytC2v1k'"


def utc(block_hex_or_int):
    n = block_hex_or_int if isinstance(block_hex_or_int, int) else int(block_hex_or_int, 16)
    blk = rpc("eth_getBlockByNumber", [hex(n), False], save=f"block_{n}")
    return datetime.datetime.fromtimestamp(int(blk["timestamp"], 16), datetime.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


print(f"RPC: {args.rpc}\nContract: {CONTRACT}\n")
latest = int(rpc("eth_blockNumber", [], save="eth_blockNumber"), 16)
print(f"latest block: {latest}")

code = rpc("eth_getCode", [CONTRACT, "latest"], save="eth_getCode_latest")
print(f"runtime bytecode: {(len(code) - 2) // 2} bytes")
for name, sel in VIEWS.items():
    print(f"selector {sel[2:]} present in bytecode ({name}):", ("63" + sel[2:]) in code)
print(f"selector {SET_ENDPOINT[2:]} present in bytecode (setEndpoint(string)):", ("63" + SET_ENDPOINT[2:]) in code)
print(f"selector f2fde38b present in bytecode (transferOwnership(address)):", "63f2fde38b" in code)

print("\n-- current state (eth_call / eth_getStorageAt at latest) --")
for name, sel in VIEWS.items():
    r = rpc("eth_call", [{"to": CONTRACT, "data": sel}, "latest"], save=f"eth_call_{name[:-2]}_latest")
    if name in ("endpoint()", "getEndpoint()"):
        v = abi_string(r)
        d, how = decode_value(v)
        print(f"{name:14} = {v!r}  -> decoded ({how}): {d!r}  matches known C2: {d == KNOWN_C2}")
    elif name == "owner()":
        print(f"{name:14} = 0x{r[-40:]}")
    else:
        print(f"{name:14} = {int(r, 16)}")
for slot in range(4):
    r = rpc("eth_getStorageAt", [CONTRACT, hex(slot), "latest"], save=f"eth_getStorageAt_slot{slot}_latest")
    print(f"storage slot {slot}: {r}")
owner = "0x" + rpc("eth_call", [{"to": CONTRACT, "data": VIEWS["owner()"]}, "latest"])[-40:]
nonce = int(rpc("eth_getTransactionCount", [owner, "latest"], save="eth_getTransactionCount_owner_latest"), 16)
print(f"owner {owner} has sent {nonce} transaction(s) in total")

print("\n-- known transactions --")
for h in KNOWN_TXS:
    tx = rpc("eth_getTransactionByHash", [h], save=f"tx_{h}")
    rc = rpc("eth_getTransactionReceipt", [h], save=f"receipt_{h}")
    print(f"{h}\n  block {int(tx['blockNumber'], 16)} ({utc(tx['blockNumber'])}) from {tx['from']} "
          f"to {tx['to']} value {int(tx['value'], 16)} wei status {rc['status']}"
          + (f" created {rc['contractAddress']}" if rc.get("contractAddress") else ""))
    if tx["input"].startswith(SET_ENDPOINT):
        v = abi_string("0x" + tx["input"][10:])
        print(f"  calldata setEndpoint({v!r}) -> {decode_value(v)}")
    for lg in rc["logs"]:
        if lg["topics"][0] == EV_UPDATED:
            v = abi_string(lg["data"])
            rev = int(lg["data"][2 + 64:2 + 128], 16)
            print(f"  event EndpointUpdated(endpoint={v!r}, revision={rev}, by=0x{lg['topics'][1][-40:]})"
                  f" -> decoded {decode_value(v)}")

if not args.no_search:
    print("\n-- history by binary search over archive state --")

    def first_block(pred):
        lo, hi = 0, latest
        while hi - lo > 1:
            m = (lo + hi) // 2
            if pred(m):
                hi = m
            else:
                lo = m
        return hi

    dep = first_block(lambda b: rpc("eth_getCode", [CONTRACT, hex(b)]) != "0x")
    print(f"code first present at block {dep} ({utc(dep)})")
    for n in (1, 2):
        b = first_block(lambda b: int(rpc("eth_getStorageAt", [CONTRACT, "0x2", hex(b)]), 16) >= n)
        print(f"revision() reached {n} at block {b} ({utc(b)})")
        r = rpc("eth_call", [{"to": CONTRACT, "data": VIEWS["endpoint()"]}, hex(b)], save=f"eth_call_endpoint_block{b}")
        v = abi_string(r)
        print(f"  endpoint() at block {b}: {v!r} -> {decode_value(v)}")
    rev_now = int(rpc("eth_getStorageAt", [CONTRACT, "0x2", "latest"]), 16)
    print(f"revision() now: {rev_now} (no further updates if 2)")
    for n in (1, 2):
        b = first_block(lambda b: int(rpc("eth_getTransactionCount", [owner, hex(b)]), 16) >= n)
        print(f"owner nonce reached {n} at block {b}")
    b = first_block(lambda b: int(rpc("eth_getBalance", [owner, hex(b)]), 16) > 0)
    print(f"owner first held ETH at block {b} ({utc(b)})")

print(f"\nsaved {_n[0]} raw request/response files to {args.out}")
