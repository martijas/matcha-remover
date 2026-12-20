# Base contract 0xCF85AeE0A9D2b98DBAC529A2b25b1d102b20466b: what the public chain shows

**Queried:** 2026-12-20, about 06:00–06:10 UTC (latest Base block at the time: 72,782,388).
**Method:** read-only. We used HTTPS JSON-RPC to the public Base endpoint `https://mainnet.base.org` and looked at public Basescan pages. We did not contact any C2 host. Nothing was sent to the contract.
**Reproduce:** `python3 query_contract.py` (stdlib only). It writes every request and response to `raw/`. A full run's console output is in `raw/query_contract_output.txt`.

This note closes the gap in REPORT.md that said "We didn't query the contract, so we can't say it has been used."

## Summary

| Question | Answer | Status |
|---|---|---|
| Does code exist at the address? | Yes, 1,792 bytes of runtime bytecode | CONFIRMED |
| Verified source on an explorer? | No. Basescan shows "Verify and Publish your contract source code". | CONFIRMED (Basescan, 2026-12-20) |
| What it is | A tiny owner-only "endpoint registry": `endpoint()`, `getEndpoint()`, `revision()`, `owner()`, `setEndpoint(string)`, `transferOwnership(address)` | CONFIRMED from bytecode. Names come from public signature databases (see below). |
| Deployed | Block 54,268,823, **2026-11-07 09:35:40 UTC**, tx `0xb6dba104…3236e3` | CONFIRMED |
| Deployer / owner | `0x1F8F858933C39DC1557aF92C11c860B31c6279ca` (still the owner; ownership never transferred) | CONFIRMED |
| Deployer funding | 0.001771827 ETH at 2026-11-07 09:32:49 UTC from `0x2CfF890f0378a11913B6129B2E97417a2c302680`, which Basescan labels **"NEAR Intents: Treasury"** | CONFIRMED (chain plus Basescan label) |
| Updates | Value set in the constructor (revision 1), then **one** `setEndpoint` call 4 min 13 s later (revision 2). No calls since. | CONFIRMED |
| Stored C2 value | Rev 1: `2.58.56.185:3000` in plain text. Rev 2 (current): `7f45021b56574f5a720a430b587d5b07`, which XORed with the loader's string `Mk7#xbytC2v1k` gives `2.58.56.185:3000` | Values CONFIRMED. Use of the XOR by the loader is a strong inference (see "Decoding"). |
| New C2 address? | **None.** Both stored values point to the C2 already known from the loader, 2.58.56.185:3000. | CONFIRMED |

## 1. Code at the address

Request:
```
POST https://mainnet.base.org
{"jsonrpc":"2.0","id":1,"method":"eth_getCode","params":["0xCF85AeE0A9D2b98DBAC529A2b25b1d102b20466b","latest"]}
```
The response is 1,792 bytes of Solidity runtime bytecode (`raw/eth_getCode_latest.json`). Basescan (https://basescan.org/address/0xCF85AeE0A9D2b98DBAC529A2b25b1d102b20466b) shows the source as **not verified** and no public name tag. base.blockscout.com returned a Cloudflare challenge (HTTP 403) to scripted requests, so it was not used.

### Functions (from the bytecode's selector table)

| Selector | Name (openchain.xyz / 4byte.directory) | Behaviour seen in the bytecode |
|---|---|---|
| `0x5e280f11` | `endpoint()` | public getter of the string in storage slot 1 |
| `0xaed8e967` | `getEndpoint()` | returns the same string (same result as `endpoint()`) |
| `0x7cc96380` | `revision()` | public getter of the counter in slot 2 |
| `0x8da5cb5b` | `owner()` | public getter of the address in slot 0 |
| `0xbc856b98` | `setEndpoint(string)` | reverts "not owner" unless the caller is the owner. Reverts "empty" for an empty string and "too long" above 128 bytes. Stores the string, increments `revision`, emits the event below. |
| `0xf2fde38b` | `transferOwnership(address)` | owner-only, reverts "zero" for the zero address, emits `OwnershipTransferred` |

Event topic `0x6b0cc69d…203b2b` is in no public database. We matched it ourselves: `keccak256("EndpointUpdated(string,uint256,address)")` equals it exactly. The address is indexed, and the string and revision number are in the data. The revert strings ("not owner", "empty", "too long", "zero") can be read directly as ASCII inside the bytecode. Raw lookups: `raw/openchain_selectors.json`, `raw/4byte_*.json`.

The constructor takes a string, requires it to be non-empty and at most 128 bytes, sets `owner = msg.sender`, stores the string, sets `revision = 1` and emits `EndpointUpdated`.

## 2. Creation and funding

| | |
|---|---|
| Creation tx | `0xb6dba1044f5336dc88120effcfc5a8570aa6bdeaf7a3f97bc121979c9e3236e3` |
| Block / time | 54,268,823 / 2026-11-07 09:35:40 UTC |
| Deployer | `0x1F8F858933C39DC1557aF92C11c860B31c6279ca` (nonce 0, so this was its first transaction) |
| Funding of deployer | tx `0x9a7f85078d213ae746b8ae9737247c01034c5056df59edc00396c9e8bd1bbee9`, block 54,267,967, 2026-11-07 09:32:49 UTC, 0.001771827224863426 ETH from `0x2CfF890f0378a11913B6129B2E97417a2c302680`. Basescan's "Funded By" field and the address page label this sender "NEAR Intents: Treasury". |

Basescan lists exactly 3 transactions for the deployer: the funding, the creation and the `setEndpoint` call (https://basescan.org/address/0x1f8f858933c39dc1557af92c11c860b31c6279ca). On-chain, `eth_getTransactionCount` of the deployer at `latest` is 2, so it has sent only those two transactions. Its first non-zero balance is at the funding block. We did not trace the funds further.

## 3. Every write to the contract

Basescan lists exactly **one** transaction to the contract after creation, and it succeeded. The chain data agrees: `revision()` is 2, and by binary search over historical state it went 0→1 at the creation block and 1→2 at block 54,270,090. It has not changed since.

| # | UTC time | Block | Tx | Caller | Stored value | Decoded |
|---|---|---|---|---|---|---|
| rev 1 | 2026-11-07 09:35:40 | 54,268,823 | `0xb6dba104…3236e3` (constructor) | deployer | `2.58.56.185:3000` | plain text, same as the known C2 |
| rev 2 | 2026-11-07 09:39:53 | 54,270,090 | `0x5038f6dd572d368ab48e43875d33a4d5ef7bb39eb1c58e0ca4067284e363f2bf` (`setEndpoint`) | deployer | `7f45021b56574f5a720a430b587d5b07` | XOR with `Mk7#xbytC2v1k` gives `2.58.56.185:3000` |

Each value was read three ways, and all three agree: from the transaction input or constructor arguments, from the `EndpointUpdated` event in the receipt, and with `eth_call endpoint()` at that block.

Current state (`latest`):
```
eth_call {to: contract, data: 0x5e280f11}  (endpoint())
 -> 0x…20 …20 3766343530323162353635373466356137323061343330623538376435623037
    = ABI string "7f45021b56574f5a720a430b587d5b07"
eth_call 0xaed8e967 (getEndpoint()) -> same
eth_call 0x7cc96380 (revision())    -> 2
eth_getStorageAt slot 0 -> owner 0x1f8f858933c39dc1557af92c11c860b31c6279ca
eth_getStorageAt slot 1 -> 0x…41  (long-string marker: length 32 bytes)
eth_getStorageAt slot 2 -> 2
```

## 4. Decoding

- The current value is 32 hex characters, which is 16 bytes. XOR with the 13-byte string `Mk7#xbytC2v1k` (repeating) gives exactly `2.58.56.185:3000`. That string sits at RVA `0x12deff` in the loader, next to `.c2_registry`, the contract address and the RPC URLs.
- The arithmetic is **CONFIRMED** by `decode_value()` in the script. The plain-text revision 1, set 4 minutes earlier, is the same address. The decode result is therefore not a coincidence.
- That the **loader** fetches this value, hex-decodes it and XORs it with that key is still **HYPOTHESIS (strong)**. We have the strings and the decoded result, but we have not traced the code path in the disassembly. We also did not recover which selector the loader calls: neither `endpoint()` nor `getEndpoint()` appears in the recovered strings. Both return the same value.
- The stored value is `ip:port`. The loader's primary C2 string is `ws://2.58.56.185:3000/ws`, so the loader likely adds the `ws://` prefix and `/ws` path, which appear as separate strings (`ws://` at 0x12d5d5, `/ws` at 0x12d58d). This is a hypothesis.

## 5. Comparison with the known C2

Both values ever stored decode to **2.58.56.185:3000**, the same C2 hard-coded in the loader. **No new C2 address or IOC came from the contract.** We did not contact 2.58.56.185 or any other host.

New on-chain indicators (addresses only, no attribution):
```
0x1F8F858933C39DC1557aF92C11c860B31c6279ca   deployer / owner of the backup-C2 contract
0xb6dba1044f5336dc88120effcfc5a8570aa6bdeaf7a3f97bc121979c9e3236e3   contract creation tx
0x5038f6dd572d368ab48e43875d33a4d5ef7bb39eb1c58e0ca4067284e363f2bf   setEndpoint tx (obfuscated value)
```

## 6. The partly recovered second RPC host "…tapi.io"

From the evidence files only:
- The loader stores obfuscated strings as 8-byte qwords, starting at the beginning of the string (`tools/xorstr2.py`). For the string at `0x132be8` only the last qword decoded, as `tapi.io` followed by the NUL terminator. The decoder cuts at the first NUL and rejects non-printable bytes, so that qword must be exactly `tapi.io\0`.
- So the full string ends in `tapi.io` and its length is 7 more than a multiple of 8 (8k+7).
- `https://base-mainnet.public.blastapi.io` is 39 characters (39 = 4·8 + 7), and its last qword would be exactly `tapi.io\0`. It is **consistent** with the evidence.
- It **cannot be confirmed**. Any URL ending in `tapi.io` with a length of 8k+7 would fit, and the other four qwords were not recovered.

A similar lone fragment, `ode.com`, was decoded next to `https://mainnet.base.org` at `0x1327b5`. By the same rule it would fit something like `https://base-rpc.publicnode.com` (31 = 3·8 + 7). That could be a third RPC host, but it is an unconfirmed hypothesis and is not in REPORT.md.

## Timeline (UTC)

| Time | Event |
|---|---|
| 2026-11-07 09:32:49 | New address `0x1F8F…79ca` receives 0.00177 ETH from "NEAR Intents: Treasury" (Basescan label) |
| 2026-11-07 09:35:40 | It deploys the contract with the plain-text endpoint `2.58.56.185:3000` (revision 1) |
| 2026-11-07 09:39:53 | It calls `setEndpoint("7f45021b56574f5a720a430b587d5b07")`, the same C2 in XOR-obfuscated form (revision 2) |
| 2026-11-07 → 2026-12-20 | No further transactions to the contract or from the deployer |

## What this proves and what it does not

Proves:
- The contract exists on Base and works as an owner-only C2 "endpoint" registry.
- It was set up on 2026-11-07, used once to update the value, and currently holds an obfuscated copy of 2.58.56.185:3000.
- The obfuscated value decodes with the key-like string found in the Matcha loader. This ties the contract to the loader beyond the shared address string.
- The operator never rotated to a different server, at least up to 2026-12-20.

Does not prove:
- That any infected PC has queried the contract. `eth_call` reads leave no trace on the chain.
- Who controls the deployer address. The funding label names a public cross-chain service, not a person.
- The exact loader code path: which selector it calls, and the XOR step. This needs disassembly.
- That the value will not change later. Anyone can re-run `query_contract.py` to check.

Suggested replacement for the report line: *"We queried the contract on 2026-12-20. It was deployed on 7 Nov 2026 and updated once, four minutes later. It stores the same C2 address, 2.58.56.185:3000, obfuscated with a key found in the loader. No new server has been published to it."*
