# Second Matcha build (`loader.zip`): static analysis

Static analysis only. The files were never run. No sample is included in this repository.

Archive `loader.zip`: 116,496,287 bytes, SHA-256 `2fb299f6d50146d09d403045481e5244668b18fee6f13f477a817bcad33c9aae`

Archive contents (as listed in the zip):

```
           0  loader/
           0  loader/loader/
  54,162,432  loader/loader/app.exe
  14,841,344  loader/loader/loader.exe
  12,617,216  loader/loader/map.exe
           0  loader/loader/usermode/
  53,396,480  loader/loader/usermode/app.exe
```

## `loader.exe`

- Size: 14,841,344 bytes
- SHA-256: `3ad44d0b739b43078efc8a7f794e58a4a27a54cb59b2bdd825fb831e9b40940b`
- Import fingerprint (Matcha Remover format): `db06c467dce77a6c99fdd8865db066bf`
- Authenticode signature: none
- Protector-like layout (empty standard sections, odd section names): True
- Imported DLLs: 21 (one function from each, typical of a packer that rebuilds the real import table at run time)
- Entry-point section entropy: 7.12 (8.0 = fully random/encrypted)

| Section | RVA | Virtual size | Raw size | Entropy |
|---|---|---|---|---|
| `` .text `` | 0x1000 | 430,112 | 0 | 0.0 |
| `` .rdata `` | 0x6b000 | 149,134 | 0 | 0.0 |
| `` .data `` | 0x90000 | 173,072 | 0 | 0.0 |
| `` .pdata `` | 0xbb000 | 19,296 | 0 | 0.0 |
| `` . Pb `` | 0xc0000 | 9,196,678 | 0 | 0.0 |
| `` .Ml9 `` | 0x986000 | 408 | 512 | 1.504 |
| `` .;gX `` | 0x987000 | 14,838,496 | 14,838,784 | 7.761 |
| `` .rsrc `` | 0x17ae000 | 469 | 512 | 4.726 |
| `` .reloc `` | 0x17af000 | 176 | 512 | 1.919 |

## `app.exe`

- Size: 54,162,432 bytes
- SHA-256: `fc35ece35f81b712ad18f2f7580b5d80c3800e39791e0daa82b55feef9950abf`
- Import fingerprint (Matcha Remover format): `d74936154e42598b5df7366d09a38d99`
- Authenticode signature: none
- Protector-like layout (empty standard sections, odd section names): True
- Imported DLLs: 53 (one function from each, typical of a packer that rebuilds the real import table at run time)
- Entry-point section entropy: 7.1 (8.0 = fully random/encrypted)

| Section | RVA | Virtual size | Raw size | Entropy |
|---|---|---|---|---|
| `` .text `` | 0x1000 | 6,161,736 | 0 | 0.0 |
| `` .rdata `` | 0x5e2000 | 1,156,526 | 0 | 0.0 |
| `` .data `` | 0x6fd000 | 3,044,280 | 0 | 0.0 |
| `` .pdata `` | 0x9e5000 | 186,720 | 0 | 0.0 |
| `` .4HH `` | 0xa13000 | 34,586,450 | 0 | 0.0 |
| `` ..r\ `` | 0x2b0f000 | 1,256 | 1,536 | 1.417 |
| `` .`1* `` | 0x2b10000 | 54,148,156 | 54,148,608 | 7.775 |
| `` .rsrc `` | 0x5eb4000 | 10,984 | 11,264 | 7.777 |

## `map.exe`

- Size: 12,617,216 bytes
- SHA-256: `87626a126256bdfd04f9fe5ae1e3dfdd25ef12d7cf752dbf3db5069022cb0a11`
- Import fingerprint (Matcha Remover format): `6a45b0d1ff89b82dde02e7a56603d1fe`
- Authenticode signature: none
- Protector-like layout (empty standard sections, odd section names): True
- Imported DLLs: 16 (one function from each, typical of a packer that rebuilds the real import table at run time)
- Entry-point section entropy: 7.12 (8.0 = fully random/encrypted)

| Section | RVA | Virtual size | Raw size | Entropy |
|---|---|---|---|---|
| `` .text `` | 0x1000 | 213,873 | 0 | 0.0 |
| `` .rdata `` | 0x36000 | 70,110 | 0 | 0.0 |
| `` .data `` | 0x48000 | 1,248 | 0 | 0.0 |
| `` .pdata `` | 0x49000 | 2,376 | 0 | 0.0 |
| `` .]+f `` | 0x4a000 | 7,796,693 | 0 | 0.0 |
| `` .%c2 `` | 0x7ba000 | 320 | 512 | 1.159 |
| `` .hOg `` | 0x7bb000 | 12,614,608 | 12,614,656 | 7.761 |
| `` .rsrc `` | 0x13c3000 | 480 | 512 | 4.765 |
| `` .reloc `` | 0x13c4000 | 176 | 512 | 1.925 |

## `usermode/app.exe`

- Size: 53,396,480 bytes
- SHA-256: `41e42d138a63848cb421892c770a3842cfca4e3e44a7bb4701e10aadfe1e3520`
- Import fingerprint (Matcha Remover format): `d74936154e42598b5df7366d09a38d99`
- Authenticode signature: none
- Protector-like layout (empty standard sections, odd section names): True
- Imported DLLs: 53 (one function from each, typical of a packer that rebuilds the real import table at run time)
- Entry-point section entropy: 7.07 (8.0 = fully random/encrypted)

| Section | RVA | Virtual size | Raw size | Entropy |
|---|---|---|---|---|
| `` .text `` | 0x1000 | 6,147,816 | 0 | 0.0 |
| `` .rdata `` | 0x5de000 | 1,156,012 | 0 | 0.0 |
| `` .data `` | 0x6f9000 | 3,044,264 | 0 | 0.0 |
| `` .pdata `` | 0x9e1000 | 186,396 | 0 | 0.0 |
| `` .U%6 `` | 0xa0f000 | 34,127,113 | 0 | 0.0 |
| `` .,>6 `` | 0x2a9b000 | 1,256 | 1,536 | 1.395 |
| `` .w~. `` | 0x2a9c000 | 53,382,216 | 53,382,656 | 7.772 |
| `` .rsrc `` | 0x5d85000 | 10,973 | 11,264 | 7.774 |

## What can and cannot be read from these files

All four programs are packed with a commercial-style protector (the code sections are empty on disk, the section names
are random, every DLL contributes exactly one import, and there is no signature). Their real code only exists once
they run, so none of the network addresses from the first build appear in them. The few readable hints:

| File | Readable hint | Likely meaning (not confirmed) |
|---|---|---|
| `loader.exe` | `InternetOpenA` import, `d3d11.dll`, `dwmapi.dll`, manifest `asInvoker` | Downloads data; draws its own window |
| `app.exe` | `WinHttpSendRequest`, `d3d11.dll`, `dxgi.dll`, `dwmapi.dll`, manifest **`requireAdministrator`** | The overlay program, with internet access, run as administrator |
| `usermode\app.exe` | Same as `app.exe`, manifest `asInvoker` | A non-admin variant of `app.exe` |
| `map.exe` | `RtlAdjustPrivilege` import, manifest **`requireAdministrator`** | Raises its own privileges; the name and behaviour fit a kernel-driver "mapper", but this is not confirmed |

**Not established:** whether this build carries the stealer and miner of the first build. Packing alone is not proof
of malware (commercial cheats are often packed). Proving it needs a run in an isolated Windows sandbox with network
capture, which has not been done. Matcha Remover detects these exact files (by hash) and repacked copies (by the import
fingerprints above, the protector layout and the missing signature).
