"""
Reads the header of a Windows program (PE file) WITHOUT running it, to recognise
rebuilt copies of Matcha whose SHA-256 changes on every download.

Two things are extracted:
  * protector_like: the file was packed the way Matcha's second build is
    (VMProtect-style): .text/.rdata/.data/.pdata present but empty on disk,
    random section names, entry point in a high-entropy section, exactly one
    import per DLL (8+ DLLs), and no embedded signature.
  * imphash: MD5 of the ordered import list ("dll.function", lower case,
    ordinals as "ordN"; like pefile's imphash but without its ordinal-name
    table, so values can differ for ordinal imports). The
    protector keeps one import per DLL. Which one it keeps should stay the
    same when the same program is re-packed (so the SHA-256 changes but this
    does not); that is an assumption, and a code change in Matcha can break it.

Neither is proof on its own: many games, anti-cheats and other cheats are
packed with the same protector. The engine only acts when BOTH match a known
Matcha build AND the file is not validly signed. Standard library only.
"""
from __future__ import annotations

import collections
import hashlib
import math
import struct
from typing import Optional

STD = {b".text", b".rdata", b".data", b".pdata", b".rsrc", b".reloc", b".tls", b".idata", b".edata",
       b".bss", b".CRT", b".gfids", b".00cfg", b".didat", b"_RDATA", b".retplne", b".voltbl"}

def pe_info(path: str) -> Optional[dict]:
    """Header facts of the PE file at `path`, or None if it is not a PE file. Raises OSError."""
    with open(path, "rb") as fh:
        head = fh.read(4096)
        if head[:2] != b"MZ" or len(head) < 0x40:
            return None
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        if pe + 24 > len(head) or head[pe:pe + 4] != b"PE\0\0":
            return None
        nsec, = struct.unpack_from("<H", head, pe + 6)
        optsz, = struct.unpack_from("<H", head, pe + 20)
        opt = pe + 24
        magic, = struct.unpack_from("<H", head, opt)
        pe32p = magic == 0x20B
        ddoff = opt + (112 if pe32p else 96)
        entry, = struct.unpack_from("<I", head, opt + 16)
        imp_rva, = struct.unpack_from("<I", head, ddoff + 8)
        sec_rva, sec_size = struct.unpack_from("<II", head, ddoff + 4 * 8)   # IMAGE_DIRECTORY_ENTRY_SECURITY
        secs = []
        so = opt + optsz
        for i in range(min(nsec, 96)):
            if so + 40 * (i + 1) > len(head):
                break
            name, vs, va, rs, rp = struct.unpack_from("<8sIIII", head, so + 40 * i)
            secs.append((name.rstrip(b"\0"), vs, va, rs, rp))

        def off(rva):
            for _n, vs, va, rs, rp in secs:
                if va <= rva < va + max(vs, rs):
                    return rp + rva - va if rva - va < rs else None
            return None

        def read(o, n):
            fh.seek(o)
            return fh.read(n)

        def cstr(o, n=256):
            b = read(o, n)
            return b.split(b"\0", 1)[0]

        imports = []
        o = off(imp_rva) if imp_rva else None
        while o is not None and len(imports) < 256:
            d = read(o, 20)
            if len(d) < 20:
                break
            ilt, _t, _f, name_rva, iat = struct.unpack("<IIIII", d)
            if name_rva == 0:
                break
            no = off(name_rva)
            dll = cstr(no).decode("ascii", "replace") if no is not None else "?"
            funcs = []
            t = off(ilt or iat)
            step, flag = (8, 1 << 63) if pe32p else (4, 1 << 31)
            while t is not None and len(funcs) < 4096:
                raw = read(t, step)
                if len(raw) < step:
                    break
                v = int.from_bytes(raw, "little")
                if v == 0:
                    break
                if v & flag:
                    funcs.append("ord%d" % (v & 0xFFFF))
                else:
                    h = off(v & 0x7FFFFFFF)
                    funcs.append(cstr(h + 2).decode("ascii", "replace") if h is not None else "?")
                t += step
            imports.append((dll, funcs))
            o += 20

        ep_sec = next((s for s in secs if s[2] <= entry < s[2] + max(s[1], s[3])), None)
        ep_entropy = 0.0
        if ep_sec and ep_sec[3]:
            data = read(ep_sec[4], min(ep_sec[3], 2 * 1024 * 1024))
            if data:
                c = collections.Counter(data)
                ep_entropy = -sum(v / len(data) * math.log2(v / len(data)) for v in c.values())

    parts = []
    for dll, funcs in imports:
        lib = dll.lower()
        for ext in (".dll", ".sys", ".ocx"):
            if lib.endswith(ext):
                lib = lib[:-4]
        for f in funcs:
            parts.append(f"{lib}.{f.lower()}")
    imphash = hashlib.md5(",".join(parts).encode()).hexdigest() if parts else None

    empty_std = sum(1 for n, vs, _va, rs, _rp in secs if n in {b".text", b".rdata", b".data", b".pdata"} and rs == 0 and vs > 0)
    odd_names = sum(1 for n, *_ in secs if n not in STD)
    one_per_dll = len(imports) >= 8 and all(len(f) == 1 for _d, f in imports)
    protector_like = (empty_std >= 3 and odd_names >= 2 and one_per_dll and sec_size == 0
                      and ep_sec is not None and ep_sec[0] not in STD and ep_entropy >= 7.0)
    return {"imphash": imphash, "protector_like": protector_like, "signed_blob": sec_size > 0,
            "dlls": len(imports), "empty_std": empty_std, "odd_names": odd_names, "ep_entropy": round(ep_entropy, 2)}
