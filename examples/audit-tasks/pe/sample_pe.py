#!/usr/bin/env python3
"""Own-sample PE audit: build a minimal PE-like file with a plaintext
license string, then audit it (header parse + strings). Defensive only:
shows why client-side plaintext checks leak. No real binary involved."""
import struct, sys
def build(path):
    dos = b"MZ" + b"\x00"*58 + struct.pack("<I", 64)
    sig = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = b"\x00"*240
    sect = b".rdata\x00\x00" + struct.pack("<IIIIIIHHI", 64, 0x1000, 512, 512, 0,0,0,0,0x40000040)
    data = b"LICENSE-CHECK-PLAINTEXT-KEY-1234\x00" + b"\x00"*200
    open(path,"wb").write(dos+sig+opt+sect+data)
def audit(path):
    b=open(path,"rb").read()
    assert b[:2]==b"MZ" and b[64:68]==b"PE\x00\x00", "not PE-like"
    machine, nsect = struct.unpack_from("<HH", b, 68)
    print(f"machine=0x{machine:04x} sections={nsect}")
    hits=[s for s in b.split(b"\x00") if b"LICENSE" in s]
    print("plaintext strings:", [h.decode() for h in hits])
    print("finding: client plaintext license string -> move check server-side / hash")
if __name__=="__main__":
    build("/tmp/sample_pe.exe"); audit("/tmp/sample_pe.exe")
