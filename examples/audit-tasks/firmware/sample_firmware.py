#!/usr/bin/env python3
"""Own audit sample: synthetic firmware image, strings + entropy audit.

Builds an invented firmware blob (header | plaintext config | code-like
section | zlib-compressed section | seeded-random section | zero padding
| CRC32 trailer), then audits it like a binwalk/strings/entropy pass:
printable-string extraction, per-section Shannon entropy, embedded
magic scan, and trailer integrity. Findings: plaintext credentials in
config, high entropy alone cannot tell compression from encryption, and
CRC32 detects accidents, not tampering (no signature). All data invented.
"""
import hashlib, math, random, re, struct, zlib
from collections import Counter

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values()) + 0.0

def strings(data: bytes, min_len=6):
    return [m.group().decode() for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data)]

def build() -> tuple[bytes, dict]:
    config = (b"device=GB-FAKE-ROUTER-01\nadmin_user=admin\n"
              b"admin_pass=GB-FAKE-ADMIN-PASS-2026\n"
              b"wifi_psk=GB-FAKE-PSK-1234\nupdate_url=http://example.invalid/fw.bin\n")
    # Code-like: small opcode alphabet, weighted -> mid entropy like real .text
    rng = random.Random(7)
    code = bytes(rng.choices(range(48), weights=[48 - i for i in range(48)], k=4096))
    words = [b"firmware", b"resource", b"table", b"entry", b"driver", b"sensor",
             b"network", b"config", b"update", b"boot", b"kernel", b"device"]
    text = b" ".join(rng.choice(words) for _ in range(6000))
    compressed = zlib.compress(text, 6)
    random_sec = random.Random(42).randbytes(4096)  # stands in for encrypted/opaque data
    sections = {"config": config, "code": code,
                "compressed": compressed, "random": random_sec,
                "padding": b"\x00" * 1024}
    header = b"GBFW" + struct.pack("<HHI", 1, len(sections), 0)  # magic, ver, nsec, reserved
    body = header + b"".join(sections.values())
    image = body + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)
    offsets, off = {}, len(header)
    for name, blob in sections.items():
        offsets[name] = (off, len(blob))
        off += len(blob)
    return image, offsets

def main():
    image, offsets = build()
    print("image_size:", len(image), "sha256:", hashlib.sha256(image).hexdigest()[:16],
          "magic:", image[:4].decode())
    for name, (off, size) in offsets.items():
        print(f"section {name:10s} off={off:5d} size={size:5d} "
              f"entropy={entropy(image[off:off+size]):.3f} bits/byte")
    found = strings(image)
    leaks = [s for s in found if "GB-FAKE" in s]
    print("strings_found:", len(found), "| fake-secret strings:", leaks)
    print("plaintext_admin_pass:", any("admin_pass=GB-FAKE" in s for s in found),
          "| plaintext_http_update_url:", any("http://example.invalid" in s for s in found))
    # Embedded-format magic scan (binwalk-style, own image only)
    for label, magic in [("zlib", b"\x78\x9c"), ("zlib-alt", b"\x78\x01"),
                         ("gzip", b"\x1f\x8b"),
                         ("squashfs", b"hsqs"), ("elf", b"\x7fELF"), ("zip", b"PK\x03\x04")]:
        idx = image.find(magic)
        print(f"magic {label:8s} offset:", idx if idx >= 0 else "absent")
    comp_off, comp_size = offsets["compressed"]
    print("zlib_header:", image[comp_off:comp_off+2].hex(),
          "| zlib_section_decompresses_to:",
          len(zlib.decompress(image[comp_off:comp_off+comp_size])), "bytes")
    # Entropy verdict: compressed and random sections both look 'encrypted'
    e_comp = entropy(image[comp_off:comp_off+comp_size])
    r_off, r_size = offsets["random"]
    e_rand = entropy(image[r_off:r_off+r_size])
    print(f"entropy compressed={e_comp:.3f} random={e_rand:.3f} "
          f"-> entropy alone cannot distinguish compression from encryption:",
          e_comp > 7.0 and e_rand > 7.0)
    # Trailer integrity: CRC32 catches a flipped byte, but anyone can recompute it
    stored = struct.unpack("<I", image[-4:])[0]
    print("crc_ok:", stored == zlib.crc32(image[:-4]) & 0xFFFFFFFF)
    tampered = bytearray(image)
    tampered[offsets["config"][0] + 40] ^= 0x01
    print("crc_detects_flip:", stored != zlib.crc32(bytes(tampered[:-4])) & 0xFFFFFFFF)
    tampered[-4:] = struct.pack("<I", zlib.crc32(bytes(tampered[:-4])) & 0xFFFFFFFF)
    print("crc_recomputable_by_attacker:",
          struct.unpack("<I", tampered[-4:])[0] == zlib.crc32(bytes(tampered[:-4])) & 0xFFFFFFFF)
    assert leaks and e_rand > 7.5
    print("audit: plaintext credentials + http update URL in image; "
          "high-entropy sections need magic/structure analysis, not entropy "
          "verdicts; CRC32 is not authenticity -> signed updates (Ed25519), "
          "per-device credentials, https update channel")

if __name__ == "__main__":
    main()
