#!/usr/bin/env python3
"""Own audit sample: Python bytecode (.pyc) shipped without source.

Compiles an invented module (fake hard-coded API key + client-side token
check) to .pyc in a temp dir, then audits the .pyc alone: header magic,
marshal code-object constants, disassembly of the check, and a raw
strings scan. Finding: .pyc is not protection -- constants and logic are
recoverable verbatim, so secrets/authorization must live server-side.
Stdlib only, no network, all data invented.
"""
import dis, hashlib, importlib.util, marshal, os, py_compile, tempfile, types

SOURCE = '''
API_KEY = "GB-FAKE-PYC-KEY-2026"
ENDPOINT = "https://example.invalid/v1/check"

def check_token(tok):
    return tok == "GB-FAKE-PYC-TOKEN-42"

def sign(payload):
    return API_KEY + ":" + payload
'''

def walk_consts(code, out):
    for c in code.co_consts:
        if isinstance(c, types.CodeType):
            walk_consts(c, out)
        elif isinstance(c, str):
            out.append(c)

def main():
    d = tempfile.mkdtemp(prefix="gb-pyc-")
    src, pyc = os.path.join(d, "client.py"), os.path.join(d, "client.pyc")
    open(src, "w").write(SOURCE)
    py_compile.compile(src, cfile=pyc, doraise=True)
    raw = open(pyc, "rb").read()
    print("pyc_size:", len(raw), "sha256:", hashlib.sha256(raw).hexdigest()[:16])
    print("magic_ok:", raw[:4] == importlib.util.MAGIC_NUMBER,
          "header_bytes: 16 (magic+flags+timestamp+source_size)")
    # Audit the .pyc alone: source is deleted first, like a shipped artifact.
    os.remove(src)
    code = marshal.loads(raw[16:])
    consts = []
    walk_consts(code, consts)
    print("recovered_consts:", sorted(set(consts)))
    print("fake_key_recovered:", "GB-FAKE-PYC-KEY-2026" in consts)
    print("raw_strings_contains_key:", b"GB-FAKE-PYC-KEY-2026" in raw)
    check = next(c for c in code.co_consts
                 if isinstance(c, types.CodeType) and c.co_name == "check_token")
    ops = [i.opname for i in dis.get_instructions(check)]
    print("check_token_ops:", " ".join(ops))
    print("compare_op_present:", any(o.startswith("COMPARE") for o in ops))
    # Recovered expected value actually passes the shipped check (own code).
    ns = {}
    exec(code, ns)
    recovered = next(c for c in consts if c.startswith("GB-FAKE-PYC-TOKEN"))
    print("wrong_token_accepted:", ns["check_token"]("nope"),
          "| recovered_token_accepted:", ns["check_token"](recovered))
    assert "GB-FAKE-PYC-KEY-2026" in consts and ns["check_token"](recovered)
    print("audit: .pyc-only shipping leaks hard-coded secrets and the exact "
          "client-side check -> keep keys/authorization on the server, "
          "ship short-lived scoped tokens, treat bytecode as public source")

if __name__ == "__main__":
    main()
