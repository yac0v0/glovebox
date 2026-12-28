#!/usr/bin/env python3
"""Own audit sample: a private TCP protocol, server + client in one.

Frame: magic 'GB' | version u8 | type u8 | length u16be | payload | xor u8
Audit targets (all on 127.0.0.1, own code): plaintext token in payload,
single-byte XOR checksum (no integrity/authenticity), and whether the
server trusts the length field without a cap. Findings drive the
manual fix: TLS or AEAD, HMAC, length cap before allocation.
"""
import json, socket, struct, threading

MAGIC, VERSION, MAX_PAYLOAD = b"GB", 1, 4096

def frame(mtype: int, payload: bytes) -> bytes:
    head = MAGIC + bytes([VERSION, mtype]) + struct.pack(">H", len(payload))
    chk = 0
    for b in head + payload:
        chk ^= b
    return head + payload + bytes([chk])

def parse(buf: bytes):
    assert buf[:2] == MAGIC, "bad magic"
    ver, mtype, length = buf[2], buf[3], struct.unpack(">H", buf[4:6])[0]
    payload, chk = buf[6:6 + length], buf[6 + length]
    x = 0
    for b in buf[:6 + length]:
        x ^= b
    return ver, mtype, length, payload, chk == x

def serve_once(port_holder, captured):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0)); srv.listen(2)
    port_holder.append(srv.getsockname()[1])
    for _ in range(2):
        conn, _ = srv.accept()
        data = conn.recv(65536)
        captured.append(data)
        if len(data) >= 6:
            declared = struct.unpack(">H", data[4:6])[0]
            if declared > MAX_PAYLOAD:
                conn.sendall(frame(0x7F, b'{"error":"length over cap, rejected"}'))
            else:
                conn.sendall(frame(0x02, b'{"ok":true}'))
        conn.close()
    srv.close()

def main():
    port, captured = [], []
    t = threading.Thread(target=serve_once, args=(port, captured), daemon=True)
    t.start()
    while not port:
        pass
    # 1) normal login frame with a (fake, own) token
    payload = json.dumps({"user": "demo", "token": "GB-FAKE-TOKEN-2026"}).encode()
    f = frame(0x01, payload)
    print("frame_hex:", f.hex())
    print("frame_len:", len(f), "payload_visible:", b"GB-FAKE-TOKEN-2026" in f)
    with socket.create_connection(("127.0.0.1", port[0])) as c:
        c.sendall(f); print("reply:", parse(c.recv(65536))[3].decode())
    # 2) length-field abuse against own server: declare 60000, send little
    evil = MAGIC + bytes([VERSION, 0x01]) + struct.pack(">H", 60000) + b"{}"
    with socket.create_connection(("127.0.0.1", port[0])) as c:
        c.sendall(evil); print("oversize_reply:", parse(c.recv(65536))[3].decode())
    ver, mtype, length, pl, chk_ok = parse(captured[0])
    print(f"parsed: version={ver} type={mtype} length={length} xor_ok={chk_ok}")
    print("audit: token plaintext on wire =", b"GB-FAKE-TOKEN-2026" in captured[0],
          "| integrity = 1-byte XOR only | length cap enforced =", MAX_PAYLOAD)

if __name__ == "__main__":
    main()
