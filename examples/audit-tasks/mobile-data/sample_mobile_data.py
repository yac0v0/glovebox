#!/usr/bin/env python3
"""Own audit sample: mobile-style local SQLite data layer.

Simulates an app DB in WAL mode holding a (fake) session token.
Audit questions from the manual: is the token plaintext at rest,
does it survive row deletion in the WAL/freelist, and what does a
before/after snapshot diff show? All data is invented locally.
"""
import hashlib, os, sqlite3, sys, tempfile

def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()[:16] if os.path.exists(p) else "-"

def contains(p, needle):
    return os.path.exists(p) and needle in open(p, "rb").read()

def main():
    d = tempfile.mkdtemp(prefix="gb-mobile-")
    db = os.path.join(d, "app.db")
    token = b"GB-FAKE-SESSION-2026"
    con = sqlite3.connect(db)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE session(user TEXT, token TEXT)")
    con.execute("INSERT INTO session VALUES('demo', ?)", (token.decode(),))
    con.commit()
    print("journal_mode:", con.execute("PRAGMA journal_mode").fetchone()[0])
    print(f"snapshot1 db={sha(db)} wal={sha(db+'-wal')}")
    print("token plaintext in db:", contains(db, token), "| in wal:", contains(db + "-wal", token))
    # user logs out: row deleted, but no VACUUM / secure_delete
    con.execute("DELETE FROM session"); con.commit()
    print(f"snapshot2 db={sha(db)} wal={sha(db+'-wal')}")
    print("after DELETE token still in db:", contains(db, token),
          "| in wal:", contains(db + "-wal", token))
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)"); con.commit(); con.close()
    print("after checkpoint+close token in db:", contains(db, token))
    print("audit: plaintext token at rest; DELETE alone does not erase it "
          "(WAL/freelist residual) -> encrypt at rest (SQLCipher/Keystore), "
          "secure_delete=ON + VACUUM on logout, short-lived tokens")

if __name__ == "__main__":
    main()
