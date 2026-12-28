#!/usr/bin/env python3
"""Own audit sample: authentication-log forensics on invented logs.

Generates a deterministic synthetic auth log (normal users + three
planted attack patterns), then parses it back with detectors an auditor
would run: per-IP failure bursts in a sliding window (brute force),
many-users-one-IP (password spraying), success-after-burst, and
off-hours admin success. Checks detectors fire on the planted patterns
and stay quiet on normal traffic. No real logs, no network.
"""
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

BASE = datetime(2026, 12, 28, 9, 0, 0)
LINE = re.compile(r"^(\S+ \S+) auth (\S+) user=(\S+) ip=(\S+)$")

def gen_log() -> list[str]:
    lines = []
    def add(dt, result, user, ip):
        lines.append(f"{dt:%Y-%m-%d %H:%M:%S} auth {result} user={user} ip={ip}")
    # Normal traffic: 3 users, own IPs, occasional typo failure
    for i, user in enumerate(["alice", "bob", "carol"]):
        for h in range(6):
            add(BASE + timedelta(hours=h, minutes=i * 7), "success", user, f"10.0.0.{10+i}")
        add(BASE + timedelta(hours=2, minutes=3 + i), "failure", user, f"10.0.0.{10+i}")
    # Planted 1: brute force on admin from one IP, then a success (compromise?)
    for m in range(40):
        add(BASE + timedelta(hours=3, minutes=m // 4, seconds=(m % 4) * 13),
            "failure", "admin", "203.0.113.9")
    add(BASE + timedelta(hours=3, minutes=11), "success", "admin", "203.0.113.9")
    # Planted 2: password spraying -- one IP, many users, few tries each
    for i in range(24):
        add(BASE + timedelta(hours=4, minutes=i), "failure", f"user{i:02d}", "198.51.100.7")
    # Planted 3: off-hours admin success from a new IP
    add(BASE.replace(hour=3, minute=17), "success", "admin", "192.0.2.55")
    return sorted(lines)

def parse(lines):
    events = []
    for ln in lines:
        m = LINE.match(ln)
        assert m, ln
        ts, result, user, ip = m.groups()
        events.append((datetime.strptime(ts, "%Y-%m-%d %H:%M:%S"), result, user, ip))
    return sorted(events)

def main():
    lines = gen_log()
    events = parse(lines)
    print("log_lines:", len(lines), "| parsed_events:", len(events),
          "| failures:", sum(1 for e in events if e[1] == "failure"),
          "| successes:", sum(1 for e in events if e[1] == "success"))
    fails_by_ip = Counter(ip for _, r, _, ip in events if r == "failure")
    print("failures_by_ip:", dict(fails_by_ip.most_common()))
    # Detector A: >=20 failures from one IP inside any 10-minute window
    burst_ips = set()
    by_ip = defaultdict(list)
    for ts, r, _, ip in events:
        if r == "failure":
            by_ip[ip].append(ts)
    for ip, times in by_ip.items():
        for i, t in enumerate(times):
            window = [x for x in times[i:] if x - t <= timedelta(minutes=10)]
            if len(window) >= 20:
                burst_ips.add(ip)
                print(f"detector brute_force ip={ip} failures_in_10min={len(window)}")
                break
    # Detector B: >=10 distinct users failing from one IP (spraying)
    users_by_ip = defaultdict(set)
    for _, r, user, ip in events:
        if r == "failure":
            users_by_ip[ip].add(user)
    spray_ips = {ip for ip, us in users_by_ip.items() if len(us) >= 10}
    for ip in sorted(spray_ips):
        print(f"detector password_spraying ip={ip} distinct_users={len(users_by_ip[ip])}")
    # Detector C: success from a burst IP after the burst (possible compromise)
    compromise = [(ts, user, ip) for ts, r, user, ip in events
                  if r == "success" and ip in burst_ips]
    print("detector success_after_burst:", [(str(t), u, ip) for t, u, ip in compromise])
    # Detector D: admin success 00:00-05:00
    off_hours = [(ts, ip) for ts, r, user, ip in events
                 if r == "success" and user == "admin" and ts.hour < 5]
    print("detector off_hours_admin_success:", [(str(t), ip) for t, ip in off_hours])
    normal_ips = {"10.0.0.10", "10.0.0.11", "10.0.0.12"}
    print("false_positives_on_normal_ips:",
          sorted(normal_ips & (burst_ips | spray_ips)))
    assert burst_ips == {"203.0.113.9"} and spray_ips == {"198.51.100.7"}
    assert len(compromise) == 1 and len(off_hours) == 1
    assert not (normal_ips & (burst_ips | spray_ips))
    print("audit: brute force + spraying + success-after-burst + off-hours "
          "admin all detected, normal traffic clean -> rate-limit/lockout, "
          "MFA for admin, alert on success-after-burst, centralize logs "
          "off-host so attackers cannot erase the evidence")

if __name__ == "__main__":
    main()
