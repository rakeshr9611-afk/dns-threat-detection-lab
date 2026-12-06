#!/usr/bin/env python3
"""
Generate a synthetic DNS query log (CSV: ts,client,query,qtype) with a fixed seed.
Hidden in normal browsing traffic:
  - 10.0.0.47 beaconing to one domain every ~60s (C2-style check-ins)
  - 10.0.0.58 querying many random-looking domains (DGA-style)
  - 10.0.0.34 sending long encoded subdomains to one zone (DNS tunneling-style)
All domains under .example / .test (reserved, never resolve).
"""
import csv, random, string
random.seed(7)
rows, T0 = [], 1764300000
normal = ["mail.google.example", "www.youtube.example", "github.example", "api.stripe.example",
          "cdn.jsdelivr.example", "www.reddit.example", "login.microsoft.example", "stjohns.example"]
for c in ["10.0.0.21", "10.0.0.34", "10.0.0.47", "10.0.0.58"]:
    for _ in range(150):
        rows.append((T0 + random.randint(0, 7200), c, random.choice(normal), "A"))
t = T0 + 300
for _ in range(110):                                    # beacon: 60s +/- 3s jitter
    rows.append((int(t), "10.0.0.47", "status.cdn-update.test", "A")); t += random.uniform(57, 63)
for _ in range(80):                                     # DGA burst
    n = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(random.randint(12, 18)))
    rows.append((T0 + 1800 + random.randint(0, 240), "10.0.0.58", n + random.choice([".test", ".example"]), "A"))
for i in range(60):                                     # tunneling-style long labels
    label = "".join(random.choice("abcdef0123456789") for _ in range(52))
    rows.append((T0 + 4000 + i * 5, "10.0.0.34", f"{label}.{i:04x}.data.exfil-zone.test", "TXT"))
rows.sort()
with open("dns_log.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["ts", "client", "query", "qtype"]); w.writerows(rows)
print(f"wrote {len(rows)} queries -> dns_log.csv")
