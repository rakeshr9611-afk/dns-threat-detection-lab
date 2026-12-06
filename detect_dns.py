#!/usr/bin/env python3
"""
Suspicious DNS detector (MITRE ATT&CK T1071.004 DNS C2, T1568.002 DGA, T1048 exfiltration).

  BEACON   regular query intervals to one domain (low jitter, many repeats)
  DGA      a client querying many unique high-entropy domains that are rarely repeated
  TUNNEL   long / high-entropy subdomain labels or heavy TXT use toward one zone

Usage: python3 detect_dns.py dns_log.csv --json alerts.json
"""
import argparse, csv, json, math, statistics
from collections import Counter, defaultdict

BEACON_MIN, BEACON_CV = 20, 0.10
DGA_MIN_UNIQUE, DGA_ENTROPY = 25, 3.3
TUNNEL_LABEL_LEN, TUNNEL_MIN = 40, 10


def entropy(s):
    c = Counter(s); n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values()) if n else 0.0


def zone(q):
    return ".".join(q.split(".")[-2:])


def analyze(path):
    rows = list(csv.DictReader(open(path)))
    by_pair, by_client, tunnel = defaultdict(list), defaultdict(list), defaultdict(list)
    for r in rows:
        ts, c, q = int(r["ts"]), r["client"], r["query"].lower()
        by_pair[(c, q)].append(ts); by_client[c].append(q)
        first = q.split(".")[0]
        if len(first) >= TUNNEL_LABEL_LEN or r["qtype"] == "TXT":
            tunnel[(c, zone(q))].append(q)
    alerts = []
    for (c, q), ts in by_pair.items():
        if len(ts) < BEACON_MIN: continue
        ts.sort(); gaps = [b - a for a, b in zip(ts, ts[1:])]
        mean = statistics.mean(gaps); cv = statistics.pstdev(gaps) / mean if mean else 1
        if cv <= BEACON_CV:
            alerts.append(dict(type="BEACON", severity="HIGH", technique="T1071.004", client=c, domain=q,
                               detail=f"{len(ts)} queries, every {mean:.1f}s (jitter CV {cv:.3f})"))
    for c, qs in by_client.items():
        counts = Counter(qs)
        odd = [q for q, n in counts.items() if n == 1 and 10 <= len(q.split(".")[0]) < TUNNEL_LABEL_LEN
               and entropy(q.split(".")[0]) >= DGA_ENTROPY]  # long labels are handled by TUNNEL
        if len(odd) >= DGA_MIN_UNIQUE:
            alerts.append(dict(type="DGA", severity="HIGH", technique="T1568.002", client=c, domain=f"{len(odd)} unique domains",
                               detail=f"e.g. {', '.join(odd[:3])}"))
    for (c, z), qs in tunnel.items():
        if len(qs) >= TUNNEL_MIN:
            avg = statistics.mean(len(q.split(".")[0]) for q in qs)
            alerts.append(dict(type="TUNNEL", severity="HIGH", technique="T1048", client=c, domain=z,
                               detail=f"{len(qs)} queries, avg first-label length {avg:.0f} chars, ~{sum(len(q) for q in qs)} bytes encoded"))
    return alerts, dict(queries=len(rows), clients=len(by_client))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("log"); ap.add_argument("--json"); a = ap.parse_args()
    alerts, st = analyze(a.log)
    print(f"== DNS Threat Report: {a.log} ({st['queries']} queries, {st['clients']} clients)\n")
    for al in alerts:
        print(f"[{al['severity']}] {al['type']:<7} {al['client']:<10} {al['domain']:<24} {al['detail']}")
    if a.json: json.dump(dict(stats=st, alerts=alerts), open(a.json, "w"), indent=2)


if __name__ == "__main__":
    main()
