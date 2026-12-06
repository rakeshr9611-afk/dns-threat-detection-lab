# Lab 04 — Malicious DNS Traffic Detection

**Author:** Rakesh Rajbali · **Focus:** Network threat hunting · **MITRE ATT&CK:** T1071.004, T1568.002, T1048

## Objective
Hunt through a DNS query log for three behaviors that malware commonly shows: command-and-control **beaconing**, **domain generation algorithms (DGA)**, and **DNS tunneling** used to sneak data out. Each detector is built from statistics (timing regularity and Shannon entropy) rather than blocklists, so it can catch domains nobody has seen before.

## Environment
| Item | Value |
|---|---|
| Language | Python 3 (standard library only) |
| Data | `dns_log.csv`, 850 queries from 4 clients over 2 hours (built by `generate_dns_log.py` from a fixed seed) |
| Domains | Reserved `.test` / `.example` names only, so none of them resolve on the real internet |

## How to Run
```bash
python3 generate_dns_log.py                          # build dns_log.csv
python3 detect_dns.py dns_log.csv --json alerts.json
```

## Detection Logic
| Rule | Logic | Why it works |
|---|---|---|
| `BEACON` | ≥ 20 queries from one client to one domain, with a coefficient of variation (CV) of the time gaps ≤ 0.10 | People browse at irregular times. Malware checks in on a timer, so its gaps are nearly identical |
| `DGA` | One client queries ≥ 25 domains it never repeats, with labels of 10–39 characters and Shannon entropy ≥ 3.3 | DGA malware cycles through random-looking names until one resolves. Real domains are short, readable and repeated |
| `TUNNEL` | ≥ 10 queries to one zone with first labels ≥ 40 characters, or TXT queries | Tunneling packs encoded data into long subdomains. TXT records can carry large replies back |

## Results
```
== DNS Threat Report: dns_log.csv (850 queries, 4 clients)

[HIGH] BEACON  10.0.0.47  status.cdn-update.test   110 queries, every 60.1s (jitter CV 0.030)
[HIGH] DGA     10.0.0.58  63 unique domains        e.g. vqdr917qsnf6.test, x7v03nlz6hwdqryzd.test, d9w275pkacd8.example
[HIGH] TUNNEL  10.0.0.34  exfil-zone.test          60 queries, avg first-label length 52 chars, ~4680 bytes encoded
```
**False positives: 0.** None of the 600 normal browsing queries triggered a rule.

## Findings
1. **`10.0.0.47` is beaconing:** 110 check-ins to `status.cdn-update.test`, one every 60 seconds with only about 3% jitter. The name is chosen to look like a harmless CDN. This host should be treated as infected.
2. **`10.0.0.58` is running a DGA:** 63 random, never-repeated domains in a 4-minute burst, which is malware looking for its control server.
3. **`10.0.0.34` is tunneling data out:** 60 TXT queries carrying 52-character hex labels to `exfil-zone.test`, roughly 4.7 KB of encoded data.

## Bug I Hit (and Fixed)
On the first run, the tunneling host was **also** flagged as a DGA, because its long hex labels are high-entropy too. I capped DGA label length below the tunneling threshold, so each behavior now raises exactly one, more accurate alert. Overlapping rules create duplicate alerts and alert fatigue, so tuning them is part of the job.

## Recommendations
- Isolate all three hosts and run endpoint forensics on them.
- Block `cdn-update.test` and `exfil-zone.test` at the DNS resolver, and send DNS through a protective resolver that logs queries.
- Forward resolver logs to the SIEM and run these rules on a schedule.
- Alert on TXT query volume per client and on newly seen domains.

## What I Learned
Statistics catch what blocklists miss. Timing regularity exposes C2 traffic, and entropy plus label length separate DGA and tunneling traffic from real browsing. I also learned to check how detection rules interact, not just whether each one fires.

## Repo Layout
```
generate_dns_log.py   reproducible log generator (creates dns_log.csv)
detect_dns.py         detector
report.txt            console report
alerts.json           machine-readable alerts
```
