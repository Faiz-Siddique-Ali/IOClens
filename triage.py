"""Hunt IOCs across several logs, rank internal hosts and export a CSV report."""
import csv, re, sys
from collections import defaultdict
from ioclens import extract, hunt

WEIGHT = {"sha256": 50, "ip": 30, "domain": 20}
HOST = re.compile(r"(?<![\d.])(?:192\.168\.\d{1,3}|10\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3})\.\d{1,3}(?!\.?\d)")

def collect(iocs, logs):
    rows = []
    for name, lines in logs:
        for number, kind, value in hunt(iocs, lines):
            m = HOST.search(lines[number - 1])
            rows.append({"file": name, "line": number, "host": m.group() if m else "unknown",
                         "type": kind, "indicator": value})
    return rows

def rank(rows):
    seen = defaultdict(set)
    for r in rows:
        seen[r["host"]].add((r["type"], r["indicator"]))
    scores = {h: min(100, sum(WEIGHT[k] for k, _ in s)) for h, s in seen.items()}
    return sorted(scores.items(), key=lambda x: -x[1])

if __name__ == "__main__":
    with open(sys.argv[1]) as f:
        iocs = extract(f.read())
    logs = []
    for path in sys.argv[2:]:
        with open(path) as f:
            logs.append((path, f.readlines()))
    rows = collect(iocs, logs)
    with open("findings.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["file", "line", "host", "type", "indicator"])
        w.writeheader()
        w.writerows(rows)
    for host, score in rank(rows):
        print(f"{host}: risk {score}/100")
    print(f"{len(rows)} matches saved to findings.csv")
