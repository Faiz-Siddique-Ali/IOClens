"""Extract IOCs from a threat report and hunt for them in a log file."""
import ipaddress, re, sys

PATTERNS = {
    "ip": r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)",
    "domain": r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|xyz|top|example)\b",
    "sha256": r"\b[a-f0-9]{64}\b",
}

# reports often write evil[.]com so nobody clicks it by mistake
def refang(text):
    return text.replace("[.]", ".").replace("hxxp", "http")

def public_or_doc(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    local = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
    return not any(a in n for n in local)

def extract(text):
    text = refang(text).lower()
    found = {(kind, v) for kind, p in PATTERNS.items() for v in re.findall(p, text)}
    return sorted((k, v) for k, v in found if k != "ip" or public_or_doc(v))

def hunt(iocs, lines):
    hits = []
    for number, line in enumerate(lines, 1):
        low = line.lower()
        for kind, v in iocs:
            if re.search(rf"(?<![\w-])(?<!\d\.){re.escape(v)}(?![\w-]|\.\w)", low):
                hits.append((number, kind, v))
    return hits

if __name__ == "__main__":
    with open(sys.argv[1]) as r, open(sys.argv[2]) as l:
        iocs = extract(r.read())
        hits = hunt(iocs, l)
    print(f"{len(iocs)} indicators, {len(hits)} matches")
    for number, kind, v in hits:
        print(f"line {number}: {kind} {v}")
