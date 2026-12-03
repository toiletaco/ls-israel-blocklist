#!/usr/bin/env python3
"""Build a Little Snitch .lsrules blocklist for one country from IPinfo Lite.

Usage: python3 build_blocklist.py ipinfo_lite.csv.gz IL Israel out.lsrules

- Reads the IPinfo Lite CSV (columns include `network` and `country_code`).
- Keeps both IPv4 and IPv6 networks for the given country code.
- Blocks outgoing connections (denied-remote-addresses) AND incoming
  connections (explicit deny rules with direction "incoming").
- Exits with an error instead of writing a near-empty list, so a broken
  download never replaces a good list.
"""
import csv
import gzip
import ipaddress
import json
import sys

MIN_ENTRIES = 100          # sanity floor; real country lists are far larger
INCOMING_CHUNK = 500       # addresses per incoming rule


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    src, code, name, out = sys.argv[1:]
    code = code.upper()

    opener = gzip.open if src.endswith(".gz") else open
    nets = []
    with opener(src, "rt", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "network" not in reader.fieldnames \
                or "country_code" not in reader.fieldnames:
            sys.exit(f"Unexpected CSV columns: {reader.fieldnames}")
        for row in reader:
            if row["country_code"].strip().upper() != code:
                continue
            nets.append(ipaddress.ip_network(row["network"].strip(), strict=False))

    # Merge adjacent/overlapping ranges to keep the file small.
    v4 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 4))
    v6 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 6))
    addrs = [str(n) for n in v4 + v6]

    if len(addrs) < MIN_ENTRIES:
        sys.exit(f"Only {len(addrs)} networks found for {code}; refusing to "
                 f"write a list that small (check the download).")

    incoming_rules = [
        {
            "action": "deny",
            "direction": "incoming",
            "process": "any",
            "remote-addresses": ",".join(addrs[i:i + INCOMING_CHUNK]),
            "notes": f"Block incoming connections from {name} IPs",
        }
        for i in range(0, len(addrs), INCOMING_CHUNK)
    ]

    rules = {
        "name": f"Block {name} IPs (IPinfo Lite)",
        "description": (f"Blocks connections to and from {name} IPs "
                        f"({len(v4)} IPv4 + {len(v6)} IPv6 networks). "
                        "IP data: IPinfo Lite, https://ipinfo.io, CC BY-SA 4.0."),
        "denied-remote-addresses": addrs,
        "rules": incoming_rules,
    }
    with open(out, "w", encoding="utf-8") as f:
        json.dump(rules, f, indent=1)
    print(f"Wrote {out}: {len(v4)} IPv4 + {len(v6)} IPv6 networks")


if __name__ == "__main__":
    main()
