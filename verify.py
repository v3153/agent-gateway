"""Check the audit chain: python verify.py audit.jsonl"""
import json, sys
from proxy import digest
prev = "0" * 64
for n, line in enumerate(open(sys.argv[1]), 1):
    r = json.loads(line)
    if r["prev"] != prev or r["hash"] != digest(r):
        sys.exit(f"TAMPERED at line {n}")
    prev = r["hash"]
print("chain OK")
