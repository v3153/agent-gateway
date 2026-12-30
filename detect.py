"""Alert rules over the audit log: python detect.py [audit.jsonl]"""
import json, sys
from datetime import datetime

path = sys.argv[1] if len(sys.argv) > 1 else "audit.jsonl"
denied = {}  # tool -> list of timestamps of recent denied calls

for number, line in enumerate(open(path), 1):
    event = json.loads(line)
    tool = str(event.get("tool"))
    reason = event.get("reason", "")
    args = event.get("arguments", {})
    when = datetime.fromisoformat(event["time"])

    # Rule 1: tried to leave the allowed folder
    if tool == "read_file" and reason.startswith("path_outside_root"):
        print(f"HIGH   line {number}: read outside allowed folder (T1083) {args}")

    # Rule 2: tried a delete that was blocked
    if tool.startswith("delete") and event.get("decision") == "deny":
        print(f"MEDIUM line {number}: blocked delete attempt (T1485) {args}")

    # Rule 3: a delete that was allowed through — surface it for review
    if tool.startswith("delete") and event.get("decision") == "allow":
        print(f"INFO   line {number}: delete was allowed, review it (T1485) {args}")

    # Rule 4: same tool denied 3+ times within a minute looks like probing
    if event.get("decision") == "deny":
        times = denied.setdefault(tool, [])
        times[:] = [t for t in times if (when - t).total_seconds() < 60]
        times.append(when)
        if len(times) == 3:
            print(f"MEDIUM line {number}: {tool} denied 3 times within a minute (possible probing)")
