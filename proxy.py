#!/usr/bin/env python3
"""MCP stdio permission proxy.
Usage: python proxy.py policy.json audit.jsonl [approvals-dir] -- <server command...>
Default deny: only tools and arguments listed in the policy get through."""
import hashlib, json, os, posixpath, re, subprocess, sys, threading, time, uuid
from datetime import datetime, timezone

lock = threading.Lock()

class Audit:
    """Append-only JSONL where each record hashes the previous one."""
    def __init__(self, path):
        self.path, self.prev = path, "0" * 64
        try:
            with open(path) as f:
                for line in f:
                    self.prev = json.loads(line)["hash"]
        except FileNotFoundError:
            pass

    def write(self, **rec):
        for key in rec:
            rec[key] = redact(rec[key])
        rec.update(time=datetime.now(timezone.utc).isoformat(), prev=self.prev)
        rec["hash"] = self.prev = digest(rec)
        with open(self.path, "a") as f:
            f.write(json.dumps(rec) + "\n")

def digest(rec):
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

SECRET_KEYS = {"password", "passwd", "secret", "token", "api_key", "apikey",
               "access_token", "client_secret", "authorization", "auth"}

def scrub(text):
    """Remove credential-looking substrings; leave ordinary prose and paths."""
    text = re.sub(r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)"
                  r"[0-9A-Z]{16}\b", "[REDACTED]", text)
    text = re.sub(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", "[REDACTED]", text)
    text = re.sub(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", "[REDACTED]", text)
    text = re.sub(r"(?i)\bpassword\s*=\s*[^\s&\"']+",
                  "password=[REDACTED]", text)
    text = re.sub(r"(?i)\btoken\s+[A-Za-z0-9._~+/=-]{8,}",
                  "token [REDACTED]", text)
    text = re.sub(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}",
                  "Bearer [REDACTED]", text)
    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                  "[REDACTED]", text)
    return text

def redact(value):
    """Recursively scrub nested structures before they reach the log."""
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if k.lower() in SECRET_KEYS else redact(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return scrub(value)
    return value


def check(policy, tool, args, calls):
    """Return (allowed, reason)."""
    now = time.monotonic()
    calls[:] = [t for t in calls if now - t < 60]
    calls.append(now)                       # denied attempts count too
    if len(calls) > policy["max_calls_per_minute"]:
        return False, "rate_limit"
    rules = policy["tools"].get(tool)
    if rules is None:
        return False, "tool_not_allowed"
    if not isinstance(args, dict):
        return False, "bad_arguments"
    for name, value in args.items():
        rule = rules.get(name)
        if rule is None:
            return False, f"argument_not_allowed:{name}"
        if not isinstance(value, str):
            return False, f"not_a_string:{name}"
        if "path_within" in rule:
            root, p = rule["path_within"], posixpath.normpath(value)
            real_root = os.path.realpath(root)
            real_p = os.path.realpath(p)
            if ("\\" in value
                    or not p.startswith(root.rstrip("/") + "/")
                    or not real_p.startswith(real_root.rstrip("/\\") + os.sep)):
                return False, f"path_outside_root:{name}"
        if "regex" in rule and not re.fullmatch(rule["regex"], value):
            return False, f"pattern_mismatch:{name}"
    return True, "ok"

def wait_for_approval(folder, request, used=None, timeout=60):
    """Ask a human via the approvals folder. Returns (allowed, reason).
    Every failure path denies; only an exact match of id, tool and
    arguments that a human marked 'approved' allows, once."""
    rid = request["id"]
    if used is not None and rid in used:
        return False, "approval_reused"
    path = os.path.join(folder, rid + ".json")
    try:
        with open(path, "w") as f:
            json.dump(request, f)
    except OSError:
        return False, "approval_error"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(0.2)
        try:
            with open(path) as f:
                decision = json.load(f)
        except (OSError, ValueError):
            continue
        if decision.get("status") == "pending":
            continue
        try:
            os.remove(path)
        except OSError:
            pass
        if used is not None:
            used.add(rid)
        if decision.get("id") != rid:
            return False, "approval_mismatch"
        if (decision.get("tool") != request["tool"]
                or decision.get("arguments") != request["arguments"]):
            return False, "approval_mismatch"
        if decision.get("status") == "approved":
            return True, "approved"
        return False, "approval_" + str(decision.get("status"))
    try:
        os.remove(path)
    except OSError:
        pass
    return False, "approval_timeout"

def send(stream, msg):
    with lock:
        stream.write(json.dumps(msg) + "\n")
        stream.flush()

def main():
    split = sys.argv.index("--")
    head = sys.argv[1:split]
    policy = json.load(open(head[0]))
    audit, calls = Audit(head[1]), []
    approvals = head[2] if len(head) > 2 else "approvals"
    list_ids, used_approvals = set(), set()
    os.makedirs(approvals, exist_ok=True)
    server = subprocess.Popen(sys.argv[split + 1:], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True)

    def from_server():
        for line in server.stdout:
            try:
                msg = json.loads(line)
                if "result" in msg and msg.get("id") in list_ids:
                    list_ids.discard(msg["id"])
                    msg["result"]["tools"] = [t for t in msg["result"]["tools"]
                                              if t["name"] in policy["tools"]]
                send(sys.stdout, msg)
            except (ValueError, KeyError, TypeError, AttributeError):
                print("dropped bad server message", file=sys.stderr)

    reader = threading.Thread(target=from_server)
    reader.start()
    for line in sys.stdin:
        try:
            msg = json.loads(line)
            method = msg.get("method")
        except (ValueError, AttributeError):   # non-JSON or batch: fail closed
            audit.write(decision="deny", reason="unparseable")
            continue
        if method == "tools/list":
            list_ids.add(msg.get("id"))
        if method == "tools/call":
            params = msg.get("params") or {}
            tool, args = params.get("name"), params.get("arguments", {})
            ok, reason = check(policy, tool, args, calls)
            if ok and tool in policy.get("require_approval", []):
                request = {"id": uuid.uuid4().hex, "status": "pending",
                           "tool": tool, "arguments": args}
                audit.write(tool=tool, arguments=args,
                            decision="approval_requested",
                            approval_id=request["id"])
                ok, reason = wait_for_approval(approvals, request,
                                               used_approvals)
                audit.write(tool=tool, arguments=args,
                            decision="allow" if ok else "deny",
                            reason=reason, approval_id=request["id"])
            else:
                audit.write(tool=tool, arguments=args, reason=reason,
                            decision="allow" if ok else "deny")
            if not ok:
                send(sys.stdout, {"jsonrpc": "2.0", "id": msg.get("id"),
                     "error": {"code": -32001, "message": f"Blocked: {reason}"}})
                continue
        server.stdin.write(json.dumps(msg) + "\n")
        server.stdin.flush()
    server.stdin.close()
    server.wait()
    reader.join()

if __name__ == "__main__":
    main()
