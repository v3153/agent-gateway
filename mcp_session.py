"""Drive an MCP stdio process with requests from a file, holding stdin open
long enough for asynchronous responses, capturing stdout to a file.
Usage: python mcp_session.py out.jsonl requests.jsonl <command...>"""
import os, subprocess, sys, threading, time

out_path, req_path = sys.argv[1], sys.argv[2]
cmd = sys.argv[3:]
requests = [l.rstrip("\n") for l in open(req_path, encoding="utf-8") if l.strip()]
proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL, text=True, encoding="utf-8")
out = open(out_path, "w", encoding="utf-8")

def read():
    for line in proc.stdout:
        out.write(line)
        out.flush()

threading.Thread(target=read, daemon=True).start()
for r in requests:
    proc.stdin.write(r + "\n")
    proc.stdin.flush()
    time.sleep(0.3)
time.sleep(float(os.environ.get("HOLD", "4")))
proc.stdin.close()
proc.wait()
time.sleep(0.2)
out.close()
