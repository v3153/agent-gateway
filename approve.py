"""Human approval console: python approve.py [approvals-folder]
Shows pending approval requests and records y/n decisions."""
import json, os, sys

folder = sys.argv[1] if len(sys.argv) > 1 else "approvals"
if not os.path.isdir(folder):
    sys.exit(f"approvals folder not found: {folder}\n"
             "start the proxy first; it creates the folder")
try:
    names = sorted(os.listdir(folder))
except OSError as e:
    sys.exit(f"cannot read approvals folder {folder}: {e}")
if not names:
    print(f"no pending requests in {folder}")
for name in names:
    path = os.path.join(folder, name)
    try:
        with open(path) as f:
            req = json.load(f)
    except (OSError, ValueError):
        print(f"unreadable request file {name}: skipped (it will time out)")
        continue
    if req.get("status") != "pending":
        continue
    print("request id :", req.get("id"))
    print("tool       :", req.get("tool"))
    print("arguments  :", json.dumps(req.get("arguments")))
    answer = input("approve? [y/n] ").strip().lower()
    req["status"] = "approved" if answer == "y" else "denied"
    with open(path, "w") as f:
        json.dump(req, f)
    print("recorded:", req["status"])
