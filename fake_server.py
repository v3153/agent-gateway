import json, sys
for line in sys.stdin:
    m = json.loads(line)
    r = {"tools": [{"name": "read_file"}, {"name": "delete_file"}]} if m["method"] == "tools/list" else {"content": []}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
