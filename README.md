# agent-gateway

A permission proxy that sits between an AI agent and an MCP tool server over
stdio. It is a learning and portfolio project, not production security
software, and AI tools helped design, write and test it. Everything it
claims to do below was actually run at least once; anything not listed as
tested should be assumed untested.

## The problem it solves

An MCP agent can ask a tool server to read and delete files, and the
server simply acts on whatever request arrives. This proxy is a gate in
between: every `tools/call` request is judged against a policy and denied
by default, with only the tools, arguments and folder roots listed in the
policy passing through. Requests are logged to a tamper-evident audit
chain, scanned for credential shapes before being written down, and the
dangerous tools can be held until a human approves them in a separate
terminal. Any other MCP method, such as `initialize` or the `tools/list`
request, is forwarded to the server unchanged, unchecked and unlogged;
only the tool list in the server's replies is filtered down to the policy.

```
            MCP messages (JSON-RPC lines over stdio)
   AI agent  ─────────────────────────────────────►  proxy.py
                                                       │
                    policy.json  ──── allow list, path roots, approval list
                                                       │
                    approvals/   ◄─── approve.py  (human, second terminal)
                    folder            y / n, 60 s timeout
                                                       │
                    audit.jsonl  ──── hash-chained, redacted decisions
                                                       │
                                                       ▼
                                             MCP tool server (stdio)
                                  e.g. server-filesystem pinned to one folder
```

## Pieces

- `proxy.py`: the proxy. Default deny for tools and arguments, rate limit,
  path checks (string rules plus real symlink resolution), approval flow,
  hash-chained and redacted audit log.
- `policy.json`: the main policy used with the fake server demo.
- `verify.py`: replays the audit log and checks every hash link.
- `detect.py`: alert rules on the audit log: reads outside the allowed
  folder, blocked deletes, allowed deletes (for human review) and the same
  tool denied three times within a minute.
- `approve.py`: the human approval console for the approvals folder.
- `test_proxy.py`: unit tests for the decision function, the approval flow
  and the log redaction.
- `fake_server.py`, `demo.sh`: a minimal MCP-style server and a scripted
  demo of allow, deny and audit.
- `test_policy.json`, `reqA.jsonl`, `reqB.jsonl`, `mcp_session.py`,
  `mcp_test/`: the test against the real MCP filesystem server, including
  dummy files only.

## Setup

The proxy itself needs Python 3 standard library only. The real-server test
additionally needs Node.js and the pinned server package:

    npm install --save-exact --ignore-scripts @modelcontextprotocol/server-filesystem@2.4.3

`node_modules/` is git-ignored. The install was run once during testing
with `npm audit` reporting zero vulnerabilities.

## Run the demo (fake server, no Node needed)

    sh demo.sh

On Windows this script needs Git Bash (a POSIX shell), which comes with Git
for Windows. From PowerShell, run it through Git's own bash:

    & "C:\Program Files\Git\bin\bash.exe" demo.sh

It starts the proxy in front of `fake_server.py` and sends a `tools/list`
request, an allowed read, a `..` traversal read, two reads of `/etc/passwd`
and `/etc/shadow` outside the root, a delete outside the tmp subfolder
(blocked) and a delete inside the tmp subfolder. That last delete passes
the policy but needs human approval, so the proxy pauses waiting for it:
either answer it from a second terminal with `python approve.py approvals`
(to let the delete through and see it logged as allowed), or let the 60
second timeout deny it. Afterwards the script verifies the audit chain
with `verify.py`. `python detect.py audit.jsonl` then prints the traversal
and `/etc` reads as HIGH alerts, the blocked delete as MEDIUM, the
repeated `read_file` denials as a possible-probing alert, and, only if the
approval was granted, the allowed delete for review. The script calls
`python`, not `python3`; if your system only provides `python3`, run the
two proxy and verify commands by hand or adjust the script.

## Run the unit tests

    python -m unittest test_proxy -v

## Run the real-server test

1. Replace every `<PROJECT_ROOT>` in `test_policy.json`, `reqA.jsonl` and
   `reqB.jsonl` with this folder's absolute path using forward slashes
   (for example `C:/Users/you/proj/agent-gateway`). The paths must point at
   this checkout; Windows backslash-style arguments are rejected on
   purpose.
2. Session A, allowed and blocked reads:

       python mcp_session.py sessionA_out.jsonl reqA.jsonl python proxy.py test_policy.json audit.jsonl approvals -- node node_modules/@modelcontextprotocol/server-filesystem/dist/index.js "<PROJECT_ROOT>/mcp_test"

3. Session B, the approval write. Start the same command with
   `reqB.jsonl`, `audit.jsonl` and `approvals` in a first terminal (it
   waits for the human), then in a second terminal run
   `python approve.py approvals`, review the shown request and answer `y`
   within 60 seconds.
4. Inspect the results: `python verify.py audit.jsonl` must print
   `chain OK`, and `python detect.py audit.jsonl` prints the blocked read.
   The approval itself was a write, and `detect.py` has no rule for writes;
   its delete rules key on tool names starting with `delete`. So the
   approved write shows up in `audit.jsonl` instead, as the
   `approval_requested` record followed by the `allow` record with reason
   `approved`, both carrying the same approval ID. Those audit records
   show `password=[REDACTED]`, `token [REDACTED]` and `[REDACTED]` for the
   email, while `mcp_test/out.txt` on disk contains the original text:
   redaction applies to the log only, never to what the server receives.

## What was actually tested, and where

All of the following was run on Microsoft Windows 11 Home Single Language
version 10.0.26300, with Python 3.14.0. The real-server tests additionally
used Node.js v24.13.1 with npm 11.8.0 and
`@modelcontextprotocol/server-filesystem` pinned to exactly 2.4.3. The
fake-server demo used the `/srv/agent-data` path strings from
`policy.json` against `fake_server.py`; those string checks were exercised,
but no `/srv` filesystem existed.

Unit tests (30 passing): the allowed baseline; denial of an unlisted tool,
an unlisted argument, a non-string path value, `..` traversal (shallow,
deep), an absolute out-of-root path, a look-alike root
(`/srv/agent-data-evil`), a regex mismatch and the rate limit; a symlink
inside the root pointing outside it (created with `os.symlink` in a
temporary directory and denied after real-path resolution); the approval
flow granting on an exact human approval, denying on a human "no", on a
60-second-style timeout, on a mismatched approval ID, on altered approval
arguments, on an unusable approvals folder, and refusing a second allow for
a consumed approval; redaction of nested AWS-style key IDs, GitHub token
prefixes, `password=` fragments, Bearer and token-adjacent strings, emails,
string values under secret-named keys, and non-string secret values
(number and list), while ordinary prose, paths and reason codes stayed
readable, and the hash chain still verified over redacted records.

End to end with the fake server: allowed call forwarded, blocked calls
answered by the proxy itself, audit chain OK, detect rules firing for a
traversal read, a blocked delete, an allowed delete and a repeated-denial
burst, and an approval grant recorded as `approval_requested` then
`allow`/`approved` with the consumed request file removed.

End to end with the pinned filesystem server: the proxy advertised only
`read_file` and `write_file` from `tools/list`; an allowed read of a dummy
file returned the file's real contents; a read of `proxy.py` outside the
test folder was blocked with `path_outside_root` and never reached the
server; an approved `write_file` created `mcp_test/out.txt` with the
original content while both its audit records showed the redacted
argument; `verify.py` reported the chain OK across both sessions.

Not tested: any MCP client other than the request scripts above; servers
other than the pinned filesystem server; concurrent sessions; Linux or
macOS behavior of the symlink and realpath paths; the approval flow under a
tool server that streams notifications.

## Known limitations

- An agent that also has shell access can self-approve: the approvals
  folder is authenticated by nothing. Any process that can write files
  there can answer its own request, and the audit log records only that an
  approval file said yes, never who wrote it.
- Time-of-check to time-of-use races: the proxy resolves the path, then a
  different process opens it later. A symlink swapped in that window, a
  hard link, or a mount point inside the root can escape the check.
- Redaction is pattern-based: it catches known credential shapes (AWS-style
  key IDs, GitHub prefixes, `password=`, Bearer and token-adjacent strings,
  emails) and secret-named keys. Unknown formats, other PII such as phone
  numbers or addresses, and deliberately split or encoded secrets pass
  through to the log.
- Approval blocks the whole proxy: one pending request stops all other
  traffic for up to 60 seconds, there is no queue, and a human must poll
  `approve.py` to notice a request.
- Additional gaps, stated plainly: the policy file itself is trusted
  unauthenticated; the rate limit is global rather than per tool; backslash
  containing arguments fail closed, which is safe but rejects legitimate
  Windows-style paths; the audit chain detects editing only when the
  attacker cannot recompute the hashes, since hashes carry no secret key;
  and secrets still exist in the approvals folder while pending, in the
  process memory carrying the MCP stream, and in the tool server by design.

Nothing has been published or pushed from this machine, and runtime
artifacts such as `node_modules/`, `__pycache__/`, audit logs, approvals
folders and session capture files stay out of version control through
`.gitignore`.
