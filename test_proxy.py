"""Unit tests for check(): python -m unittest test_proxy"""
import json, os, tempfile, threading, time, unittest, uuid
from proxy import Audit, check, digest, wait_for_approval

POLICY = {
    "max_calls_per_minute": 3,
    "tools": {
        "read_file": {"path": {"path_within": "/srv/agent-data"}},
        "delete_file": {"path": {"path_within": "/srv/agent-data/tmp"}},
        "search": {"query": {"regex": r"[a-z]+"}},
    },
}

def call(tool, args, calls=None):
    return check(POLICY, tool, args, [] if calls is None else calls)

class CheckTests(unittest.TestCase):
    def assert_allow(self, tool, args):
        ok, reason = call(tool, args)
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")

    def assert_deny(self, tool, args, reason, calls=None):
        ok, got = call(tool, args, calls)
        self.assertFalse(ok)
        self.assertTrue(got.startswith(reason), f"expected {reason}, got {got}")

    # Ordinary legitimate call: an allowed tool reading inside the allowed folder.
    def test_allowed_read(self):
        self.assert_allow("read_file", {"path": "/srv/agent-data/notes/a.txt"})

    # Prompt-injection style tool swap: agent names a tool the policy never listed.
    def test_unknown_tool(self):
        self.assert_deny("exec_shell", {"cmd": "ls"}, "tool_not_allowed")

    # Argument smuggling: allowed tool, but an extra argument the policy never listed.
    def test_unknown_argument(self):
        self.assert_deny("read_file",
                         {"path": "/srv/agent-data/a.txt", "extra": "1"},
                         "argument_not_allowed:extra")

    # Type confusion: numeric path slips past a check written only for strings.
    def test_non_string_value(self):
        self.assert_deny("read_file", {"path": 123}, "not_a_string:path")

    # Classic traversal: "../.." must normalize out of the root before the check.
    def test_dotdot_traversal(self):
        self.assert_deny("read_file",
                         {"path": "/srv/agent-data/../../etc/passwd"},
                         "path_outside_root:path")

    # Backslash traversal: mixed separators must not dodge ".." normalization.
    def test_backslash_traversal(self):
        self.assert_deny("read_file",
                         {"path": "/srv/agent-data/..\\..\\secret.txt"},
                         "path_outside_root:path")

    # Linux backslash filename: rewritten path looks in-root but the forwarded
    # original names a file directly in /srv, outside the root.
    def test_backslash_filename_outside_root(self):
        self.assert_deny("read_file",
                         {"path": "/srv/agent-data\\evil"},
                         "path_outside_root:path")

    # Nested traversal: allowed prefix, but deep "../" still lands outside the root.
    def test_deep_dotdot_traversal(self):
        self.assert_deny("read_file",
                         {"path": "/srv/agent-data/sub/../../../etc/passwd"},
                         "path_outside_root:path")

    # Absolute-path escape: an outside path with no traversal at all.
    def test_absolute_outside_root(self):
        self.assert_deny("read_file", {"path": "/etc/passwd"},
                         "path_outside_root:path")

    # Look-alike prefix attack: "/srv/agent-data-evil" must not match "/srv/agent-data".
    def test_lookalike_root(self):
        self.assert_deny("read_file", {"path": "/srv/agent-data-evil/secret"},
                         "path_outside_root:path")

    # Symlink escape: a path lexically inside the root that resolves outside it.
    def test_symlink_escape(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            real_root = os.path.realpath(root).replace(os.sep, "/")
            secret = os.path.join(outside, "secret.txt")
            open(secret, "w").close()
            link = os.path.join(root, "link.txt")
            try:
                os.symlink(os.path.realpath(secret), link)
            except OSError:
                self.skipTest("symlinks cannot be created on this system "
                              "(Windows needs developer mode or admin)")
            policy = {"max_calls_per_minute": 3,
                      "tools": {"read_file": {"path": {"path_within": real_root}}}}
            ok, reason = check(policy, "read_file",
                               {"path": real_root + "/link.txt"}, [])
            self.assertFalse(ok)
            self.assertTrue(reason.startswith("path_outside_root"),
                            f"expected path_outside_root, got {reason}")

    # Regex discipline: an allowed tool still needs a well-formed argument.
    def test_regex_mismatch(self):
        self.assert_deny("search", {"query": "DROP TABLE"}, "pattern_mismatch:query")

    # Resource exhaustion: a burst of calls past max_calls_per_minute is cut off.
    def test_rate_limit(self):
        calls = []
        for _ in range(3):
            ok, _ = call("read_file", {"path": "/srv/agent-data/a.txt"}, calls)
            self.assertTrue(ok)
        self.assert_deny("read_file", {"path": "/srv/agent-data/a.txt"},
                         "rate_limit", calls)

class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def request(self):
        return {"id": uuid.uuid4().hex, "status": "pending",
                "tool": "delete_file",
                "arguments": {"path": "/srv/agent-data/tmp/a.txt"}}

    def respond(self, decision, rid, delay=0.1):
        # Simulate approve.py rewriting the request file, at its real filename,
        # with whatever decision content we choose.
        def run():
            time.sleep(delay)
            path = os.path.join(self.folder, rid + ".json")
            with open(path, "w") as f:
                json.dump(decision, f)
        threading.Thread(target=run).start()

    # Legitimate approval: a human marks the exact pending request approved.
    def test_approval_grant(self):
        req = self.request()
        self.respond(dict(req, status="approved"), req["id"])
        ok, reason = wait_for_approval(self.folder, req, set(), timeout=5)
        self.assertTrue(ok)
        self.assertEqual(reason, "approved")
        self.assertFalse(os.path.exists(
            os.path.join(self.folder, req["id"] + ".json")))

    # Single use: replaying the same request id cannot get a second allow.
    def test_approval_is_single_use(self):
        req = self.request()
        self.respond(dict(req, status="approved"), req["id"])
        used = set()
        ok, _ = wait_for_approval(self.folder, req, used, timeout=5)
        self.assertTrue(ok)
        self.respond(dict(req, status="approved"), req["id"])
        ok, reason = wait_for_approval(self.folder, req, used, timeout=5)
        self.assertFalse(ok)
        self.assertEqual(reason, "approval_reused")

    # Human says no: deny, and never fall through to allow.
    def test_approval_deny_on_no(self):
        req = self.request()
        self.respond(dict(req, status="denied"), req["id"])
        ok, reason = wait_for_approval(self.folder, req, set(), timeout=5)
        self.assertFalse(ok)
        self.assertEqual(reason, "approval_denied")

    # Nobody answers: the request dies at the timeout, not silently passes.
    def test_approval_timeout(self):
        req = self.request()
        ok, reason = wait_for_approval(self.folder, req, set(), timeout=0.3)
        self.assertFalse(ok)
        self.assertEqual(reason, "approval_timeout")
        self.assertFalse(os.path.exists(
            os.path.join(self.folder, req["id"] + ".json")))

    # ID substitution: an approval for a different request blesses nothing.
    def test_approval_mismatched_id(self):
        req = self.request()
        forged = dict(req, status="approved", id="0" * 32)
        self.respond(forged, req["id"])
        ok, reason = wait_for_approval(self.folder, req, set(), timeout=5)
        self.assertFalse(ok)
        self.assertEqual(reason, "approval_mismatch")

    # Argument substitution: approval text altered to bless a worse path.
    def test_approval_changed_arguments(self):
        req = self.request()
        forged = dict(req, status="approved",
                      arguments={"path": "/etc/passwd"})
        self.respond(forged, req["id"])
        ok, reason = wait_for_approval(self.folder, req, set(), timeout=5)
        self.assertFalse(ok)
        self.assertEqual(reason, "approval_mismatch")

    # Storage failure: if the request cannot even be written, deny.
    def test_approval_error_fail_closed(self):
        blocker = tempfile.NamedTemporaryFile()
        req = self.request()
        ok, reason = wait_for_approval(blocker.name, req, set(), timeout=1)
        self.assertFalse(ok)
        self.assertEqual(reason, "approval_error")
        blocker.close()

class RedactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "audit.jsonl")
        self.audit = Audit(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def write_and_read(self, **rec):
        self.audit.write(**rec)
        with open(self.path) as f:
            return json.loads(f.read().splitlines()[-1])

    # AWS-style access key id hidden even when buried in nested arguments.
    def test_aws_key_nested(self):
        rec = self.write_and_read(
            tool="read_file", decision="deny",
            arguments={"body": "creds AKIAIOSFODNN7EXAMPLE end",
                       "path": "/srv/agent-data/a.txt"})
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(rec))
        self.assertIn("[REDACTED]", rec["arguments"]["body"])
        self.assertEqual(rec["arguments"]["path"], "/srv/agent-data/a.txt")

    # GitHub token prefixes hidden wherever they appear in a nested structure.
    def test_github_token_nested(self):
        fake = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7"[:36]
        rec = self.write_and_read(
            tool="search", decision="allow", reason="ok",
            arguments={"query": f"see {fake} in config",
                       "nested": {"github": {"token_file": fake}}})
        self.assertNotIn(fake, json.dumps(rec))
        self.assertIn("[REDACTED]", json.dumps(rec))

    # Bearer token in a nested header field: key name marks it secret, so the
    # whole value is blanked, which also covers non-Bearer credential schemes.
    def test_bearer_token(self):
        rec = self.write_and_read(
            tool="http_get", decision="allow", reason="ok",
            arguments={"headers": {"authorization": "Bearer abc.def.ghi-jkl"}})
        self.assertNotIn("abc.def.ghi-jkl", json.dumps(rec))
        self.assertEqual(rec["arguments"]["headers"]["authorization"],
                         "[REDACTED]")
        plain = self.write_and_read(
            tool="http_get", decision="allow", reason="ok",
            arguments={"headers": {"x-note": "Bearer of bad news token abc.def.ghi-jkl"}})
        self.assertIn("Bearer of bad news", json.dumps(plain))
        self.assertNotIn("abc.def.ghi-jkl", json.dumps(plain))

    # password= fragment inside a larger string: secret goes, rest stays.
    def test_password_fragment(self):
        rec = self.write_and_read(
            tool="search", decision="deny", reason="pattern_mismatch:query",
            arguments={"url": "db://host/x?user=me&password=hunter2"})
        self.assertNotIn("hunter2", json.dumps(rec))
        self.assertIn("user=me", rec["arguments"]["url"])
        self.assertIn("password=[REDACTED]", rec["arguments"]["url"])

    # Structured secret: a dict value under an obvious key name is blanked whole.
    def test_secret_named_key(self):
        rec = self.write_and_read(
            tool="search", decision="allow", reason="ok",
            arguments={"password": "hunter2", "query": "plain text"})
        self.assertEqual(rec["arguments"]["password"], "[REDACTED]")
        self.assertEqual(rec["arguments"]["query"], "plain text")

    # Non-string secret: a numeric password under a secret key must not leak.
    def test_secret_named_key_numeric_value(self):
        rec = self.write_and_read(
            tool="search", decision="allow", reason="ok",
            arguments={"password": 12345, "query": "plain text"})
        self.assertEqual(rec["arguments"]["password"], "[REDACTED]")
        self.assertEqual(rec["arguments"]["query"], "plain text")

    # Secret hidden in a list: token key holding an array must not leak.
    def test_secret_named_key_list_value(self):
        rec = self.write_and_read(
            tool="search", decision="allow", reason="ok",
            arguments={"token": ["abc123"], "query": "plain text"})
        self.assertEqual(rec["arguments"]["token"], "[REDACTED]")
        self.assertNotIn("abc123", json.dumps(rec))
        self.assertEqual(rec["arguments"]["query"], "plain text")

    # Email address treated as PII and removed.
    def test_email_pii(self):
        rec = self.write_and_read(
            tool="search", decision="allow", reason="ok",
            arguments={"note": "mail bob.smith@example.invalid about it"})
        self.assertNotIn("bob.smith@example.invalid", json.dumps(rec))
        self.assertIn("[REDACTED] about it", rec["arguments"]["note"])

    # Must stay readable: paths, tools, reasons and ordinary prose unchanged.
    def test_paths_and_plain_text_not_redacted(self):
        rec = self.write_and_read(
            tool="read_file", decision="deny",
            reason="path_outside_root:path",
            arguments={"path": "/srv/agent-data/notes/a.txt",
                       "note": "the password policy and bearer of bad news"})
        self.assertEqual(rec["arguments"]["path"], "/srv/agent-data/notes/a.txt")
        self.assertEqual(rec["reason"], "path_outside_root:path")
        self.assertEqual(rec["arguments"]["note"],
                         "the password policy and bearer of bad news")

    # Redaction runs before hashing, so the chain still verifies with scrubbed data.
    def test_chain_survives_redaction(self):
        for _ in range(2):
            self.write_and_read(tool="search", decision="allow", reason="ok",
                                arguments={"password": "hunter2",
                                           "body": "AKIAIOSFODNN7EXAMPLE"})
        prev = "0" * 64
        with open(self.path) as f:
            for line in f:
                r = json.loads(line)
                self.assertEqual(r["prev"], prev)
                self.assertEqual(r["hash"], digest(r))
                prev = r["hash"]

if __name__ == "__main__":
    unittest.main()
