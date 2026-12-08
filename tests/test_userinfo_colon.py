"""A UTS #39 colon used as the password separator must not store the secret.

Break this test by treating only an ASCII ':' as the userinfo colon, or by
catching urlsplit's NFKC ValueError and scrubbing only the query tail. The
codepoint list is the one-codepoint UTS #39 18.0.0 colon skeleton, not the
production set. A sibling in that skeleton still storing the password fails.
"""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

# One-codepoint UTS #39 confusables.txt 18.0.0 colon skeleton. Prototype omitted.
_COLON = (
    0x02D0, 0x02F8, 0x0589, 0x05C3, 0x0703, 0x0704, 0x0831, 0x0903,
    0x0A83, 0x1361, 0x1393, 0x16EC, 0x1803, 0x1809, 0x205A, 0x2236,
    0xA4FD, 0xA789, 0xFE13, 0xFE30, 0xFE55, 0xFF1A, 0x1015B, 0x10AF5,
    0x11002, 0x11082, 0x11182, 0x1123A, 0x115BE, 0x116AC, 0x11838,
    0x11DD9, 0x1D108,
)


def _shapes(canary_for):
    shapes = []
    for cp in _COLON:
        colon = chr(cp)
        label = "%04X" % cp
        canary = canary_for(label)
        user = "user" + colon + canary + "@"
        shapes.append(("ui-" + label, "http://" + user + "host.test/x", canary))
        shapes.append((
            "ui3-" + label,
            "http:///" + user + "host.test/x?next=http://example.test/cb",
            canary,
        ))
        shapes.append((
            "qui-" + label,
            "http:///host.test/x?next=http://" + user + "evil.test/cb",
            canary,
        ))
    return shapes


class TestUserinfoColonConfusable(unittest.TestCase):
    def test_password_colon_confusable_is_not_stored(self):
        # Break: redact_url returning the input when the userinfo colon is
        # U+FF1A (urlsplit ValueError, query-tail only) or U+1361 (urlsplit
        # keeps the password inside the username).
        from toolwatch.redact import redact_url, scrub_text, secret_values

        def canary_for(_label):
            return "TWRC" + uuid.uuid4().hex[:12]

        for name, url, canary in _shapes(canary_for):
            with self.subTest(shape=name):
                self.assertNotIn("***", canary)
                self.assertNotEqual(canary, "***")
                self.assertIn(canary, url)
                redacted = redact_url(url)
                self.assertNotEqual(redacted, url)
                self.assertNotIn(canary, redacted)
                self.assertNotIn("@", redacted)
                self.assertIn("host.test", redacted)
                self.assertIn(canary, secret_values(url))
                # The NFKC error quotes the netloc, not the whole URL.
                quoted = "netloc 'user" + url.split("user", 1)[1].split("/", 1)[0] + "'"
                self.assertIn(canary, quoted)
                self.assertNotIn(canary, scrub_text(quoted, urls=[url]))

    def test_password_colon_confusable_absent_from_every_sink(self):
        # Break: check_targets storing the input URL and the urlsplit
        # exception text, so CLI, JSON, markdown, MCP, status, and
        # detail_json still contain the password.
        def canary_for(label):
            return "TWRC" + label + uuid.uuid4().hex[:8]

        shapes = _shapes(canary_for)
        # Sinks confirmed these; a class fix that misses one still fails above.
        # Keep the subprocess set to the reported rows plus one non-NFKC sibling
        # in each listed shape so a U+FF1A-only patch cannot pass this file.
        sink_names = {
            "ui-FF1A", "ui-FE13", "ui-FE55", "ui-1361",
            "ui3-FF1A", "ui3-1361",
            "qui-1361", "qui-FF1A", "qui-0831", "qui-FE30",
        }
        shapes = [item for item in shapes if item[0] in sink_names]
        self.assertEqual(len(shapes), len(sink_names))
        for name, url, canary in shapes:
            self.assertIn(canary, url, name)
            self.assertNotIn("***", url, name)
            self.assertNotIn("***", canary, name)

        env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONIOENCODING": "utf-8"}
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            config = tmp_path / "config.json"
            config.write_text(
                json.dumps(
                    {"targets": [{"id": name, "kind": "http", "url": url} for name, url, _canary in shapes]},
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            db = tmp_path / "history.sqlite"
            json_path = tmp_path / "report.json"
            md_path = tmp_path / "report.md"
            cli = subprocess.run(
                [
                    sys.executable, "-m", "toolwatch", "check",
                    "--config", str(config), "--allow-private", "--rate-limit", "0",
                    "--timeout", "1", "--db", str(db), "--json", str(json_path),
                    "--markdown", str(md_path),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertIn(cli.returncode, (0, 1), cli.stderr)
            status = subprocess.run(
                [sys.executable, "-m", "toolwatch", "status", "--db", str(db)],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(status.returncode, 0, status.stderr)
            mcp_db = tmp_path / "mcp.sqlite"
            mcp_line = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "check_now",
                        "arguments": {
                            "targets": [
                                {"id": name, "kind": "http", "url": url}
                                for name, url, _canary in shapes
                            ],
                        },
                    },
                },
                ensure_ascii=False,
            )
            mcp = subprocess.run(
                [
                    sys.executable, "-m", "toolwatch.mcp_server",
                    "--db", str(mcp_db), "--allow-private", "--rate-limit", "0",
                ],
                cwd=ROOT,
                env=env,
                input=mcp_line + "\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(mcp.returncode, 0, mcp.stderr)
            con = sqlite3.connect(db)
            try:
                details = [row[0] or "" for row in con.execute("SELECT detail_json FROM checks")]
            finally:
                con.close()
            report = json.loads(json_path.read_text(encoding="utf-8"))
            blob = b"".join(path.read_bytes() for path in tmp_path.glob("*.sqlite*"))
            sinks = {
                "cli": cli.stdout + cli.stderr,
                "json": json_path.read_text(encoding="utf-8"),
                "markdown": md_path.read_text(encoding="utf-8"),
                "mcp": mcp.stdout + mcp.stderr,
                "status": status.stdout + status.stderr,
                "detail_json": "\n".join(details),
            }
            for name, url, canary in shapes:
                for sink, text in sinks.items():
                    with self.subTest(shape=name, sink=sink):
                        self.assertNotIn(canary, text)
                with self.subTest(shape=name, sink="sqlite-blob"):
                    self.assertNotIn(canary.encode(), blob)
                with self.subTest(shape=name, sink="stored-url"):
                    row = next(item for item in report["targets"] if item["id"] == name)
                    self.assertNotEqual(row["url"], url)
                    self.assertNotIn(canary, row["url"])
                    self.assertNotIn("@", row["url"])
                    self.assertIn("host.test", row["url"])


if __name__ == "__main__":
    unittest.main()
