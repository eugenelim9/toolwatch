"""UTS #39 one-codepoint separator siblings must not store a password.

Break this test by special-casing one reported codepoint, or by keeping
the scheme-colon name gate on Po/Sk/Lm only. The codepoint lists are the
one-codepoint skeletons from UTS #39 confusables.txt 18.0.0, not the
production sets.
"""
import json
import os
import sqlite3
import subprocess
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

# One-codepoint UTS #39 18.0.0 skeletons. The prototype itself is omitted.
_COLON = (
    0x02D0, 0x02F8, 0x0589, 0x05C3, 0x0703, 0x0704, 0x0831, 0x0903,
    0x0A83, 0x1361, 0x1393, 0x16EC, 0x1803, 0x1809, 0x205A, 0x2236,
    0xA4FD, 0xA789, 0xFE13, 0xFE30, 0xFE55, 0xFF1A, 0x1015B, 0x10AF5,
    0x11002, 0x11082, 0x11182, 0x1123A, 0x115BE, 0x116AC, 0x11838,
    0x11DD9, 0x1D108,
)
# Named colon outside Po/Sk/Lm. Not a UTS #39 colon skeleton (it maps to
# U+0983). A second category stops a U+2982-only special case.
_NAMED_COLON = (0x2982, 0x2360)
_SOLIDUS = (
    0x1735, 0x2041, 0x2044, 0x2215, 0x2571, 0x27CB, 0x29F8, 0x2CC6,
    0x2CC7, 0x2F03, 0x3033, 0x30CE, 0x31D2, 0x31D3, 0x4E3F, 0xFF0F,
    0xFF89, 0x1D23A,
)
_REVERSE_SOLIDUS = (
    0x2216, 0x2572, 0x27CD, 0x29F5, 0x29F9, 0x2F02, 0x31D4, 0x4E36,
    0xFE68, 0xFF3C, 0x1D20F, 0x1D23B,
)
_SPACE = (
    0x00A0, 0x1680, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007,
    0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x2800,
    0x3000,
)


def _user(canary, host):
    return "user:" + canary + "@" + host


class TestUts39SeparatorConfusables(unittest.TestCase):
    def test_one_codepoint_siblings_do_not_keep_the_password(self):
        from toolwatch.redact import redact_url, secret_values

        canary = "TWRT" + uuid.uuid4().hex[:12]
        self.assertNotIn("***", canary)
        self.assertGreaterEqual(len(canary), 8)
        cases = []
        for cp in _COLON + _NAMED_COLON:
            cases.append(("col-%04X" % cp, "http" + chr(cp) + "///" + _user(canary, "host.test/x")))
        for cp in _SOLIDUS:
            cases.append(("sol-%04X" % cp, "http:/" + chr(cp) + "/" + _user(canary, "host.test/x")))
        for cp in _REVERSE_SOLIDUS:
            cases.append(("rev-%04X" % cp, "http:" + chr(cp) + "/" + _user(canary, "host.test/x")))
        for cp in _SPACE:
            cases.append(("sp-%04X" % cp, chr(cp) + "http:///" + _user(canary, "host.test/x")))
        cases.append((
            "lead-two-2800",
            "\u2800\u2800http:///" + _user(canary, "host.test/x"),
        ))
        cases.append((
            "q-1361",
            "http:///host.test/x?next=http" + "\u1361" + "//" + _user(canary, "evil.test/cb"),
        ))
        cases.append((
            "q-16EC",
            "http:///host.test/x?next=http" + "\u16ec" + "//" + _user(canary, "evil.test/cb"),
        ))
        for name, url in cases:
            with self.subTest(shape=name):
                self.assertIn(canary, url)
                self.assertNotIn("***", url)
                redacted = redact_url(url)
                self.assertNotEqual(redacted, url)
                self.assertNotIn(canary, redacted)
                self.assertNotIn("@", redacted)
                self.assertIn("host.test", redacted)
                self.assertIn(canary, secret_values(url))

    def test_confusable_separators_absent_from_every_sink(self):
        canary = "TWRT" + uuid.uuid4().hex[:12]
        self.assertNotIn("***", canary)
        required = (
            0x1361, 0x0831, 0x16EC, 0xA4FD, 0xFE30, 0x0903, 0x2982,
        )
        shapes = [
            ("col-%04X" % cp, "http" + chr(cp) + "///" + _user(canary, "host.test/x"))
            for cp in required
        ]
        shapes.extend([
            ("sol-30CE", "http:/" + "\u30ce" + "/" + _user(canary, "host.test/x")),
            ("sol-4E3F", "http:/" + "\u4e3f" + "/" + _user(canary, "host.test/x")),
            ("sol-2CC6", "http:/" + "\u2cc6" + "/" + _user(canary, "host.test/x")),
            ("rev-4E36", "http:" + "\u4e36" + "/" + _user(canary, "host.test/x")),
            ("sp-2800", "\u2800http:///" + _user(canary, "host.test/x")),
            (
                "q-1361",
                "http:///host.test/x?next=http" + "\u1361" + "//" + _user(canary, "evil.test/cb"),
            ),
        ])
        for name, url in shapes:
            self.assertIn(canary, url, name)
            self.assertNotIn("***", url, name)

        import tempfile

        env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONIOENCODING": "utf-8"}
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            config = tmp_path / "config.json"
            config.write_text(
                json.dumps(
                    {"targets": [{"id": name, "kind": "http", "url": url} for name, url in shapes]},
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
                                {"id": name, "kind": "http", "url": url} for name, url in shapes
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
            detail_text = "\n".join(details)
            sinks = {
                "cli": cli.stdout + cli.stderr,
                "json": json_path.read_text(encoding="utf-8"),
                "markdown": md_path.read_text(encoding="utf-8"),
                "mcp": mcp.stdout + mcp.stderr,
                "status": status.stdout + status.stderr,
                "detail_json": detail_text,
            }
            for name, url in shapes:
                for sink, text in sinks.items():
                    with self.subTest(shape=name, sink=sink):
                        self.assertNotIn(canary, text)
                with self.subTest(shape=name, sink="sqlite-blob"):
                    self.assertNotIn(canary.encode(), blob)
                with self.subTest(shape=name, sink="stored-url"):
                    row = next(item for item in report["targets"] if item["id"] == name)
                    self.assertNotEqual(row["url"], url)
                    self.assertNotIn(canary, row["url"])
                    self.assertIn("host.test", row["url"])


if __name__ == "__main__":
    unittest.main()
