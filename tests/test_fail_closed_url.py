"""Stored URLs are rebuilt or the constant ``blocked``. Never the caller string.

Break this by returning the input when ``urlsplit`` raises, by storing
``urlsplit``'s exception text, or by keeping a path segment whose text or
percent-decoding contains ``@``. Adding U+FF20 or U+2047 to a separator
table does not pass: a sibling whose NFKC introduces ``/ ? # @ :`` is here
too.
"""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

BLOCKED = "blocked"
PARSE_ERROR = "URL could not be stored"


def _canary(label):
    token = "TWFC" + label + uuid.uuid4().hex[:10]
    assert "***" not in token
    assert token != "***"
    return token


def _shapes(canary_for):
    ff20 = canary_for("ff20")
    nfkc = canary_for("2047")
    sibling = canary_for("ff0f")
    path = canary_for("path")
    encoded = canary_for("pct")
    return (
        (
            "at-ff20",
            "http://user:" + ff20 + "\uff20host.test/x",
            ff20,
            "parse",
        ),
        (
            "nfkc-2047",
            "http://u" + "\u2047" + ":" + nfkc + "@host.test/x",
            nfkc,
            "parse",
        ),
        (
            "nfkc-solidus",
            "http://u" + "\uff0f" + ":" + sibling + "@host.test/x",
            sibling,
            "parse",
        ),
        (
            "path-at",
            "http://host.test/prefix/user:" + path + "@evil.test/x",
            path,
            "rebuild",
        ),
        (
            "path-pct",
            "http://host.test/prefix/user%3A" + encoded + "%40evil.test/x",
            encoded,
            "rebuild",
        ),
    )


class TestFailClosedUrlStorage(unittest.TestCase):
    def test_fragment_userinfo_is_not_stored(self):
        # Break: keeping the fragment verbatim, so search-and-replace is the
        # only thing standing between the password and the stored URL.
        from toolwatch.redact import redact_url, secret_values

        canary = _canary("frag")
        url = "http://host.test/x#user:" + canary + "@evil.test"
        encoded = "http://host.test/x#user%3A" + canary + "%40evil.test"
        for name, raw in (("literal", url), ("percent", encoded)):
            with self.subTest(shape=name):
                self.assertIn(canary, raw)
                if name == "literal":
                    self.assertNotEqual(secret_values(raw), [])
                else:
                    self.assertEqual(secret_values(raw), [])
                stored = redact_url(raw)
                self.assertNotEqual(stored, raw)
                self.assertNotIn(canary, stored)
                self.assertNotIn("@", stored)
                self.assertNotIn("evil.test", stored)
                self.assertEqual(stored, "http://host.test/x")

    def test_diagnostic_text_is_not_rebuilt(self):
        # Break: scrub_obj running the URL rebuild on every string, so a
        # drift detail that contains '?' or '/' is stored as blocked.
        from toolwatch.redact import scrub_obj

        detail = "$.data: missing key next_url?"
        schema = "schema: /properties/a missing"
        row = scrub_obj(
            {
                "url": "http://host.test/x",
                "error": detail,
                "drift_details": [schema],
            },
            urls=["http://host.test/x"],
        )
        self.assertEqual(row["error"], detail)
        self.assertEqual(row["drift_details"], [schema])
        self.assertEqual(row["url"], "http://host.test/x")

    def test_port_zero_is_kept(self):
        from toolwatch.redact import redact_url

        self.assertEqual(redact_url("http://host.test:0/x"), "http://host.test:0/x")

    def test_parse_failure_is_blocked_not_the_caller_string_or_exception(self):
        # Break: redact_url returning the input, or probe storing str(ValueError)
        # which quotes the netloc.
        from toolwatch.redact import redact_url

        for name, url, canary, kind in _shapes(_canary):
            if kind != "parse":
                continue
            with self.subTest(shape=name):
                self.assertIn(canary, url)
                self.assertNotIn("***", url)
                stored = redact_url(url)
                self.assertEqual(stored, BLOCKED)
                self.assertNotEqual(stored, url)
                self.assertNotIn(canary, stored)
                self.assertNotIn("netloc", stored)

    def test_successful_parse_drops_userinfo_and_at_path_segments(self):
        # Break: secret_values is empty, so redact_url returns the input and
        # the path segment keeps the password, including after percent-decoding.
        from toolwatch.redact import redact_url, secret_values

        expected = "http://host.test/prefix/x"
        for name, url, canary, kind in _shapes(_canary):
            if kind != "rebuild":
                continue
            with self.subTest(shape=name):
                self.assertIn(canary, url)
                self.assertNotIn("***", url)
                self.assertEqual(secret_values(url), [])
                stored = redact_url(url)
                self.assertEqual(stored, expected)
                self.assertNotEqual(stored, url)
                self.assertNotIn(canary, stored)
                self.assertNotIn("@", stored)
                self.assertNotIn("evil.test", stored)

    def test_fail_closed_shapes_absent_from_every_sink(self):
        # Break: check_targets persisting the caller URL and the urlsplit
        # exception. Sockets are blocked so a shape that reaches getaddrinfo
        # is not a live probe.
        shapes = _shapes(_canary)
        for name, url, canary, _kind in shapes:
            self.assertIn(canary, url, name)
            self.assertNotIn("***", canary, name)
            self.assertNotIn("***", url, name)

        env_base = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            block = tmp_path / "block"
            block.mkdir()
            (block / "sitecustomize.py").write_text(
                textwrap.dedent(
                    """\
                    import socket
                    _log = __import__("os").environ.get("TOOLWATCH_SOCKET_LOG", "")
                    def _blocked(*args, **kwargs):
                        if _log:
                            with open(_log, "a", encoding="utf-8") as fh:
                                fh.write(repr(args) + "\\n")
                        raise socket.gaierror(socket.EAI_NONAME, "name resolution blocked")
                    socket.getaddrinfo = _blocked
                    socket.create_connection = _blocked
                    """
                ),
                encoding="utf-8",
            )
            socket_log = tmp_path / "sockets.log"
            env = {
                **env_base,
                "PYTHONPATH": str(block) + os.pathsep + str(SRC),
                "TOOLWATCH_SOCKET_LOG": str(socket_log),
            }
            config = tmp_path / "config.json"
            config.write_text(
                json.dumps(
                    {
                        "targets": [
                            {"id": name, "kind": "http", "url": url}
                            for name, url, _canary, _kind in shapes
                        ]
                    },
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
                timeout=30,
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
                timeout=30,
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
                                for name, url, _canary, _kind in shapes
                            ]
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
                timeout=30,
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
            socket_text = socket_log.read_text(encoding="utf-8") if socket_log.exists() else ""
            self.assertIn("host.test", socket_text)
            sinks = {
                "cli": cli.stdout + cli.stderr,
                "json": json_path.read_text(encoding="utf-8"),
                "markdown": md_path.read_text(encoding="utf-8"),
                "mcp": mcp.stdout + mcp.stderr,
                "status": status.stdout + status.stderr,
                "detail_json": detail_text,
            }
            for name, url, canary, kind in shapes:
                for sink, text in sinks.items():
                    with self.subTest(shape=name, sink=sink):
                        self.assertNotIn(canary, text)
                with self.subTest(shape=name, sink="sqlite-blob"):
                    self.assertNotIn(canary.encode(), blob)
                with self.subTest(shape=name, sink="socket-log"):
                    self.assertNotIn(canary, socket_text)
                row = next(item for item in report["targets"] if item["id"] == name)
                with self.subTest(shape=name, sink="stored-url"):
                    self.assertNotEqual(row["url"], url)
                    self.assertNotIn(canary, row["url"])
                    if kind == "parse":
                        self.assertEqual(row["url"], BLOCKED)
                        self.assertEqual(row["error"], PARSE_ERROR)
                        self.assertNotIn("netloc", row["error"])
                        self.assertNotIn(url, row["error"])
                    else:
                        self.assertEqual(row["url"], "http://host.test/prefix/x")
                        self.assertNotIn(canary, row.get("error") or "")
                with self.subTest(shape=name, sink="detail-url"):
                    stored = []
                    for raw in details:
                        item = json.loads(raw)
                        if item.get("id") == name:
                            stored.append(item)
                    self.assertTrue(stored, name)
                    for item in stored:
                        self.assertNotEqual(item["url"], url)
                        self.assertNotIn(canary, item["url"])
                        self.assertNotIn(canary, item.get("error") or "")
                        if kind == "parse":
                            self.assertEqual(item["url"], BLOCKED)
                            self.assertEqual(item["error"], PARSE_ERROR)


if __name__ == "__main__":
    unittest.main()
