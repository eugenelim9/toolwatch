"""URL passwords and query tokens must not land in reports or history."""
import json
import sqlite3
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class TestSecretRedaction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=2)

    def test_planted_url_secrets_absent_from_markdown_json_sqlite_and_errors(self):
        # Break: storing the probe URL before the credential check, or keeping
        # access_token on a successful row.
        password = "TWSECRET-pw"
        query = "TWSECRET-query"
        token = "TWSECRET-token"
        key = "TWSECRET-key"
        api_key = "TWSECRET-api-key"
        secret = "TWSECRET-secret"
        auth = "TWSECRET-auth"
        signature = "TWSECRET-signature"
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            token_url = (
                f"http://127.0.0.1:{self.port}/health"
                f"?access_token={query}&token={token}&key={key}&api_key={api_key}"
                f"&secret={secret}&password={password}&auth={auth}&signature={signature}&ok=1"
            )
            cred_url = f"http://operator:{password}@127.0.0.1:{self.port}/health"
            config = tmp_path / "config.json"
            config.write_text(json.dumps({"targets": [
                {"id": "token", "kind": "http", "url": token_url},
                {"id": "creds", "kind": "http", "url": cred_url},
            ]}), encoding="utf-8")
            db = tmp_path / "history.sqlite"
            json_path = tmp_path / "report.json"
            md_path = tmp_path / "report.md"
            proc = subprocess.run(
                [
                    sys.executable, "-m", "toolwatch", "check",
                    "--config", str(config), "--allow-private", "--rate-limit", "0",
                    "--db", str(db), "--json", str(json_path), "--markdown", str(md_path),
                ],
                cwd=ROOT,
                env={**dict(__import__("os").environ), "PYTHONPATH": str(SRC)},
                capture_output=True,
                text=True,
            )
            self.assertIn(proc.returncode, (0, 1), proc.stderr)
            blob = b"".join([
                json_path.read_bytes(),
                md_path.read_bytes(),
                db.read_bytes(),
                proc.stdout.encode(),
                proc.stderr.encode(),
            ])
            for extra in tmp_path.glob("history.sqlite*"):
                blob += extra.read_bytes()
            for planted in (password, query, token, key, api_key, secret, auth, signature):
                self.assertNotIn(planted.encode(), blob, planted)
            report = json.loads(json_path.read_text(encoding="utf-8"))
            token_row = next(row for row in report["targets"] if row["id"] == "token")
            self.assertEqual(token_row["status"], "up")
            self.assertIn("ok=1", token_row["url"])
            self.assertIn("127.0.0.1", token_row["url"])
            cred_row = next(row for row in report["targets"] if row["id"] == "creds")
            self.assertEqual(cred_row["status"], "blocked")
            self.assertNotIn(password, cred_row.get("error") or "")
            con = sqlite3.connect(db)
            try:
                stored = "\n".join(row[0] for row in con.execute("SELECT detail_json FROM checks"))
            finally:
                con.close()
            self.assertNotIn(password, stored)
            self.assertNotIn(query, stored)

    def test_schemeless_url_secrets_absent_from_json_markdown_mcp_and_sqlite(self):
        # Break: redact_url returning the input when '://' is absent, so a
        # path, one-slash, scheme-relative, or userinfo URL is stored raw.
        shapes = (
            ("path", "/health?token=TWREL-schemeless&ok=1", "TWREL-schemeless", "token=***"),
            ("oneslash", "http:/127.0.0.1/health?token=TWONE-SLASH", "TWONE-SLASH", "token=***"),
            ("schemerel", "//operator:TWREL-scheme@127.0.0.1/health", "TWREL-scheme", "***"),
            ("userinfo", "user:TWREL-userinfo@host/x", "TWREL-userinfo", "***"),
        )
        for _name, url, canary, _marker in shapes:
            self.assertIn(canary, url)
            self.assertNotIn("***", url)
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            config = tmp_path / "config.json"
            config.write_text(json.dumps({"targets": [
                {"id": name, "kind": "http", "url": url}
                for name, url, _canary, _marker in shapes
            ]}), encoding="utf-8")
            db = tmp_path / "history.sqlite"
            json_path = tmp_path / "report.json"
            md_path = tmp_path / "report.md"
            env = {**os.environ, "PYTHONPATH": str(SRC)}
            cli = subprocess.run(
                [
                    sys.executable, "-m", "toolwatch", "check",
                    "--config", str(config), "--allow-private", "--rate-limit", "0",
                    "--db", str(db), "--json", str(json_path), "--markdown", str(md_path),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertIn(cli.returncode, (0, 1), cli.stderr)
            mcp_db = tmp_path / "mcp.sqlite"
            mcp_line = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "check_now",
                    "arguments": {"targets": [
                        {"id": name, "kind": "http", "url": url}
                        for name, url, _canary, _marker in shapes
                    ]},
                },
            })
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
            )
            self.assertEqual(mcp.returncode, 0, mcp.stderr)
            report = json.loads(json_path.read_text(encoding="utf-8"))
            for name, _url, canary, marker in shapes:
                with self.subTest(shape=name, sink="json"):
                    self.assertNotIn(canary, json_path.read_text(encoding="utf-8"))
                with self.subTest(shape=name, sink="markdown"):
                    self.assertNotIn(canary, md_path.read_text(encoding="utf-8"))
                with self.subTest(shape=name, sink="mcp"):
                    self.assertNotIn(canary, mcp.stdout)
                    self.assertNotIn(canary, mcp.stderr)
                with self.subTest(shape=name, sink="sqlite"):
                    sqlite_blob = b"".join(path.read_bytes() for path in tmp_path.glob("*.sqlite*"))
                    self.assertNotIn(canary.encode(), sqlite_blob)
                with self.subTest(shape=name, sink="cli-stdout"):
                    self.assertNotIn(canary, cli.stdout)
                    self.assertNotIn(canary, cli.stderr)
                row = next(item for item in report["targets"] if item["id"] == name)
                if marker == "***":
                    self.assertNotIn("@", row["url"])
                else:
                    self.assertIn(marker, row["url"])
                self.assertNotIn(canary, row["url"])
            self.assertIn("ok=1", next(item for item in report["targets"] if item["id"] == "path")["url"])
            self.assertIn("127.0.0.1", next(item for item in report["targets"] if item["id"] == "oneslash")["url"])
            self.assertIn("127.0.0.1", next(item for item in report["targets"] if item["id"] == "schemerel")["url"])
            self.assertIn("host/x", next(item for item in report["targets"] if item["id"] == "userinfo")["url"])

    def test_userinfo_redacted_when_scheme_separator_is_later_in_the_url(self):
        # Break: _prepare_for_parse treating any '://' as the authority
        # separator, so urlsplit keeps the password and every sink stores it.
        shapes = (
            ("query", "user:TWEMB-query@host.test/x?next=http://example.test/cb", "TWEMB-query"),
            ("fragment", "user:TWEMB-frag@host.test/x#http://example.test/cb", "TWEMB-frag"),
            ("path", "user:TWEMB-path@host.test/http://example.test/x", "TWEMB-path"),
            ("oneslash", "http:/user:TWEMB-slash@host.test/x?next=http://example.test/cb", "TWEMB-slash"),
            ("schemerel", "//user:TWEMB-rel@host.test/x?next=http://example.test/cb", "TWEMB-rel"),
        )
        for _name, url, canary in shapes:
            self.assertIn(canary, url)
            self.assertNotIn("***", url)
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            config = tmp_path / "config.json"
            config.write_text(json.dumps({"targets": [
                {"id": name, "kind": "http", "url": url}
                for name, url, _canary in shapes
            ]}), encoding="utf-8")
            db = tmp_path / "history.sqlite"
            json_path = tmp_path / "report.json"
            md_path = tmp_path / "report.md"
            env = {**os.environ, "PYTHONPATH": str(SRC)}
            cli = subprocess.run(
                [
                    sys.executable, "-m", "toolwatch", "check",
                    "--config", str(config), "--allow-private", "--rate-limit", "0",
                    "--timeout", "1",
                    "--db", str(db), "--json", str(json_path), "--markdown", str(md_path),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertIn(cli.returncode, (0, 1), cli.stderr)
            status = subprocess.run(
                [sys.executable, "-m", "toolwatch", "status", "--db", str(db)],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(status.returncode, 0, status.stderr)
            mcp_db = tmp_path / "mcp.sqlite"
            mcp_line = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "check_now",
                    "arguments": {"targets": [
                        {"id": name, "kind": "http", "url": url}
                        for name, url, _canary in shapes
                    ]},
                },
            })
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
            )
            self.assertEqual(mcp.returncode, 0, mcp.stderr)
            con = sqlite3.connect(db)
            try:
                detail = "\n".join(row[0] for row in con.execute("SELECT detail_json FROM checks"))
            finally:
                con.close()
            report = json.loads(json_path.read_text(encoding="utf-8"))
            sqlite_blob = b"".join(path.read_bytes() for path in tmp_path.glob("*.sqlite*"))
            for name, _url, canary in shapes:
                sinks = {
                    "cli-stdout": cli.stdout + cli.stderr,
                    "json": json_path.read_text(encoding="utf-8"),
                    "markdown": md_path.read_text(encoding="utf-8"),
                    "mcp": mcp.stdout + mcp.stderr,
                    "status": status.stdout + status.stderr,
                    "detail_json": detail,
                }
                for sink, text in sinks.items():
                    with self.subTest(shape=name, sink=sink):
                        self.assertNotIn(canary, text, name)
                with self.subTest(shape=name, sink="sqlite-blob"):
                    self.assertNotIn(canary.encode(), sqlite_blob, name)
                with self.subTest(shape=name, sink="url"):
                    row = next(item for item in report["targets"] if item["id"] == name)
                    self.assertNotIn("@", row["url"])
                    self.assertNotIn(canary, row["url"])
                    self.assertIn("host.test", row["url"])
                    self.assertIn("example.test", row["url"])

    def test_extra_slash_userinfo_absent_from_every_sink(self):
        # Break: _prepare_for_parse treating scheme:// plus extra slashes as
        # asis, so urlsplit leaves user:password in the path and every sink
        # stores the input unchanged.
        shapes = (
            ("three", "http:///user:TWXSL-3@host.test/x?next=http://example.test/cb", "TWXSL-3"),
            ("four", "http:////user:TWXSL-4@host.test/x?next=http://example.test/cb", "TWXSL-4"),
            ("https-four", "https:////user:TWXSL-https@host.test/x", "TWXSL-https"),
        )
        for _name, url, canary in shapes:
            self.assertIn(canary, url)
            self.assertNotIn("***", url)
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            config = tmp_path / "config.json"
            config.write_text(json.dumps({"targets": [
                {"id": name, "kind": "http", "url": url}
                for name, url, _canary in shapes
            ]}), encoding="utf-8")
            db = tmp_path / "history.sqlite"
            json_path = tmp_path / "report.json"
            md_path = tmp_path / "report.md"
            env = {**os.environ, "PYTHONPATH": str(SRC)}
            cli = subprocess.run(
                [
                    sys.executable, "-m", "toolwatch", "check",
                    "--config", str(config), "--allow-private", "--rate-limit", "0",
                    "--timeout", "1",
                    "--db", str(db), "--json", str(json_path), "--markdown", str(md_path),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertIn(cli.returncode, (0, 1), cli.stderr)
            status = subprocess.run(
                [sys.executable, "-m", "toolwatch", "status", "--db", str(db)],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(status.returncode, 0, status.stderr)
            mcp_db = tmp_path / "mcp.sqlite"
            mcp_line = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "check_now",
                    "arguments": {"targets": [
                        {"id": name, "kind": "http", "url": url}
                        for name, url, _canary in shapes
                    ]},
                },
            })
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
            )
            self.assertEqual(mcp.returncode, 0, mcp.stderr)
            con = sqlite3.connect(db)
            try:
                details = [json.loads(row[0]) for row in con.execute("SELECT detail_json FROM checks")]
            finally:
                con.close()
            report = json.loads(json_path.read_text(encoding="utf-8"))
            sqlite_blob = b"".join(path.read_bytes() for path in tmp_path.glob("*.sqlite*"))
            detail_text = "\n".join(json.dumps(row) for row in details)
            for name, url, canary in shapes:
                sinks = {
                    "cli-stdout": cli.stdout + cli.stderr,
                    "json": json_path.read_text(encoding="utf-8"),
                    "markdown": md_path.read_text(encoding="utf-8"),
                    "mcp": mcp.stdout + mcp.stderr,
                    "status": status.stdout + status.stderr,
                    "detail_json": detail_text,
                }
                for sink, text in sinks.items():
                    with self.subTest(shape=name, sink=sink):
                        self.assertNotIn(canary, text, name)
                with self.subTest(shape=name, sink="sqlite-blob"):
                    self.assertNotIn(canary.encode(), sqlite_blob, name)
                with self.subTest(shape=name, sink="url"):
                    row = next(item for item in report["targets"] if item["id"] == name)
                    self.assertNotEqual(row["url"], url)
                    self.assertNotIn("@", row["url"])
                    self.assertNotIn(canary, row["url"])
                    self.assertIn("host.test", row["url"])
                    if "example.test" in url:
                        self.assertIn("example.test", row["url"])
                with self.subTest(shape=name, sink="detail-url"):
                    stored = [item["url"] for item in details if item.get("id") == name]
                    self.assertTrue(stored, name)
                    self.assertTrue(all(item != url and canary not in item for item in stored), name)


    def test_separator_noise_and_query_userinfo_absent_from_every_sink(self):
        # Break: _prepare_for_parse only collapsing ASCII slashes at column 0,
        # or _redact_query keeping a non-sensitive value that is itself a URL,
        # so user:password is stored verbatim in every sink.
        shapes = (
            ("lead-space", " http:///user:TWSEP-lead@host.test/x", "TWSEP-lead"),
            ("nbsp", "\u00a0http:///user:TWSEP-nbsp@host.test/x", "TWSEP-nbsp"),
            ("space-colon", "http :///user:TWSEP-colon@host.test/x", "TWSEP-colon"),
            ("bs-mix", "http:/" + "\\" + "/user:TWSEP-bsmix@host.test/x", "TWSEP-bsmix"),
            ("bs-trail", "http:" + "\\\\" + "/user:TWSEP-bstrail@host.test/x", "TWSEP-bstrail"),
            ("fullwidth", "http:" + ("\uff0f" * 3) + "user:TWSEP-fw@host.test/x", "TWSEP-fw"),
            (
                "query-next",
                "http:///host.test/x?next=http://user:TWSEP-next@evil.test/cb",
                "TWSEP-next",
            ),
        )
        self._assert_userinfo_absent_from_sinks(shapes)

    def test_backslash_after_scheme_slashes_redacted_with_sockets_blocked(self):
        # Break: treating the backslash after scheme slashes as the host, so
        # urlsplit never sees the password and the raw URL is stored.
        # Do not live-probe: assert_safe_url reaches getaddrinfo on this shape.
        import socket
        import tempfile
        from unittest import mock

        from toolwatch.probe import check_targets

        canary = "TWSEP-bsauth"
        url = "http://" + "\\" + "/user:" + canary + "@host.test/x"
        self.assertIn(canary, url)
        self.assertNotIn("***", url)
        seen = []

        def blocked(*args, **kwargs):
            seen.append((args, kwargs))
            raise socket.gaierror(socket.EAI_NONAME, "name resolution blocked")

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "history.sqlite"
            with mock.patch("socket.getaddrinfo", blocked), mock.patch(
                "socket.create_connection", blocked
            ):
                report = check_targets(
                    [{"id": "bsauth", "kind": "http", "url": url}],
                    timeout=1,
                    rate_limit_seconds=0,
                    db_path=db,
                )
            row = report["targets"][0]
            self.assertNotEqual(row["url"], url)
            self.assertNotIn("@", row["url"])
            self.assertNotIn(canary, row["url"])
            self.assertIn("host.test", row["url"])
            blob = db.read_bytes()
            self.assertNotIn(canary.encode(), blob)
            con = sqlite3.connect(db)
            try:
                detail = "\n".join(item[0] for item in con.execute("SELECT detail_json FROM checks"))
            finally:
                con.close()
            self.assertNotIn(canary, detail)
            self.assertNotIn(url, detail)
            for args, kwargs in seen:
                self.assertNotIn(canary, repr(args))
                self.assertNotIn(canary, repr(kwargs))

    def test_already_clean_userinfo_shapes_stay_redacted(self):
        # Break: a separator normalization that stops redacting pure backslash
        # runs, extra-slash tokens, or a :// that appears only later.
        from toolwatch.redact import redact_url, secret_values

        shapes = (
            ("three", "http:///user:TWKEEP-3@host.test/x?next=http://example.test/cb", "TWKEEP-3"),
            ("four", "http:////user:TWKEEP-4@host.test/x?next=http://example.test/cb", "TWKEEP-4"),
            ("https-four", "https:////user:TWKEEP-https@host.test/x", "TWKEEP-https"),
            ("query", "user:TWKEEP-q@host.test/x?next=http://example.test/cb", "TWKEEP-q"),
            ("fragment", "user:TWKEEP-frag@host.test/x#http://example.test/cb", "TWKEEP-frag"),
            ("path", "user:TWKEEP-path@host.test/http://example.test/x", "TWKEEP-path"),
            ("oneslash", "http:/user:TWKEEP-slash@host.test/x?next=http://example.test/cb", "TWKEEP-slash"),
            ("path-token", "/health?token=TWKEEP-ptok", "TWKEEP-ptok"),
            ("ip-token", "http:/127.0.0.1/health?token=TWKEEP-ip", "TWKEEP-ip"),
            ("loop", "//user:TWKEEP-loop@127.0.0.1/health", "TWKEEP-loop"),
            ("userinfo", "user:TWKEEP-user@host/x", "TWKEEP-user"),
            ("rel", "//user:TWKEEP-rel@host.test/x?next=http://example.test/cb", "TWKEEP-rel"),
            ("normal", "http://user:TWKEEP-norm@host.test/x", "TWKEEP-norm"),
            ("bs3", "http:" + ("\\" * 3) + "user:TWKEEP-bs3@host.test/x", "TWKEEP-bs3"),
            ("bs2", "http:" + ("\\" * 2) + "user:TWKEEP-bs2@host.test/x", "TWKEEP-bs2"),
            ("token-q", "http:///host.test/x?token=TWKEEP-tokq", "TWKEEP-tokq"),
            ("token-f", "http:///host.test/x#token=TWKEEP-tokf", "TWKEEP-tokf"),
        )
        for name, url, canary in shapes:
            with self.subTest(shape=name):
                self.assertIn(canary, url)
                self.assertNotIn("***", url)
                redacted = redact_url(url)
                self.assertNotEqual(redacted, url)
                self.assertNotIn(canary, redacted)
                if "@" in url:
                    self.assertNotIn("@", redacted)
                if "token=" in url:
                    self.assertIn("token=***", redacted)
                if "@" in url and "token=" not in url:
                    values = secret_values(url)
                    self.assertTrue(values, name)
                    self.assertTrue(any(canary in value for value in values), name)

    def test_separator_character_class_does_not_fail_open(self):
        # Break: special-casing only the last reported example, so one extra
        # space, NBSP before the colon, or a space in the slash run stores
        # the password again.
        from toolwatch.redact import redact_url, secret_values

        shapes = (
            ("two-spaces", "  http:///user:TWCLS-sp@host.test/x", "TWCLS-sp"),
            ("nbsp-colon", "http\u00a0:///user:TWCLS-nc@host.test/x", "TWCLS-nc"),
            ("space-in-slashes", "http:// /user:TWCLS-in@host.test/x", "TWCLS-in"),
            ("four-fullwidth", "http:" + ("\uff0f" * 4) + "user:TWCLS-fw@host.test/x", "TWCLS-fw"),
        )
        for name, url, canary in shapes:
            with self.subTest(shape=name):
                self.assertIn(canary, url)
                self.assertNotIn("***", url)
                redacted = redact_url(url)
                self.assertNotEqual(redacted, url)
                self.assertNotIn(canary, redacted)
                self.assertNotIn("@", redacted)
                self.assertIn("host.test", redacted)
                self.assertIn(canary, secret_values(url))

    def test_separator_codepoint_class_absent_from_every_sink(self):
        # Break: _SOFT_WS is only space/NBSP, _SEP_CHARS is only / \ U+FF0F
        # space/NBSP, and the scheme colon is only U+003A. One sibling in
        # that position stores the password again.
        shapes = (
            ("ideo", "\u3000http:///user:TWCP-ideo@host.test/x", "TWCP-ideo"),
            ("em", "\u2003http:///user:TWCP-em@host.test/x", "TWCP-em"),
            ("thin", "\u2009http:///user:TWCP-thin@host.test/x", "TWCP-thin"),
            ("nnbsp", "\u202fhttp:///user:TWCP-nnbsp@host.test/x", "TWCP-nnbsp"),
            ("zwsp", "\u200bhttp:///user:TWCP-zwsp@host.test/x", "TWCP-zwsp"),
            ("en-space", "\u2002http:///user:TWCP-en@host.test/x", "TWCP-en"),
            ("zwnj", "\u200chttp:///user:TWCP-zwnj@host.test/x", "TWCP-zwnj"),
            ("div-slash", "http:/\u2215/user:TWCP-div@host.test/x", "TWCP-div"),
            ("frac-slash", "http:\u2044//user:TWCP-frac@host.test/x", "TWCP-frac"),
            ("big-solidus", "http:/\u29f8/user:TWCP-big@host.test/x", "TWCP-big"),
            ("fw-colon", "http\uff1a///user:TWCP-fwc@host.test/x", "TWCP-fwc"),
            ("space-fw-colon", "http \uff1a///user:TWCP-spfw@host.test/x", "TWCP-spfw"),
            ("small-colon", "http\ufe55///user:TWCP-smc@host.test/x", "TWCP-smc"),
            ("fw-backslash", "http:\uff3c/user:TWCP-fwb@host.test/x", "TWCP-fwb"),
            ("set-minus", "http:\u2216/user:TWCP-minus@host.test/x", "TWCP-minus"),
            ("rev-op", "http:\u29f5/user:TWCP-rev@host.test/x", "TWCP-rev"),
        )
        self._assert_userinfo_absent_from_sinks(shapes)

    def test_separator_classes_cover_unlisted_siblings(self):
        # Break: special-casing the reported codepoints, so the next Zs, Cf,
        # slash-like, or colon-like character still stores the password.
        import unicodedata

        from toolwatch.redact import redact_url, secret_values

        leads = []
        for cp in range(0x10000):
            cat = unicodedata.category(chr(cp))
            if cat in {"Zs", "Zl", "Zp", "Cf"}:
                leads.append(chr(cp))
        self.assertGreater(len(leads), 20)
        for ch in leads:
            canary = "TWCP-lead"
            url = ch + "http:///user:" + canary + "@host.test/x"
            redacted = redact_url(url)
            self.assertNotEqual(redacted, url, "U+%04X" % ord(ch))
            self.assertNotIn(canary, redacted, "U+%04X" % ord(ch))
            self.assertNotIn("@", redacted, "U+%04X" % ord(ch))

        runs = (
            "\u2215", "\u2044", "\u29f8", "\u1735", "\uff0f",
            "\uff3c", "\u2216", "\u29f5", "\u29f9", "\ufe68",
            "\u2571", "\u2572", "\u200b", "\u3000",
        )
        for ch in runs:
            canary = "TWCP-run"
            url = "http:/" + ch + "/user:" + canary + "@host.test/x"
            self.assertIn(canary, url)
            self.assertNotIn("***", url)
            redacted = redact_url(url)
            self.assertNotEqual(redacted, url, "U+%04X" % ord(ch))
            self.assertNotIn(canary, redacted, "U+%04X" % ord(ch))
            self.assertNotIn("@", redacted, "U+%04X" % ord(ch))
            self.assertIn(canary, secret_values(url), "U+%04X" % ord(ch))

        colons = ("\uff1a", "\ufe55", "\ufe13", "\u2236", "\u02f8", "\ua789", "\u1365")
        for ch in colons:
            canary = "TWCP-col"
            url = "http" + ch + "///user:" + canary + "@host.test/x"
            self.assertIn(canary, url)
            self.assertNotIn("***", url)
            redacted = redact_url(url)
            self.assertNotEqual(redacted, url, "U+%04X" % ord(ch))
            self.assertNotIn(canary, redacted, "U+%04X" % ord(ch))
            self.assertNotIn("@", redacted, "U+%04X" % ord(ch))
            self.assertIn(canary, secret_values(url), "U+%04X" % ord(ch))

    def _assert_userinfo_absent_from_sinks(self, shapes):
        from toolwatch.redact import redact_url, secret_values
        import os
        import tempfile

        for _name, url, canary in shapes:
            self.assertIn(canary, url)
            self.assertNotIn("***", url)
            redacted = redact_url(url)
            self.assertNotEqual(redacted, url, _name)
            self.assertNotIn(canary, redacted, _name)
            self.assertNotIn("@", redacted, _name)
            self.assertIn(canary, secret_values(url), _name)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            config = tmp_path / "config.json"
            config.write_text(json.dumps({"targets": [
                {"id": name, "kind": "http", "url": url}
                for name, url, _canary in shapes
            ]}), encoding="utf-8")
            db = tmp_path / "history.sqlite"
            json_path = tmp_path / "report.json"
            md_path = tmp_path / "report.md"
            env = {**os.environ, "PYTHONPATH": str(SRC)}
            cli = subprocess.run(
                [
                    sys.executable, "-m", "toolwatch", "check",
                    "--config", str(config), "--allow-private", "--rate-limit", "0",
                    "--timeout", "1",
                    "--db", str(db), "--json", str(json_path), "--markdown", str(md_path),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertIn(cli.returncode, (0, 1), cli.stderr)
            status = subprocess.run(
                [sys.executable, "-m", "toolwatch", "status", "--db", str(db)],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(status.returncode, 0, status.stderr)
            mcp_db = tmp_path / "mcp.sqlite"
            mcp_line = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "check_now",
                    "arguments": {"targets": [
                        {"id": name, "kind": "http", "url": url}
                        for name, url, _canary in shapes
                    ]},
                },
            })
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
            )
            self.assertEqual(mcp.returncode, 0, mcp.stderr)
            con = sqlite3.connect(db)
            try:
                details = [json.loads(row[0]) for row in con.execute("SELECT detail_json FROM checks")]
            finally:
                con.close()
            report = json.loads(json_path.read_text(encoding="utf-8"))
            sqlite_blob = b"".join(path.read_bytes() for path in tmp_path.glob("*.sqlite*"))
            detail_text = "\n".join(json.dumps(row) for row in details)
            for name, url, canary in shapes:
                sinks = {
                    "cli-stdout": cli.stdout + cli.stderr,
                    "json": json_path.read_text(encoding="utf-8"),
                    "markdown": md_path.read_text(encoding="utf-8"),
                    "mcp": mcp.stdout + mcp.stderr,
                    "status": status.stdout + status.stderr,
                    "detail_json": detail_text,
                }
                for sink, text in sinks.items():
                    with self.subTest(shape=name, sink=sink):
                        self.assertNotIn(canary, text, name)
                with self.subTest(shape=name, sink="sqlite-blob"):
                    self.assertNotIn(canary.encode(), sqlite_blob, name)
                with self.subTest(shape=name, sink="url"):
                    row = next(item for item in report["targets"] if item["id"] == name)
                    self.assertNotEqual(row["url"], url)
                    self.assertNotIn("@", row["url"])
                    self.assertNotIn(canary, row["url"])
                    self.assertIn("host.test", row["url"])
                    if "evil.test" in url:
                        self.assertIn("evil.test", row["url"])
                    if "example.test" in url:
                        self.assertIn("example.test", row["url"])
                with self.subTest(shape=name, sink="detail-url"):
                    stored = [item["url"] for item in details if item.get("id") == name]
                    self.assertTrue(stored, name)
                    self.assertTrue(all(item != url and canary not in item for item in stored), name)


if __name__ == "__main__":
    unittest.main()


from toolwatch.redact import redact_url


class FailClosedRebuildTests(unittest.TestCase):
    CANARY = "SECRETQ7"
    SHAPES = [
        "\\user:SECRETQ7%40example.com/",
        "http://h/?next=//SECRETQ7@h",
        "http://h/?u=SECRETQ7@h",
        "http://h/?next=http%3A%2F%2FSECRETQ7%40h",
        "http://h/?next=http%253A%252F%252FSECRETQ7%2540h",
        "http://h/?x=1&u=SECRETQ7%40h#f=SECRETQ7@h",
        "http://h/p?SECRETQ7@h",
        "user:SECRETQ7%40example.com",
    ]

    def test_no_at_survives(self):
        from urllib.parse import unquote
        for url in self.SHAPES:
            out = redact_url(url)
            text = out
            for _ in range(4):
                self.assertNotIn("@", text, (url, out))
                self.assertNotIn(self.CANARY, out, (url, out))
                text = unquote(text)

    def test_property_random_shapes(self):
        import itertools
        from urllib.parse import unquote
        parts = ["http://h", "/", "?", "&", "#", "=", "u", "next", "SECRETQ7",
                 "@", "%40", "%2540", "%3A", "%2F", ":", "\\\\", "//"]
        for combo in itertools.product(parts, repeat=4):
            url = "".join(combo)
            out = redact_url(url)
            text = out
            for _ in range(4):
                self.assertNotIn("@", text, (url, out))
                text = unquote(text)

    def test_clean_url_unchanged(self):
        self.assertEqual(redact_url("http://h/p?a=1"), "http://h/p?a=1")
