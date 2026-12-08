"""Remove URL credentials before a probe result is stored or printed.

The live request still uses the original URL. Only retained text is scrubbed.
Schemeless, one-slash, scheme-relative, and extra-slash URLs are scrubbed too:
a missing ``://``, extra slashes after the scheme (``http:///``), or a ``://``
that appears only later in the query, fragment, or path, is not a reason to
keep a query token or userinfo. A separator is a class, not the last
reported codepoint: Unicode spaces and format characters, UTS #39
one-codepoint confusables of space, colon, solidus, and reverse solidus,
a character whose name contains COLON in any category, and any
non-authority codepoint in the slash run. The password separator is that
same colon class, not only ASCII ``:``.
A password that exists only inside a non-sensitive query value is scrubbed.
The stored string is never the caller string and never ``urlsplit``'s
exception text. A parse failure stores ``blocked``. A successful parse is
rebuilt from scheme, host, port, and path: userinfo is dropped, and a path
segment is dropped when the segment or its percent-decoding contains ``@``.
"""
import re
import unicodedata
import urllib.parse

BLOCKED_URL = "blocked"
PARSE_ERROR = "URL could not be stored"

_EXACT = {"token", "key", "api_key", "secret", "password", "auth", "signature"}
_COMPONENT = {"token", "key", "secret", "password", "auth", "signature"}
_REDACTED = "***"


def is_sensitive_param(name):
    if not isinstance(name, str) or not name:
        return False
    normalized = name.lower().replace("-", "_")
    if normalized in _EXACT:
        return True
    return any(part in _COMPONENT for part in normalized.split("_"))


_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_SCHEME_CONTINUE = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")
# Stops the slash run. Letters and numbers stop it unless they are a
# one-codepoint UTS #39 solidus or reverse-solidus confusable.
_AUTHORITY_START = frozenset("-._~!$&'()*+,;=%[@?#")
# One-codepoint skeletons from UTS #39 confusables.txt 18.0.0. A sibling
# of a separator this scanner already claims is a data change, not a new
# branch. Named colons that are not in this skeleton (U+2982) are handled
# by the name check below, in any category.
_UTS39_COLON = (
    0x02D0, 0x02F8, 0x0589, 0x05C3, 0x0703, 0x0704, 0x0831, 0x0903,
    0x0A83, 0x1361, 0x1393, 0x16EC, 0x1803, 0x1809, 0x205A, 0x2236,
    0xA4FD, 0xA789, 0xFE13, 0xFE30, 0xFE55, 0xFF1A, 0x1015B, 0x10AF5,
    0x11002, 0x11082, 0x11182, 0x1123A, 0x115BE, 0x116AC, 0x11838,
    0x11DD9, 0x1D108,
)
_UTS39_SOLIDUS = (
    0x1735, 0x2041, 0x2044, 0x2215, 0x2571, 0x27CB, 0x29F8, 0x2CC6,
    0x2CC7, 0x2F03, 0x3033, 0x30CE, 0x31D2, 0x31D3, 0x4E3F, 0xFF0F,
    0xFF89, 0x1D23A,
)
_UTS39_REVERSE_SOLIDUS = (
    0x2216, 0x2572, 0x27CD, 0x29F5, 0x29F9, 0x2F02, 0x31D4, 0x4E36,
    0xFE68, 0xFF3C, 0x1D20F, 0x1D23B,
)
_UTS39_SPACE = (
    0x00A0, 0x1680, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007,
    0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x2800,
    0x3000,
)
_COLON_CONFUSABLES = frozenset(chr(cp) for cp in _UTS39_COLON)
_SLASH_CONFUSABLES = frozenset(chr(cp) for cp in _UTS39_SOLIDUS + _UTS39_REVERSE_SOLIDUS)
_SPACE_CONFUSABLES = frozenset(chr(cp) for cp in _UTS39_SPACE)


def _is_ignorable(ch):
    """Space and format characters that must not hide the scheme."""
    return (
        ch.isspace()
        or unicodedata.category(ch) in {"Cf", "Mn", "Me"}
        or ch in _SPACE_CONFUSABLES
    )


def _is_colon_confusable(ch):
    """True for a one-codepoint stand-in for ':', in any category.

    ``SEMICOLON`` contains this substring. Password splitting uses
    ``_is_password_colon`` so that accident does not become a separator.
    """
    if unicodedata.normalize("NFKC", ch) == ":":
        return True
    if "COLON" in unicodedata.name(ch, ""):
        return True
    return ch in _COLON_CONFUSABLES


def _is_password_colon(ch):
    """Password separator: the colon class, not a semicolon.

    ``SEMICOLON`` contains the substring ``COLON``. Treating that as a
    password separator would split ``user;secret`` and hide a different
    character class than the one this scanner claims.
    """
    if "SEMICOLON" in unicodedata.name(ch, ""):
        return False
    return _is_colon_confusable(ch)


def _is_scheme_delim(ch):
    """True for ':' and a sibling that still introduces the slash run."""
    if unicodedata.normalize("NFKC", ch) == ";":
        return True
    return _is_colon_confusable(ch)


def _ends_separator_run(ch):
    """True when ``ch`` can start the authority, so the slash run is over."""
    if ch in _SLASH_CONFUSABLES:
        return False
    if ch in _AUTHORITY_START:
        return True
    return unicodedata.category(ch)[:1] in {"L", "N"}


def _scan_scheme(body):
    """Return ``(end, ascii_scheme)`` or None.

    Format characters inside the name are skipped so they cannot split
    ``http`` into something ``urlsplit`` will not treat as a scheme.
    """
    if not body or not body[0].isascii() or not body[0].isalpha():
        return None
    chars = [body[0]]
    index = 1
    while index < len(body):
        ch = body[index]
        if _is_ignorable(ch):
            index += 1
            continue
        if ch not in _SCHEME_CONTINUE:
            break
        chars.append(ch)
        index += 1
    return index, "".join(chars)


def _isolate_separator(url):
    """Return ``(normalized, wrapper)`` so ``urlsplit`` can see userinfo.

    ``wrapper`` is ``(prefix_through_delim, separators)`` when leading
    ignorables, a non-ASCII scheme delimiter, or a non-ASCII slash run
    would hide userinfo. ``None`` means the existing parser already handles
    this string, including a pure ASCII slash or backslash run.
    """
    lead_len = 0
    while lead_len < len(url) and _is_ignorable(url[lead_len]):
        lead_len += 1
    body = url[lead_len:]
    scanned = _scan_scheme(body)
    if not scanned:
        return url, None
    name_end, ascii_scheme = scanned
    index = name_end
    while index < len(body) and _is_ignorable(body[index]):
        index += 1
    if index >= len(body) or not _is_scheme_delim(body[index]):
        return url, None
    seps_end = index + 1
    while seps_end < len(body) and not _ends_separator_run(body[seps_end]):
        seps_end += 1
    seps = body[index + 1:seps_end]
    if not seps:
        return url, None
    noisy = (
        lead_len
        or body[index] != ":"
        or any(_is_ignorable(ch) for ch in body[:index])
    )
    if not noisy and (set(seps) <= {"/"} or set(seps) <= {"\\"}):
        return url, None
    prefix = url[:lead_len + index + 1]
    normalized = ascii_scheme + ":" + ("/" * len(seps)) + body[seps_end:]
    return normalized, (prefix, seps)


def _ascii_userinfo_colons(url):
    """Rewrite a confusable password separator to ':' so ``urlsplit`` sees it.

    Only the first colon-class character in the span before ``@`` (after the
    previous ``/``, ``?``, or ``#``). An ASCII ':' already there is the
    separator; later confusables stay in the password so the secret text
    still matches. A URL with no ``@`` is unchanged.
    """
    if "@" not in url:
        return url
    chars = list(url)
    changed = False
    search = 0
    while search < len(url):
        at = url.find("@", search)
        if at < 0:
            break
        left = max(url.rfind("/", 0, at), url.rfind("?", 0, at), url.rfind("#", 0, at))
        for index in range(left + 1, at):
            ch = url[index]
            if ch == ":":
                break
            if _is_password_colon(ch):
                chars[index] = ":"
                changed = True
                break
        search = at + 1
    return "".join(chars) if changed else url


def _prepare_for_parse(url):
    """Return ``(parseable, mode, prefix)`` so userinfo and query are visible."""
    normalized, wrapper = _isolate_separator(url)
    prepared, mode, prefix = _prepare_core(normalized)
    prepared = _ascii_userinfo_colons(prepared)
    if wrapper is None:
        return prepared, mode, prefix
    return prepared, "wrapped", (wrapper, mode, prefix)


def _prepare_core(url):
    """Return ``(parseable, mode, prefix)`` so userinfo and query are visible.

    ``urlsplit`` only treats userinfo as the authority when exactly ``//``
    follows the scheme. Extra slashes (``http:///user:secret@host``) leave the
    password in the path. A ``://`` later in the query, fragment, or path is
    not that separator either. Collapse extra slashes to exactly two for the
    parse, or prepend a dummy scheme, or insert the missing slash. The stored
    URL is rebuilt from the parsed parts; the caller's separators are not put back.
    """
    match = _SCHEME.match(url)
    if match and url[match.end():].startswith("//"):
        rest = url[match.end():]
        slashes = len(rest) - len(rest.lstrip("/"))
        if slashes == 2:
            return url, "asis", ""
        scheme = url[:match.end()]
        return scheme + "//" + rest[slashes:], "extra-slash", (scheme, slashes)
    if match and url[match.end():].startswith("/"):
        prefix = url[:match.end()]
        return prefix + "/" + url[match.end():], "one-slash", prefix
    if url.startswith("//"):
        return "http:" + url, "scheme-relative", "http:"
    return "http://" + url, "schemeless", "http://"


def _looks_like_url(url):
    """True when ``url`` might carry userinfo or a query, not prose.

    Socket errors such as ``[WinError 10054] ...`` must not be parsed: ``urlsplit``
    treats the brackets as an IPv6 authority and raises.
    """
    if "://" in url or url.startswith("/") or "@" in url or "?" in url or "#" in url:
        return True
    match = _SCHEME.match(url)
    return match is not None and "/" in url[match.end():]


def redact_url(url, *, embedded=True):
    """Return a stored URL: ``blocked``, or a rebuild with userinfo removed."""
    if not isinstance(url, str) or not url:
        return url
    url = _cut_controls(url)
    if not _looks_like_url(url):
        # Plain text with no URL shape is kept only when it has no scheme
        # colon, backslash, or percent escape. Anything else is blocked.
        if "\\" in url or "%" in url or ":" in url:
            return BLOCKED_URL
        return url
    try:
        prepared, _mode, _prefix = _prepare_for_parse(url)
        parts = urllib.parse.urlsplit(prepared)
        stored = _stored_from_parts(parts, embedded=embedded)
    except ValueError:
        return BLOCKED_URL
    if _segment_has_at(stored):
        return BLOCKED_URL
    return stored


def stored_error(text, urls=()):
    """Return a fixed message when ``urlsplit`` cannot accept a source URL.

    Search-and-replace is not the control. The exception text quotes the
    netloc, so a failed parse must not keep ``text``.
    """
    for url in urls:
        if _parse_rejected(url):
            return PARSE_ERROR
    return scrub_text(text, urls)


def _parse_rejected(url):
    if not isinstance(url, str) or not url:
        return False
    cut = _cut_controls(url)
    if not _looks_like_url(cut):
        return False
    try:
        prepared, _mode, _prefix = _prepare_for_parse(cut)
        parts = urllib.parse.urlsplit(prepared)
        parts.port
        parts.hostname
    except ValueError:
        return True
    return False


def _stored_from_parts(parts, *, embedded):
    host = parts.hostname or ""
    if host and ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parts.port}" if parts.port is not None else ""
    path = _drop_at_segments(parts.path or "")
    query = _redact_query(parts.query, embedded=embedded)
    fragment = parts.fragment or ""
    if "=" in fragment:
        fragment = _redact_query(fragment, embedded=embedded)
    fragment = _drop_at_segments(fragment)
    return urllib.parse.urlunsplit((parts.scheme, host + port, path, query, fragment))


def _drop_at_segments(path):
    pieces = path.split("/")
    kept = [piece for piece in pieces if not _segment_has_at(piece)]
    rebuilt = "/".join(kept)
    if path.startswith("/") and not rebuilt.startswith("/"):
        rebuilt = "/" + rebuilt
    return rebuilt


def _segment_has_at(segment):
    decoded = segment
    for _ in range(4):
        if "@" in decoded:
            return True
        nxt = urllib.parse.unquote(decoded)
        if nxt == decoded:
            return False
        decoded = nxt
    return "@" in decoded


def secret_values(url):
    if not isinstance(url, str) or not url:
        return []
    try:
        prepared, _mode, _prefix = _prepare_for_parse(_cut_controls(url))
        parts = urllib.parse.urlsplit(prepared)
    except ValueError:
        return []
    values = []
    if parts.password:
        values.append(urllib.parse.unquote(parts.password))
    for key, value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
        if is_sensitive_param(key) and value:
            values.append(value)
            raw = _raw_query_value(parts.query, key)
            if raw and raw not in values:
                values.append(raw)
        else:
            _append_embedded_password(values, value)
    if parts.fragment and "@" in parts.fragment:
        if "=" in parts.fragment:
            texts = [value for _key, value in urllib.parse.parse_qsl(parts.fragment, keep_blank_values=True)]
        else:
            texts = [parts.fragment]
        for text in texts:
            _append_embedded_password(values, text)
    return [value for value in values if len(value) >= 4]


def scrub_text(text, urls=()):
    if not isinstance(text, str) or not text:
        return text
    for url in urls:
        if not isinstance(url, str) or not url:
            continue
        redacted = redact_url(url)
        if redacted:
            text = text.replace(url, redacted)
        for value in secret_values(url):
            text = text.replace(value, _REDACTED)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        text = _cut_controls(text)
    return text


def _cut_controls(text):
    for index, ch in enumerate(text):
        if ord(ch) < 32 or ord(ch) == 127:
            return text[:index]
    return text


def scrub_obj(value, urls=()):
    """Scrub secrets out of a report object.

    URL storage is ``redact_url``, applied by the probe to URL fields before
    this walk. Running that rebuild on every string turns drift text that
    happens to contain ``?`` or ``/`` into ``blocked``.
    """
    if isinstance(value, str):
        return scrub_text(value, urls)
    if isinstance(value, list):
        return [scrub_obj(item, urls) for item in value]
    if isinstance(value, dict):
        return {key: scrub_obj(item, urls) for key, item in value.items()}
    return value


def _redact_query(query, *, embedded=True):
    if not query:
        return query
    items = []
    for piece in query.split("&"):
        if "=" not in piece:
            if not _segment_has_at(piece):
                items.append(piece)
            continue
        name, value = piece.split("=", 1)
        if is_sensitive_param(urllib.parse.unquote_plus(name)):
            items.append(f"{name}={_REDACTED}")
            continue
        if embedded:
            value = _redact_embedded_userinfo(value)
            piece = f"{name}={value}"
        if _segment_has_at(piece) or _segment_has_at(urllib.parse.unquote_plus(piece)):
            continue
        items.append(piece)
    return "&".join(items)


def _append_embedded_password(values, text):
    password = _password_from_prepared(text)
    if password and password not in values:
        values.append(password)


def _password_from_prepared(url):
    if not isinstance(url, str) or "@" not in url:
        return None
    try:
        prepared, _mode, _prefix = _prepare_for_parse(_cut_controls(url))
        parts = urllib.parse.urlsplit(prepared)
    except ValueError:
        return None
    if not parts.password:
        return None
    return urllib.parse.unquote(parts.password)


def _redact_embedded_userinfo(value):
    if not value or "@" not in value or ":" not in value:
        return value
    if not _password_from_prepared(value):
        return value
    return redact_url(value, embedded=False)


def _raw_query_value(query, key):
    for piece in query.split("&"):
        if "=" not in piece:
            continue
        name, value = piece.split("=", 1)
        if urllib.parse.unquote_plus(name) == key:
            return urllib.parse.unquote(value)
    return None
