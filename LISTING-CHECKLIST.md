# Listing checklist

Checked 2026-12-07. Nothing was submitted, published, or paid for. Mirrors `citecheck/LISTING-CHECKLIST.md`, which holds the sourced registry research (sources [1]-[24] there); registry rules are reused from it, with the re-checks noted below.

Status marks: DONE, NEEDS-EUGENE, NEEDS-BROWSER-LOGIN, CLOSED (not accepting submissions).

## Re-checked today for toolwatch

| Check | Result |
|---|---|
| `https://pypi.org/pypi/astropunch-toolwatch/json` | 404, free |
| `https://pypi.org/pypi/toolwatch/json` | 404, free (not used, see LISTING.md) |
| `https://pypi.org/pypi/toolwatch-mcp/json` | 404, free |
| awesome-mcp-servers CONTRIBUTING.md | Still requires a Glama backlink in the PR; alphabetical order within category |
| awesome-mcp-servers README | `Monitoring` section exists |

## Official MCP Registry

| Step | Status |
|---|---|
| `server.json` for `io.github.eugenelim9/toolwatch`, description 88 characters (limit 100), stdio package `astropunch-toolwatch` 0.1.0 | DONE |
| `<!-- mcp-name: io.github.eugenelim9/toolwatch -->` in README | DONE |
| `astropunch-toolwatch` console script launching the MCP server (so `uvx astropunch-toolwatch` works) | DONE |
| Publish `astropunch-toolwatch` 0.1.0 to PyPI first; the registry checks the README marker on the PyPI page | DONE (PyPI /json 200) |
| `mcp-publisher login github` (device flow), then `mcp-publisher publish` | DONE (published 2026-12-08; registry API search returns io.github.eugenelim9/toolwatch 0.1.0) |

## Glama

| Step | Status |
|---|---|
| `glama.json` with maintainer `eugenelim9` | DONE |
| Sign in and Add MCP Server with https://github.com/eugenelim9/toolwatch | NEEDS-BROWSER-LOGIN |
| Claim `/admin` after the listing exists | NEEDS-BROWSER-LOGIN |
| Add Glama badge to README only after the listing URL is real | NEEDS-EUGENE |

## awesome-mcp-servers

| Step | Status |
|---|---|
| Paste-ready line under Monitoring (in LISTING.md) | DONE |
| Glama listing and README backlink, required before merge: https://glama.ai/mcp/servers/eugenelim9/toolwatch | DONE |
| Fork and open the pull request: https://github.com/punkpeye/awesome-mcp-servers/pull/22212 (combined PR for both servers, opened 2026-12-08) | OPEN |
| `awesome-remote-mcp-servers` | CLOSED for this server (no remote URL) |

## PyPI

| Step | Status |
|---|---|
| `pyproject.toml` name `astropunch-toolwatch`, MIT, README marker, repository URL | DONE |
| Create PyPI account, verified email, 2FA, pending GitHub trusted publisher for `eugenelim9/toolwatch` | NEEDS-BROWSER-LOGIN |
| Upload 0.1.0 (`python -m build`, then trusted publish or token upload) | NEEDS-EUGENE |
| No account created, nothing uploaded | DONE |

## Skipped

Smithery (closed), PulseMCP (paused; picks up official-registry entries later), mcp.so (free path closed; $39 paid path not to be used). See citecheck checklist.

## Blocked on Eugene

1. PyPI account + 2FA + publish `astropunch-toolwatch` 0.1.0.
2. GitHub device login, then `mcp-publisher publish`.
3. Glama sign-in, submit, claim, then badge.
4. Fork `punkpeye/awesome-mcp-servers` and open one PR after the Glama link exists. Re-read the live CONTRIBUTING.md first.
5. Approve every outbound PR/post.

## Open notes

- `mcp-publisher login github` cannot publish to an organization namespace; `eugenelim9` is a user namespace.
- Registry is in preview; schema may change. Re-validate `server.json` against the `$schema` URL before publishing.
- Rename caveat: the repo and import package stay `toolwatch`; only the PyPI distribution is `astropunch-toolwatch`.
