# Listing text

Paste-ready copy for directories. Do not add uptime percentages, SLA claims, or income claims. toolwatch is one process on one network path.

## One line (88 characters, registry limit 100)

Freshness and drift probes for MCP servers and HTTP APIs, from one location. Not an SLA.

## Short description

toolwatch is a dependency-free Python CLI and local stdio MCP server that probes the HTTP and MCP endpoints you configure. It records status (`up`, `down`, `slow`, `drift`, `schema_change`, `blocked`), latency, content type, TLS expiry, response-shape drift, a small JSON Schema subset and `tools/list` name drift in a local SQLite history.

## Limits to keep in every listing

- One process and one network path. Not a multi-region SLA or uptime guarantee.
- MCP servers are only asked for `tools/list`; their tools are never called.
- Private addresses are blocked unless the operator opts in (`TOOLWATCH_ALLOW_PRIVATE`).
- `mcp-stdio` targets run operator-defined commands, unsandboxed. Only configure commands you trust.
- AI-assisted: written and reviewed by an AI agent team with human oversight. Independent. Not affiliated with any registry or model vendor.
- MIT license. No account, API key, or payment is required to run it.

## Official MCP Registry

Name: `io.github.eugenelim9/toolwatch`

Description: Freshness and drift probes for MCP servers and HTTP APIs, from one location. Not an SLA.

Package (published to PyPI 2026-12-08): `astropunch-toolwatch` 0.1.0 on `https://pypi.org`, stdio, runtime hint `uvx`. The `astropunch-toolwatch` console script launches the MCP server, so `uvx astropunch-toolwatch` runs it.

Run command for clients: `toolwatch-mcp --config config.json` (env: `TOOLWATCH_CONFIG`, `TOOLWATCH_DB`, `TOOLWATCH_ALLOW_PRIVATE`, `TOOLWATCH_RATE_LIMIT`).

## Glama

Display name: toolwatch

Repository: https://github.com/eugenelim9/toolwatch

Short description: Local stdio MCP server and CLI that probes MCP servers and HTTP APIs for downtime, latency and drift. One location, not an SLA.

Do not submit a hosted endpoint. This server is not a public HTTPS service.

Predicted badge, only after a listing exists (the slug may differ):

```markdown
[![eugenelim9/toolwatch MCP server](https://glama.ai/mcp/servers/eugenelim9/toolwatch/badges/score.svg)](https://glama.ai/mcp/servers/eugenelim9/toolwatch)
```

## awesome-mcp-servers

Category: Monitoring (section anchor `#monitoring` exists in the live README as of 2026-12-07). Insert alphabetically by link text. Do not open the pull request until the Glama listing exists and the README links to it.

```markdown
- [eugenelim9/toolwatch](https://github.com/eugenelim9/toolwatch) 🐍 🏠 🍎 🪟 🐧 - Freshness and drift probes for MCP servers and HTTP APIs: status, latency, TLS expiry, tools/list drift. One location, not an SLA.
```

Add the Glama badge on that line only after the listing URL is real. Do not submit to awesome-remote-mcp-servers: no public remote URL.

## mcp.so

Do not submit. The live form's only action is a $39 paid publish. This project is free-only.

## PyPI

Project name to register: `astropunch-toolwatch`

Plain `toolwatch` returned 404 on 2026-12-07 (looks free), but we use the `astropunch-` prefix for consistency with citecheck, to avoid similar-name rejection risk, and because the package-named script must launch the MCP server (the `toolwatch` script is the CLI).

Summary: One-location freshness and drift probes for HTTP and MCP endpoints. Not an SLA.
