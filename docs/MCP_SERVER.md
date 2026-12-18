# HERMITE MCP Stdio Server (`hermite-mcp-server`)

`cmd/hermite-mcp-server` exposes a running HERMITE instance over the Model Context Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients and IDEs can inspect tasks, coverage, findings, egress posture, and reports, or start tasks and finding retests via HERMITE's authenticated HTTP API.

## Build

```bash
go build -trimpath -o hermite-mcp-server ./cmd/hermite-mcp-server
```

## Configuration

| Environment variable | Required | Description |
| --- | --- | --- |
| `HERMITE_URL` | Yes | Base `http://` or `https://` URL of the HERMITE server (for example `http://127.0.0.1:8787`). Credentials embedded in the URL are rejected. |
| `HERMITE_TOKEN` | Recommended | Operator Bearer JWT sent in `Authorization: Bearer <token>`. Never logged or echoed in errors. |

## Security Boundaries

- **No approval bypass**: target-gate and command-intercept approvals remain human-only in the HERMITE Web UI and are intentionally not exposed as MCP tools.
- **No redirect following**: HTTP redirects are refused so Bearer tokens cannot leak to another origin.
- **Strict ID validation**: `task_id` and `finding_id` must be positive integers before constructing API paths.
- **Bounded payloads**: JSON-RPC input lines are capped at 1 MiB and HTTP responses at 512 KiB.

## Available Tools

- Read-only: `hermite_health`, `hermite_list_tasks`, `hermite_get_task`, `hermite_list_findings`, `hermite_get_task_coverage`, `hermite_get_task_frontier`, `hermite_get_task_egress`, `hermite_get_task_report`
- Operator actions: `hermite_create_task`, `hermite_start_finding_retest`
