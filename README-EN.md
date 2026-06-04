# Batfish MCP Server

Model Context Protocol (MCP) server that exposes [Batfish](https://www.batfish.org/) network configuration analysis as tools for Claude Code and other MCP-compatible AI assistants.

## What it does

Analyze router, switch, and firewall configurations offline — find security vulnerabilities, misconfigurations, and compliance violations through natural language.

```
Claude Code ──stdio──> batfish_mcp_server.py ──pybatfish──> Batfish Java (Docker)localhost:9996
```



## Quick Start

### 1. Start Batfish backend

```bash
docker run -d --name batfish --restart unless-stopped \-p 9996:9996 -p 9997:9997 \batfish/batfish:latest
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Add to Claude Code

```bash
claude mcp add -s user batfish -- python /path/to/batfish-mcpserver/batfish_mcp_server.py
```



## Compatible AI Assistants

This MCP server works with any client that supports the Model Context Protocol, including:

- **Claude Code** (primary target)
- **OpenAI Codex** – native support for MCP servers (since `rust-v0.123.0+`)
- **Cursor** – via MCP integration
- **Continue**, **Cline**, and other MCP-compatible tools

### Configuration for Codex

Add the following to your Codex `mcpServers` configuration:

```json
{
  "mcpServers": {
    "batfish": {
      "command": "python",
      "args": ["/path/to/batfish_mcp_server.py"]
    }
  }
}
```

After configuration, you can ask Codex: *“Use Batfish to check BGP session mismatches in my network snapshot”*.

## Tools (22 total)

| Group | Tools | Description |
|-------|-------|-------------|
| Session | `batfish_connect`, `batfish_list_networks`, `batfish_set_network` | Backend connection |
| Snapshots | `batfish_init_snapshot`, `batfish_list_snapshots`, `batfish_set_snapshot`, `batfish_fork_snapshot` | Config upload & versioning |
| Inventory | `batfish_list_nodes`, `batfish_list_interfaces`, `batfish_get_node_properties` | Device discovery |
| Analysis | `batfish_generate_dataplane`, `batfish_traceroute`, `batfish_check_reachability`, `batfish_find_routes` | Path & reachability |
| Security | `batfish_find_unused_structures`, `batfish_find_undefined_references`, `batfish_check_incompatible_bgp_sessions`, `batfish_find_vulnerable_services` | Security audit |
| Firewall | `batfish_test_filter_permits`, `batfish_find_unreachable_filter_lines`, `batfish_analyze_acl_coverage` | ACL/Filter analysis |
| Diff | `batfish_diff_configs` | Config change auditing |



## Example

```
User: "Analyze the security of my network configs"

Claude Code (via Batfish MCP):
  - 5 unused ACLs found (zombie rules)
  - 1 undefined reference (NONEXISTENT_ACL in route-map)
  - BGP session mismatch: AS65001 vs AS65002
  - Telnet enabled on 2 devices (plaintext risk)
```



## Requirements

- Python 3.10+
- Docker (for Batfish Java backend)
- `pybatfish`, `mcp`, `pandas`, `tabulate`



## License

This project is licensed under the MIT License - see the LICENSE file for details.
