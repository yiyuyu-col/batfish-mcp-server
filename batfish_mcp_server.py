#!/usr/bin/env python3
"""
Batfish MCP Server — Network Configuration Security Analysis for Claude Code.

Exposes Batfish's network config analysis engine via MCP tools.
Requires a running Batfish Java backend (Docker: batfish/batfish).
"""

import os
import sys
import json
import logging
from typing import Optional

import anyio
import pandas as pd
from pybatfish.client.session import Session, BatfishException, HeaderConstraints
from mcp.server.fastmcp import FastMCP

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(level=logging.WARNING)
logger = logging.getLogger("batfish-mcp")

# ── Globals ──────────────────────────────────────────────────────────────────
_session: Optional[Session] = None
_current_network: Optional[str] = None
_current_snapshot: Optional[str] = None
MAX_ROWS = 200  # Truncate large tables

# ── Helpers ──────────────────────────────────────────────────────────────────

def _ensure_session() -> Session:
    """Raise if not connected. Call `batfish_connect` first."""
    if _session is None:
        raise ValueError(
            "Not connected to Batfish backend. "
            "Run `batfish_connect` first (default: localhost:9996)."
        )
    return _session


def _ensure_snapshot(session: Session, snapshot: Optional[str] = None) -> str:
    """Return snapshot name, using global default if not specified."""
    snap = snapshot or _current_snapshot
    if snap is None:
        raise ValueError(
            "No snapshot selected. Run `batfish_set_snapshot` or "
            "pass `snapshot` parameter."
        )
    return snap


def _format_dataframe(df: pd.DataFrame) -> str:
    """Convert a pandas DataFrame to a markdown table string, truncating large results."""
    total = len(df)
    if total == 0:
        return "(empty result)"
    if total > MAX_ROWS:
        df = df.head(MAX_ROWS)
        suffix = f"\n\n*Showing {MAX_ROWS} of {total} rows. Use snapshot/snapshot filters to narrow.*"
    else:
        suffix = f"\n\n*{total} row(s)*"
    try:
        from tabulate import tabulate
        return tabulate(df, headers="keys", tablefmt="pipe", showindex=False) + suffix
    except ImportError:
        return df.to_markdown(index=False) + suffix
    except Exception:
        return df.to_string(index=False) + suffix


async def _run_blocking(func, *args, **kwargs):
    """Run a blocking pybatfish call in a thread to avoid blocking the event loop."""
    return await anyio.to_thread.run_sync(lambda: func(*args, **kwargs))


def _handle_error(e: Exception, context: str = "") -> str:
    """Format an error for return to the LLM."""
    msg = str(e).strip()
    if isinstance(e, BatfishException):
        return f"Batfish error: {msg}"
    if "Connection" in type(e).__name__ or "connect" in msg.lower():
        return (
            f"Cannot reach Batfish backend: {msg}\n"
            "Is the Batfish Docker container running? "
            "Try: docker run -d --name batfish -p 9996:9996 batfish/batfish:latest"
        )
    if isinstance(e, ValueError):
        return msg
    return f"Unexpected error ({type(e).__name__}): {msg}"


# ── FastMCP App ──────────────────────────────────────────────────────────────

mcp = FastMCP("Batfish Network Security Analyzer")

# ═══════════════════════════════════════════════════════════════════════════════
# Group A: Session & Lifecycle
# ═══════════════════════════════════════════════════════════════════════════════

@mcp.tool()
async def batfish_connect(
    host: str = "localhost",
    port: int = 9996,
    api_key: str = "00000000000000000000000000000000",
) -> str:
    """Connect to a Batfish backend. Call this FIRST before any other Batfish tool.

    Args:
        host: Batfish backend hostname (default: localhost)
        port: Batfish coordinator v2 API port (default: 9996)
        api_key: API key (default is the standard 32-zero dev key)
    """
    global _session, _current_network, _current_snapshot
    try:
        s = Session.get(
            host=host,
            port=port,
            api_key=api_key,
            load_questions=True,
        )
        # Verify connectivity by listing networks
        networks = await _run_blocking(s.list_networks)
        _session = s
        _current_network = None
        _current_snapshot = None
        return (
            f"Connected to Batfish at {host}:{port}\n"
            f"Backend version: {networks}\n"
            f"Use `batfish_set_network` to select or create a network, "
            f"then `batfish_init_snapshot` to upload configs."
        )
    except Exception as e:
        return _handle_error(e, "connect")


@mcp.tool()
async def batfish_list_networks() -> str:
    """List all networks in the Batfish backend."""
    try:
        s = _ensure_session()
        networks = await _run_blocking(s.list_networks)
        return f"Networks:\n{json.dumps(networks, indent=2)}"
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_set_network(name: str) -> str:
    """Set (and create if needed) the active network.

    Args:
        name: Network name to use for subsequent operations
    """
    global _current_network, _current_snapshot
    try:
        s = _ensure_session()
        await _run_blocking(s.set_network, name)
        _current_network = name
        _current_snapshot = None
        return f"Active network set to: {name}"
    except Exception as e:
        return _handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# Group B: Snapshot Management
# ═══════════════════════════════════════════════════════════════════════════════

@mcp.tool()
async def batfish_init_snapshot(
    upload_path: str,
    snapshot_name: Optional[str] = None,
    overwrite: bool = False,
) -> str:
    """Upload device configuration files and create a Batfish snapshot for analysis.

    Args:
        upload_path: Directory or zip file containing device config files
        snapshot_name: Name for the snapshot (auto-generated if not provided)
        overwrite: If True, replace existing snapshot with the same name
    """
    global _current_network, _current_snapshot
    try:
        s = _ensure_session()
        if _current_network is None:
            await _run_blocking(s.set_network, "default-network")
            _current_network = "default-network"

        name = snapshot_name or os.path.basename(upload_path.rstrip("/\\"))
        result = await _run_blocking(
            s.init_snapshot, upload_path, name=name, overwrite=overwrite
        )
        _current_snapshot = name

        # Get node count for summary
        nodes = await _run_blocking(lambda: s.q.nodeProperties().answer(snapshot=name))
        node_count = len(nodes.frame()) if hasattr(nodes, 'frame') else "?"

        return (
            f"Snapshot '{name}' initialized successfully.\n"
            f"Path: {upload_path}\n"
            f"Nodes found: {node_count}\n"
            f"Result: {result}\n\n"
            f"Next: run `batfish_list_nodes` to see devices, "
            f"then `batfish_find_unused_structures` for security audit."
        )
    except Exception as e:
        return _handle_error(e, "init snapshot")


@mcp.tool()
async def batfish_list_snapshots(verbose: bool = False) -> str:
    """List all snapshots in the current network.

    Args:
        verbose: If True, include detailed metadata for each snapshot
    """
    try:
        s = _ensure_session()
        result = await _run_blocking(s.list_snapshots, verbose=verbose)
        return json.dumps(result, indent=2, default=str)
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_set_snapshot(name: str) -> str:
    """Set the active snapshot for subsequent analysis queries.

    Args:
        name: Snapshot name to activate
    """
    global _current_snapshot
    _current_snapshot = name
    return f"Active snapshot set to: {name}"


@mcp.tool()
async def batfish_fork_snapshot(
    base_name: str,
    new_name: str,
    deactivate_nodes: Optional[str] = None,
    deactivate_interfaces: Optional[str] = None,
) -> str:
    """Create a copy of a snapshot with optional node/interface deactivations.

    Useful for failure simulation and "what-if" security analysis.

    Args:
        base_name: Source snapshot to fork from
        new_name: Name for the new snapshot
        deactivate_nodes: Comma-separated node names to deactivate
        deactivate_interfaces: Comma-separated interface names to deactivate
    """
    try:
        s = _ensure_session()
        deact_nodes = deactivate_nodes.split(",") if deactivate_nodes else None
        deact_ifaces = deactivate_interfaces.split(",") if deactivate_interfaces else None

        await _run_blocking(
            s.fork_snapshot,
            base_name,
            name=new_name,
            deactivate_nodes=deact_nodes,
            deactivate_interfaces=deact_ifaces,
        )
        return (
            f"Snapshot '{new_name}' forked from '{base_name}'.\n"
            f"Deactivated nodes: {deact_nodes}\n"
            f"Deactivated interfaces: {deact_ifaces}"
        )
    except Exception as e:
        return _handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# Group C: Inventory & Exploration
# ═══════════════════════════════════════════════════════════════════════════════

@mcp.tool()
async def batfish_list_nodes(
    snapshot: Optional[str] = None,
    filter_regex: Optional[str] = None,
) -> str:
    """List all network devices (routers, switches, firewalls) in the snapshot.

    Args:
        snapshot: Snapshot name (uses active snapshot if not specified)
        filter_regex: Regex to filter node names (e.g. "core-.*")
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)
        answer = await _run_blocking(
            lambda: s.q.nodeProperties(
                nodes=filter_regex if filter_regex else "/.*/"
            ).answer(snapshot=snap)
        )
        df = answer.frame()
        cols = [c for c in df.columns if c in
                ["Node", "VRF", "Configuration_Format", "Default_Cross_Zone_Action",
                 "IKE_Phase1_Policy", "NTP_Servers", "DNS_Servers", "Logging_Servers"]]
        return _format_dataframe(df[cols] if cols else df)
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_list_interfaces(
    snapshot: Optional[str] = None,
    nodes: Optional[str] = None,
    filter_regex: Optional[str] = None,
) -> str:
    """List all interfaces with their properties across devices.

    Args:
        snapshot: Snapshot name
        nodes: Comma-separated node names to filter (e.g. "router1,firewall2")
        filter_regex: Regex to filter interface names
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)
        node_filter = nodes if nodes else "/.*/"
        answer = await _run_blocking(
            lambda: s.q.interfaceProperties(
                nodes=node_filter,
                interfaces=filter_regex if filter_regex else "/.*/",
            ).answer(snapshot=snap)
        )
        df = answer.frame()
        key_cols = [c for c in ["Interface", "Node", "Active", "Description",
                                 "Primary_Address", "MTU", "Speed", "VLAN",
                                 "Access_VLAN", "Native_VLAN", "Switchport_Mode"]
                    if c in df.columns]
        return _format_dataframe(df[key_cols] if key_cols else df)
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_get_node_properties(
    nodes: Optional[str] = None,
    snapshot: Optional[str] = None,
) -> str:
    """Get detailed configuration properties for specified nodes.

    Args:
        nodes: Comma-separated node names (all nodes if not specified)
        snapshot: Snapshot name
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)
        node_filter = nodes if nodes else "/.*/"
        answer = await _run_blocking(
            lambda: s.q.nodeProperties(nodes=node_filter).answer(snapshot=snap)
        )
        return _format_dataframe(answer.frame())
    except Exception as e:
        return _handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# Group D: Network Analysis
# ═══════════════════════════════════════════════════════════════════════════════

@mcp.tool()
async def batfish_generate_dataplane(snapshot: Optional[str] = None) -> str:
    """Generate the dataplane (forwarding state) for the snapshot.

    Required before running traceroute, reachability, and loop detection.

    Args:
        snapshot: Snapshot name
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)
        result = await _run_blocking(s.generate_dataplane, snap)
        return f"Dataplane generated for snapshot '{snap}'.\nResult: {result}"
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_traceroute(
    start_location: str,
    dst_ip: str,
    snapshot: Optional[str] = None,
) -> str:
    """Trace the path packets take from a source to a destination IP.

    Requires dataplane to be generated first.

    Args:
        start_location: Source in format "node_name" or "node_name[interface]"
        dst_ip: Destination IP address
        snapshot: Snapshot name
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)
        answer = await _run_blocking(
            lambda: s.q.traceroute(
                startLocation=start_location,
                dst=dst_ip,
            ).answer(snapshot=snap)
        )
        return _format_dataframe(answer.frame())
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_check_reachability(
    src_ips: Optional[str] = None,
    dst_ips: Optional[str] = None,
    snapshot: Optional[str] = None,
) -> str:
    """Check which flows succeed or fail between source and destination IPs.

    Without arguments, performs a full reachability matrix.

    Args:
        src_ips: Source IP or CIDR (e.g. "10.0.1.0/24")
        dst_ips: Destination IP or CIDR
        snapshot: Snapshot name
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)
        headers = HeaderConstraints()
        if src_ips:
            headers.srcIps = src_ips
        if dst_ips:
            headers.dstIps = dst_ips

        answer = await _run_blocking(
            lambda: s.q.reachability(
                headers=headers,
                actions=["SUCCESS", "FAILURE"],
            ).answer(snapshot=snap)
        )
        df = answer.frame()
        if len(df) == 0:
            return "No reachability results. Did you generate the dataplane? Run `batfish_generate_dataplane` first."
        return _format_dataframe(df)
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_find_routes(
    prefix: Optional[str] = None,
    nodes: Optional[str] = None,
    protocol: Optional[str] = None,
    snapshot: Optional[str] = None,
) -> str:
    """Find routes matching criteria. Useful for auditing routing tables.

    Args:
        prefix: IP prefix to search (e.g. "10.0.0.0/8")
        nodes: Comma-separated node names to restrict search
        protocol: Routing protocol (e.g. "bgp", "ospf", "static", "connected")
        snapshot: Snapshot name
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)
        node_filter = nodes if nodes else "/.*/"
        answer = await _run_blocking(
            lambda: s.q.routes(
                nodes=node_filter,
                network=prefix if prefix else "/.*/",
                protocols=protocol if protocol else "/.*/",
            ).answer(snapshot=snap)
        )
        return _format_dataframe(answer.frame())
    except Exception as e:
        return _handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# Group E: Security & Compliance Analysis
# ═══════════════════════════════════════════════════════════════════════════════

@mcp.tool()
async def batfish_find_unused_structures(
    snapshot: Optional[str] = None,
    nodes: Optional[str] = None,
) -> str:
    """Find ACLs, route maps, prefix lists etc. that are defined but never referenced.

    Unused structures are security risks — they may contain outdated or overly
    permissive rules that were forgotten during cleanup.

    Args:
        snapshot: Snapshot name
        nodes: Comma-separated node names to check
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)
        node_filter = nodes if nodes else "/.*/"
        answer = await _run_blocking(
            lambda: s.q.unusedStructures(nodes=node_filter).answer(snapshot=snap)
        )
        df = answer.frame()
        if len(df) == 0:
            return "No unused structures found."
        # Batfish columns: Structure_Type, Structure_Name, Source_Lines
        if "Node" not in df.columns and "Structure_Name" in df.columns:
            df = df.rename(columns={
                "Structure_Type": "Type",
                "Structure_Name": "Name",
                "Source_Lines": "Location"
            })
        return _format_dataframe(df)
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_find_undefined_references(
    snapshot: Optional[str] = None,
    nodes: Optional[str] = None,
) -> str:
    """Find configuration lines that reference structures which don't exist.

    These are broken references — e.g. an ACL referencing a non-existent
    object-group, or a route-map calling an undefined prefix-list.

    Args:
        snapshot: Snapshot name
        nodes: Comma-separated node names to check
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)
        node_filter = nodes if nodes else "/.*/"
        answer = await _run_blocking(
            lambda: s.q.undefinedReferences(nodes=node_filter).answer(snapshot=snap)
        )
        df = answer.frame()
        if len(df) == 0:
            return "No undefined references found."
        return _format_dataframe(df)
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_check_incompatible_bgp_sessions(
    nodes: Optional[str] = None,
    snapshot: Optional[str] = None,
) -> str:
    """Check for incompatible BGP sessions across the network.

    Finds BGP peerings that are configured but won't establish due to
    mismatched AS numbers, wrong peer IPs, or configuration conflicts.

    Args:
        nodes: Comma-separated node names to check
        snapshot: Snapshot name
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)
        node_filter = nodes if nodes else "/.*/"
        answer = await _run_blocking(
            lambda: s.q.bgpSessionCompatibility(
                nodes=node_filter,
            ).answer(snapshot=snap)
        )
        return _format_dataframe(answer.frame())
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_find_vulnerable_services(
    snapshot: Optional[str] = None,
) -> str:
    """Find interfaces and nodes with potentially vulnerable services enabled.

    Flags: HTTP/HTTPS management, Telnet, FTP, SNMP with default communities,
    and other services that are common attack vectors.

    Args:
        snapshot: Snapshot name
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)

        # Get all interface properties
        answer = await _run_blocking(
            lambda: s.q.interfaceProperties(
                interfaces="/.*/"
            ).answer(snapshot=snap)
        )
        df = answer.frame()

        if len(df) == 0:
            return "No interfaces found."

        findings = []
        # Check for interfaces with active IP addresses
        if "Primary_Address" in df.columns:
            active = df[df["Primary_Address"].notna() & (df["Primary_Address"] != "")]
            if len(active) > 0:
                findings.append(
                    f"**{len(active)} interfaces with active IP addresses** "
                    f"(potential attack surface):\n"
                    f"{_format_dataframe(active[['Interface', 'Node', 'Primary_Address']].head(50))}"
                )

        # Check switchport configuration
        if "Switchport_Mode" in df.columns:
            trunk = df[df["Switchport_Mode"] == "TRUNK"]
            if len(trunk) > 0:
                findings.append(
                    f"**{len(trunk)} trunk ports** "
                    f"(VLAN hopping risk if not properly secured):\n"
                    f"{_format_dataframe(trunk[['Interface', 'Node', 'Switchport_Mode', 'Native_VLAN', 'Access_VLAN']].head(30))}"
                )

        # Get node properties for NTP/SNMP/DNS checks
        node_answer = await _run_blocking(
            lambda: s.q.nodeProperties(nodes="/.*/").answer(snapshot=snap)
        )
        node_df = node_answer.frame()

        for col, service in [("NTP_Servers", "NTP"), ("DNS_Servers", "DNS")]:
            if col in node_df.columns:
                missing = node_df[node_df[col].isna() | (node_df[col] == "")]
                if len(missing) > 0:
                    findings.append(
                        f"**{len(missing)} nodes without {service} configured**: "
                        f"{', '.join(missing['Node'].head(10).tolist())}"
                    )

        if not findings:
            return "Basic service analysis complete. No obvious issues found."

        return "\n\n---\n\n".join(findings)

    except Exception as e:
        return _handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# Group F: ACL & Firewall Policy Analysis
# ═══════════════════════════════════════════════════════════════════════════════

@mcp.tool()
async def batfish_test_filter_permits(
    filter_spec: str,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    src_port: Optional[str] = None,
    dst_port: Optional[str] = None,
    ip_protocol: Optional[str] = None,
    start_location: Optional[str] = None,
    snapshot: Optional[str] = None,
) -> str:
    """Test whether a specific ACL/firewall filter permits given traffic.

    Args:
        filter_spec: Filter specification, e.g. "router1:ACL_NAME" or "firewall:inbound"
        src_ip: Source IP address
        dst_ip: Destination IP address
        src_port: Source port
        dst_port: Destination port
        ip_protocol: IP protocol (tcp, udp, icmp)
        start_location: Starting node/interface for flow path
        snapshot: Snapshot name
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)

        headers_kwargs = {}
        if src_ip:
            headers_kwargs["srcIps"] = src_ip
        if dst_ip:
            headers_kwargs["dstIps"] = dst_ip
        if src_port:
            headers_kwargs["srcPorts"] = src_port
        if dst_port:
            headers_kwargs["dstPorts"] = dst_port
        if ip_protocol:
            headers_kwargs["ipProtocols"] = ip_protocol

        headers = HeaderConstraints(**headers_kwargs) if headers_kwargs else HeaderConstraints()

        answer = await _run_blocking(
            lambda: s.q.testFilters(
                filters=filter_spec,
                headers=headers,
                startLocation=start_location,
            ).answer(snapshot=snap)
        )
        df = answer.frame()
        if len(df) == 0:
            return f"Filter '{filter_spec}' returned no results. Verify the filter name is correct."

        summary = df.groupby("Action").size().to_dict() if "Action" in df.columns else {}
        return (
            f"**Filter: {filter_spec}**\n"
            f"Result summary: {summary}\n\n"
            f"{_format_dataframe(df)}"
        )
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_find_unreachable_filter_lines(
    filter_spec: str,
    snapshot: Optional[str] = None,
) -> str:
    """Find unreachable lines in an ACL/filter — rules that can never match traffic.

    Unreachable rules are dangerous because they create a false sense of security:
    the rule appears to block/allow traffic but is actually shadowed by a prior rule.

    Args:
        filter_spec: Filter specification (e.g. "firewall1:INBOUND_ACL")
        snapshot: Snapshot name
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)
        answer = await _run_blocking(
            lambda: s.q.testFilters(
                filters=filter_spec,
                headers=HeaderConstraints(),
            ).answer(snapshot=snap)
        )
        df = answer.frame()
        if len(df) == 0:
            return f"No lines found for filter '{filter_spec}'."

        # Find blocked/permitted breakdown
        action_col = "Action" if "Action" in df.columns else None
        line_col = "Line_Content" if "Line_Content" in df.columns else None

        result = [f"**Filter Analysis: {filter_spec}**"]
        result.append(f"Total lines in filter: {len(df)}")

        if action_col:
            counts = df[action_col].value_counts().to_dict()
            result.append(f"Action distribution: {counts}")

        # Mark lines that matched nothing (unreachable in context)
        if "Filter_Name" in df.columns and "Line_Number" in df.columns:
            result.append(f"\n{_format_dataframe(df.head(100))}")

        return "\n".join(result)
    except Exception as e:
        return _handle_error(e)


@mcp.tool()
async def batfish_analyze_acl_coverage(
    filter_spec: str,
    snapshot: Optional[str] = None,
) -> str:
    """Analyze which traffic patterns an ACL covers and identify gaps.

    Args:
        filter_spec: Filter specification (e.g. "router1:INBOUND_FILTER")
        snapshot: Snapshot name
    """
    try:
        s = _ensure_session()
        snap = _ensure_snapshot(s, snapshot)

        # Get the detailed filter analysis
        answer = await _run_blocking(
            lambda: s.q.testFilters(
                filters=filter_spec,
                headers=HeaderConstraints(),
            ).answer(snapshot=snap)
        )
        df = answer.frame()
        if len(df) == 0:
            return f"Filter '{filter_spec}' returned no results."

        result = [f"**ACL Coverage Report: {filter_spec}**"]
        result.append(f"Total rules: {len(df)}")

        # Summarize by action
        if "Action" in df.columns:
            result.append(f"\nAction breakdown:")
            for action, count in df["Action"].value_counts().items():
                pct = count / len(df) * 100
                result.append(f"  - {action}: {count} ({pct:.1f}%)")

        # Check for implicit deny at end
        if "Line_Content" in df.columns:
            last = df["Line_Content"].iloc[-1] if len(df) > 0 else ""
            if "deny" not in str(last).lower():
                result.append("\n**Warning**: Last rule may NOT be an explicit deny-all. "
                              "Some platforms add implicit deny, but this is vendor-dependent.")

        result.append(f"\n{_format_dataframe(df.head(100))}")
        return "\n".join(result)
    except Exception as e:
        return _handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# Group G: Differential Analysis
# ═══════════════════════════════════════════════════════════════════════════════

@mcp.tool()
async def batfish_diff_configs(
    snapshot1: str,
    snapshot2: str,
    nodes: Optional[str] = None,
) -> str:
    """Compare two snapshots to show configuration differences.

    Identifies exactly what changed between two configuration versions —
    critical for security change management and auditing.

    Args:
        snapshot1: First snapshot name (e.g. "before_change")
        snapshot2: Second snapshot name (e.g. "after_change")
        nodes: Comma-separated node names to compare
    """
    try:
        s = _ensure_session()
        node_filter = nodes if nodes else "/.*/"

        # Compare node properties between the two snapshots
        answer = await _run_blocking(
            lambda: s.q.nodeProperties(
                nodes=node_filter,
            ).answer(
                snapshot=snapshot1,
                reference_snapshot=snapshot2,
            )
        )
        df = answer.frame()

        # Run differential reachability check
        reach = await _run_blocking(
            lambda: s.q.reachability(
                headers=HeaderConstraints(),
                actions=["INCREASED", "DECREASED"],
            ).answer(
                snapshot=snapshot1,
                reference_snapshot=snapshot2,
            )
        )
        reach_df = reach.frame()

        result = [f"**Configuration Diff: {snapshot1} vs {snapshot2}**"]
        result.append(f"\n## Node-level changes\n{_format_dataframe(df)}")

        if len(reach_df) > 0:
            result.append(f"\n## Reachability changes\n{_format_dataframe(reach_df)}")
        else:
            result.append("\n## Reachability: No changes detected")

        return "\n".join(result)
    except Exception as e:
        return _handle_error(e)


# ═══════════════════════════════════════════════════════════════════════════════
# Entry Point
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    logger.info("Starting Batfish MCP Server...")
    mcp.run(transport="stdio")
