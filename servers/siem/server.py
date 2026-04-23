"""MCP server for SIEM integration.

Connects to a SIEM platform (Splunk, Elastic, Sentinel-style API) to search alerts,
query logs, and retrieve alert statistics.

Environment variables:
    SIEM_API_URL: Base URL of the SIEM API (e.g., https://your-siem.example.com/api)
    SIEM_API_KEY: API key for authentication
    SIEM_VERIFY_SSL: Set to "false" to disable SSL verification (default: true)
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("siem")

SIEM_API_URL = os.environ.get("SIEM_API_URL", "")
SIEM_API_KEY = os.environ.get("SIEM_API_KEY", "")
SIEM_VERIFY_SSL = os.environ.get("SIEM_VERIFY_SSL", "true").lower() != "false"


def _get_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=SIEM_API_URL,
        headers={
            "Authorization": f"Bearer {SIEM_API_KEY}",
            "Content-Type": "application/json",
        },
        verify=SIEM_VERIFY_SSL,
        timeout=30.0,
    )


@mcp.tool()
async def search_alerts(
    query: str = "*",
    severity: str | None = None,
    status: str | None = None,
    time_range: str = "24h",
    limit: int = 50,
) -> str:
    """Search SIEM alerts with optional filters.

    Args:
        query: Search query string (supports the SIEM's native query language).
        severity: Filter by severity: critical, high, medium, low, informational.
        status: Filter by status: new, in_progress, resolved, closed.
        time_range: Time window to search. Examples: 1h, 24h, 7d, 30d.
        limit: Maximum number of alerts to return (1-200).

    Returns:
        JSON string with matching alerts including id, title, severity, status,
        source, and timestamp.
    """
    params: dict[str, Any] = {
        "query": query,
        "time_range": time_range,
        "limit": min(limit, 200),
    }
    if severity:
        params["severity"] = severity.lower()
    if status:
        params["status"] = status.lower()

    async with _get_client() as client:
        response = await client.get("/v1/alerts", params=params)
        response.raise_for_status()
        data = response.json()

    alerts = data.get("alerts", [])
    return json.dumps(
        {
            "total": data.get("total", len(alerts)),
            "returned": len(alerts),
            "time_range": time_range,
            "alerts": [
                {
                    "id": alert.get("id"),
                    "title": alert.get("title"),
                    "severity": alert.get("severity"),
                    "status": alert.get("status"),
                    "source": alert.get("source"),
                    "timestamp": alert.get("timestamp"),
                    "assignee": alert.get("assignee"),
                }
                for alert in alerts
            ],
        },
        indent=2,
    )


@mcp.tool()
async def get_alert_details(alert_id: str) -> str:
    """Get full details for a specific SIEM alert.

    Args:
        alert_id: The unique identifier of the alert.

    Returns:
        JSON string with complete alert details including raw events,
        MITRE ATT&CK mapping, affected entities, and timeline.
    """
    async with _get_client() as client:
        response = await client.get(f"/v1/alerts/{alert_id}")
        response.raise_for_status()
        alert = response.json()

    return json.dumps(
        {
            "id": alert.get("id"),
            "title": alert.get("title"),
            "description": alert.get("description"),
            "severity": alert.get("severity"),
            "status": alert.get("status"),
            "source": alert.get("source"),
            "rule_name": alert.get("rule_name"),
            "rule_id": alert.get("rule_id"),
            "mitre_tactics": alert.get("mitre_tactics", []),
            "mitre_techniques": alert.get("mitre_techniques", []),
            "affected_entities": alert.get("affected_entities", []),
            "raw_events": alert.get("raw_events", []),
            "timeline": alert.get("timeline", []),
            "created_at": alert.get("created_at"),
            "updated_at": alert.get("updated_at"),
            "assignee": alert.get("assignee"),
            "tags": alert.get("tags", []),
        },
        indent=2,
    )


@mcp.tool()
async def query_logs(
    query: str,
    index: str = "default",
    time_range: str = "24h",
    limit: int = 100,
) -> str:
    """Run a log search query against the SIEM.

    Args:
        query: Search query in the SIEM's query language (SPL, KQL, Lucene, etc.).
        index: Log index or data source to search.
        time_range: Time window for the search. Examples: 1h, 24h, 7d.
        limit: Maximum number of log entries to return (1-500).

    Returns:
        JSON string with matching log entries and search metadata.
    """
    payload = {
        "query": query,
        "index": index,
        "time_range": time_range,
        "limit": min(limit, 500),
    }

    async with _get_client() as client:
        response = await client.post("/v1/search", json=payload)
        response.raise_for_status()
        data = response.json()

    events = data.get("events", [])
    return json.dumps(
        {
            "total": data.get("total", len(events)),
            "returned": len(events),
            "query": query,
            "index": index,
            "time_range": time_range,
            "events": events,
        },
        indent=2,
    )


@mcp.tool()
async def get_alert_stats(time_range: str = "24h") -> str:
    """Get alert statistics and severity breakdown for a time period.

    Args:
        time_range: Time window for statistics. Examples: 1h, 24h, 7d, 30d.

    Returns:
        JSON string with total counts, severity breakdown, top alert rules,
        and trend data.
    """
    async with _get_client() as client:
        response = await client.get(
            "/v1/alerts/stats",
            params={"time_range": time_range},
        )
        response.raise_for_status()
        data = response.json()

    return json.dumps(
        {
            "time_range": time_range,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_alerts": data.get("total_alerts", 0),
            "by_severity": data.get("by_severity", {}),
            "by_status": data.get("by_status", {}),
            "top_rules": data.get("top_rules", []),
            "top_sources": data.get("top_sources", []),
            "trend": data.get("trend", []),
        },
        indent=2,
    )


if __name__ == "__main__":
    mcp.run()
