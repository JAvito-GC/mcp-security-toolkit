"""MCP server for ticketing system integration.

Connects to a Jira-style ticketing platform to create, update, search, and manage
security incident tickets.

Environment variables:
    TICKETING_API_URL: Base URL of the ticketing API (e.g., https://your-org.atlassian.net)
    TICKETING_API_USER: Username or email for authentication
    TICKETING_API_KEY: API token for authentication
    TICKETING_PROJECT_KEY: Default project key for new tickets (e.g., SEC)
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ticketing")

TICKETING_API_URL = os.environ.get("TICKETING_API_URL", "")
TICKETING_API_USER = os.environ.get("TICKETING_API_USER", "")
TICKETING_API_KEY = os.environ.get("TICKETING_API_KEY", "")
TICKETING_PROJECT_KEY = os.environ.get("TICKETING_PROJECT_KEY", "SEC")


def _get_client() -> httpx.AsyncClient:
    credentials = base64.b64encode(
        f"{TICKETING_API_USER}:{TICKETING_API_KEY}".encode()
    ).decode()
    return httpx.AsyncClient(
        base_url=TICKETING_API_URL,
        headers={
            "Authorization": f"Basic {credentials}",
            "Content-Type": "application/json",
        },
        timeout=30.0,
    )


@mcp.tool()
async def create_ticket(
    summary: str,
    description: str,
    severity: str = "medium",
    issue_type: str = "Security Incident",
    assignee: str | None = None,
    labels: list[str] | None = None,
) -> str:
    """Create a new security incident ticket.

    Args:
        summary: Short title for the incident.
        description: Detailed description of the security incident, including
                     affected systems, indicators, and initial findings.
        severity: Incident severity: critical, high, medium, low.
        issue_type: Ticket type. Common values: Security Incident, Vulnerability,
                    Access Review, Compliance.
        assignee: Account ID of the assignee. Leave empty for auto-assignment.
        labels: List of labels to apply (e.g., ["phishing", "automated", "soc"]).

    Returns:
        JSON string with the created ticket key, ID, URL, and status.
    """
    priority_map = {
        "critical": "1",
        "high": "2",
        "medium": "3",
        "low": "4",
    }

    fields: dict[str, Any] = {
        "project": {"key": TICKETING_PROJECT_KEY},
        "summary": summary,
        "description": {
            "type": "doc",
            "version": 1,
            "content": [
                {
                    "type": "paragraph",
                    "content": [{"type": "text", "text": description}],
                }
            ],
        },
        "issuetype": {"name": issue_type},
        "priority": {"id": priority_map.get(severity.lower(), "3")},
    }

    if assignee:
        fields["assignee"] = {"accountId": assignee}
    if labels:
        fields["labels"] = labels

    async with _get_client() as client:
        response = await client.post(
            "/rest/api/3/issue",
            json={"fields": fields},
        )
        response.raise_for_status()
        data = response.json()

    ticket_key = data.get("key", "")
    return json.dumps(
        {
            "id": data.get("id"),
            "key": ticket_key,
            "url": f"{TICKETING_API_URL}/browse/{ticket_key}",
            "status": "created",
            "severity": severity,
        },
        indent=2,
    )


@mcp.tool()
async def update_ticket(
    ticket_key: str,
    summary: str | None = None,
    description: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    assignee: str | None = None,
    labels: list[str] | None = None,
) -> str:
    """Update fields on an existing ticket.

    Args:
        ticket_key: The ticket key (e.g., SEC-1234).
        summary: New summary/title (optional).
        description: New description (optional).
        severity: New severity: critical, high, medium, low (optional).
        status: Transition to a new status (optional). Common values:
                In Progress, Investigation, Containment, Resolved, Closed.
        assignee: New assignee account ID (optional).
        labels: Replace labels with this list (optional).

    Returns:
        JSON string confirming the update with the ticket key and changed fields.
    """
    priority_map = {
        "critical": "1",
        "high": "2",
        "medium": "3",
        "low": "4",
    }

    fields: dict[str, Any] = {}
    changed: list[str] = []

    if summary:
        fields["summary"] = summary
        changed.append("summary")
    if description:
        fields["description"] = {
            "type": "doc",
            "version": 1,
            "content": [
                {
                    "type": "paragraph",
                    "content": [{"type": "text", "text": description}],
                }
            ],
        }
        changed.append("description")
    if severity:
        fields["priority"] = {"id": priority_map.get(severity.lower(), "3")}
        changed.append("severity")
    if assignee:
        fields["assignee"] = {"accountId": assignee}
        changed.append("assignee")
    if labels is not None:
        fields["labels"] = labels
        changed.append("labels")

    async with _get_client() as client:
        if fields:
            response = await client.put(
                f"/rest/api/3/issue/{ticket_key}",
                json={"fields": fields},
            )
            response.raise_for_status()

        if status:
            transitions_resp = await client.get(
                f"/rest/api/3/issue/{ticket_key}/transitions"
            )
            transitions_resp.raise_for_status()
            transitions = transitions_resp.json().get("transitions", [])

            target = next(
                (t for t in transitions if t["name"].lower() == status.lower()),
                None,
            )
            if target:
                await client.post(
                    f"/rest/api/3/issue/{ticket_key}/transitions",
                    json={"transition": {"id": target["id"]}},
                )
                changed.append("status")

    return json.dumps(
        {
            "key": ticket_key,
            "updated_fields": changed,
            "status": "updated",
        },
        indent=2,
    )


@mcp.tool()
async def search_tickets(
    query: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    assignee: str | None = None,
    limit: int = 25,
) -> str:
    """Search tickets using JQL-style filters.

    Args:
        query: Free text search or JQL query fragment.
        status: Filter by status (e.g., Open, In Progress, Resolved).
        severity: Filter by severity: critical, high, medium, low.
        assignee: Filter by assignee (account ID or "currentUser()").
        limit: Maximum results to return (1-100).

    Returns:
        JSON string with matching tickets including key, summary, status,
        priority, assignee, and timestamps.
    """
    jql_parts: list[str] = [f"project = {TICKETING_PROJECT_KEY}"]
    if query:
        jql_parts.append(f'text ~ "{query}"')
    if status:
        jql_parts.append(f'status = "{status}"')
    if severity:
        priority_names = {
            "critical": "Highest",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
        }
        pname = priority_names.get(severity.lower(), severity)
        jql_parts.append(f'priority = "{pname}"')
    if assignee:
        jql_parts.append(f"assignee = {assignee}")

    jql = " AND ".join(jql_parts) + " ORDER BY created DESC"

    async with _get_client() as client:
        response = await client.get(
            "/rest/api/3/search",
            params={
                "jql": jql,
                "maxResults": min(limit, 100),
                "fields": "summary,status,priority,assignee,created,updated,labels",
            },
        )
        response.raise_for_status()
        data = response.json()

    issues = data.get("issues", [])
    return json.dumps(
        {
            "total": data.get("total", len(issues)),
            "returned": len(issues),
            "tickets": [
                {
                    "key": issue.get("key"),
                    "summary": issue.get("fields", {}).get("summary"),
                    "status": issue.get("fields", {}).get("status", {}).get("name"),
                    "priority": issue.get("fields", {}).get("priority", {}).get("name"),
                    "assignee": (issue.get("fields", {}).get("assignee") or {}).get("displayName"),
                    "labels": issue.get("fields", {}).get("labels", []),
                    "created": issue.get("fields", {}).get("created"),
                    "updated": issue.get("fields", {}).get("updated"),
                }
                for issue in issues
            ],
        },
        indent=2,
    )


@mcp.tool()
async def get_ticket(ticket_key: str) -> str:
    """Get full details for a specific ticket.

    Args:
        ticket_key: The ticket key (e.g., SEC-1234).

    Returns:
        JSON string with complete ticket details including description,
        comments, attachments, and changelog.
    """
    async with _get_client() as client:
        response = await client.get(
            f"/rest/api/3/issue/{ticket_key}",
            params={"expand": "changelog"},
        )
        response.raise_for_status()
        issue = response.json()

    fields = issue.get("fields", {})
    changelog = issue.get("changelog", {}).get("histories", [])

    return json.dumps(
        {
            "key": issue.get("key"),
            "id": issue.get("id"),
            "url": f"{TICKETING_API_URL}/browse/{issue.get('key')}",
            "summary": fields.get("summary"),
            "description": _extract_text(fields.get("description")),
            "status": fields.get("status", {}).get("name"),
            "priority": fields.get("priority", {}).get("name"),
            "assignee": (fields.get("assignee") or {}).get("displayName"),
            "reporter": (fields.get("reporter") or {}).get("displayName"),
            "labels": fields.get("labels", []),
            "created": fields.get("created"),
            "updated": fields.get("updated"),
            "resolved": fields.get("resolutiondate"),
            "recent_changes": [
                {
                    "date": h.get("created"),
                    "author": h.get("author", {}).get("displayName"),
                    "items": [
                        {
                            "field": item.get("field"),
                            "from": item.get("fromString"),
                            "to": item.get("toString"),
                        }
                        for item in h.get("items", [])
                    ],
                }
                for h in changelog[:10]
            ],
        },
        indent=2,
    )


@mcp.tool()
async def add_comment(ticket_key: str, body: str) -> str:
    """Add a comment to a ticket.

    Args:
        ticket_key: The ticket key (e.g., SEC-1234).
        body: The comment text. Supports plain text.

    Returns:
        JSON string confirming the comment was added, with comment ID and timestamp.
    """
    payload = {
        "body": {
            "type": "doc",
            "version": 1,
            "content": [
                {
                    "type": "paragraph",
                    "content": [{"type": "text", "text": body}],
                }
            ],
        }
    }

    async with _get_client() as client:
        response = await client.post(
            f"/rest/api/3/issue/{ticket_key}/comment",
            json=payload,
        )
        response.raise_for_status()
        data = response.json()

    return json.dumps(
        {
            "key": ticket_key,
            "comment_id": data.get("id"),
            "created": data.get("created"),
            "status": "comment_added",
        },
        indent=2,
    )


@mcp.tool()
async def close_ticket(
    ticket_key: str,
    resolution: str = "Done",
    comment: str | None = None,
) -> str:
    """Close a ticket with an optional resolution comment.

    Args:
        ticket_key: The ticket key (e.g., SEC-1234).
        resolution: Resolution type. Common values: Done, Won't Do, Duplicate,
                    False Positive.
        comment: Optional closing comment summarizing the resolution.

    Returns:
        JSON string confirming the ticket was closed.
    """
    async with _get_client() as client:
        if comment:
            comment_payload = {
                "body": {
                    "type": "doc",
                    "version": 1,
                    "content": [
                        {
                            "type": "paragraph",
                            "content": [{"type": "text", "text": comment}],
                        }
                    ],
                }
            }
            await client.post(
                f"/rest/api/3/issue/{ticket_key}/comment",
                json=comment_payload,
            )

        transitions_resp = await client.get(
            f"/rest/api/3/issue/{ticket_key}/transitions"
        )
        transitions_resp.raise_for_status()
        transitions = transitions_resp.json().get("transitions", [])

        close_transition = next(
            (
                t
                for t in transitions
                if t["name"].lower() in ("done", "closed", "resolved", "close")
            ),
            None,
        )

        if not close_transition:
            return json.dumps(
                {
                    "key": ticket_key,
                    "status": "error",
                    "message": "No close transition available. Current transitions: "
                    + ", ".join(t["name"] for t in transitions),
                },
                indent=2,
            )

        payload: dict[str, Any] = {
            "transition": {"id": close_transition["id"]},
        }

        response = await client.post(
            f"/rest/api/3/issue/{ticket_key}/transitions",
            json=payload,
        )
        response.raise_for_status()

    return json.dumps(
        {
            "key": ticket_key,
            "resolution": resolution,
            "status": "closed",
        },
        indent=2,
    )


def _extract_text(doc: dict[str, Any] | None) -> str:
    """Extract plain text from Atlassian Document Format."""
    if not doc:
        return ""
    if isinstance(doc, str):
        return doc
    text_parts: list[str] = []
    for block in doc.get("content", []):
        for inline in block.get("content", []):
            if inline.get("type") == "text":
                text_parts.append(inline.get("text", ""))
    return "\n".join(text_parts)


if __name__ == "__main__":
    mcp.run()
