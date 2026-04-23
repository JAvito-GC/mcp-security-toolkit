"""MCP server for identity provider integration.

Connects to an Okta-style identity platform to look up users, sessions, MFA status,
group memberships, and authentication events.

Environment variables:
    IDENTITY_API_URL: Base URL of the identity provider (e.g., https://your-org.okta.com)
    IDENTITY_API_KEY: API token for authentication
"""

from __future__ import annotations

import json
import os
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("identity")

IDENTITY_API_URL = os.environ.get("IDENTITY_API_URL", "")
IDENTITY_API_KEY = os.environ.get("IDENTITY_API_KEY", "")


def _get_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=IDENTITY_API_URL,
        headers={
            "Authorization": f"SSWS {IDENTITY_API_KEY}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        timeout=30.0,
    )


@mcp.tool()
async def get_user_info(user_id: str) -> str:
    """Get profile information for a user.

    Args:
        user_id: User identifier -- can be user ID, login (email), or shortname.

    Returns:
        JSON string with user profile including name, email, status, department,
        title, manager, created date, and last login.
    """
    async with _get_client() as client:
        response = await client.get(f"/api/v1/users/{user_id}")
        response.raise_for_status()
        user = response.json()

    profile = user.get("profile", {})
    return json.dumps(
        {
            "id": user.get("id"),
            "status": user.get("status"),
            "login": profile.get("login"),
            "email": profile.get("email"),
            "first_name": profile.get("firstName"),
            "last_name": profile.get("lastName"),
            "display_name": f"{profile.get('firstName', '')} {profile.get('lastName', '')}".strip(),
            "department": profile.get("department"),
            "title": profile.get("title"),
            "manager": profile.get("manager"),
            "employee_number": profile.get("employeeNumber"),
            "created": user.get("created"),
            "last_login": user.get("lastLogin"),
            "last_updated": user.get("lastUpdated"),
            "password_changed": user.get("passwordChanged"),
        },
        indent=2,
    )


@mcp.tool()
async def get_user_sessions(user_id: str) -> str:
    """Get active sessions for a user.

    Args:
        user_id: User identifier -- can be user ID, login (email), or shortname.

    Returns:
        JSON string with active sessions including session ID, creation time,
        last access, IP address, and client info.
    """
    async with _get_client() as client:
        uid = await _resolve_user_id(client, user_id)
        response = await client.get(f"/api/v1/users/{uid}/sessions")
        response.raise_for_status()
        sessions = response.json()

    return json.dumps(
        {
            "user_id": uid,
            "active_sessions": len(sessions),
            "sessions": [
                {
                    "id": s.get("id"),
                    "status": s.get("status"),
                    "created_at": s.get("createdAt"),
                    "last_access": s.get("lastPasswordVerification"),
                    "expires_at": s.get("expiresAt"),
                    "amr": s.get("amr", []),
                }
                for s in sessions
            ],
        },
        indent=2,
    )


@mcp.tool()
async def check_mfa_status(user_id: str) -> str:
    """Check MFA enrollment status and enrolled factors for a user.

    Args:
        user_id: User identifier -- can be user ID, login (email), or shortname.

    Returns:
        JSON string with MFA enrollment status, list of enrolled factors
        (type, provider, status), and whether MFA is active.
    """
    async with _get_client() as client:
        uid = await _resolve_user_id(client, user_id)
        response = await client.get(f"/api/v1/users/{uid}/factors")
        response.raise_for_status()
        factors = response.json()

    enrolled = [f for f in factors if f.get("status") == "ACTIVE"]
    return json.dumps(
        {
            "user_id": uid,
            "mfa_active": len(enrolled) > 0,
            "total_factors": len(factors),
            "active_factors": len(enrolled),
            "factors": [
                {
                    "id": f.get("id"),
                    "factor_type": f.get("factorType"),
                    "provider": f.get("provider"),
                    "status": f.get("status"),
                    "created": f.get("created"),
                    "last_updated": f.get("lastUpdated"),
                }
                for f in factors
            ],
        },
        indent=2,
    )


@mcp.tool()
async def get_user_groups(user_id: str) -> str:
    """Get group memberships for a user.

    Args:
        user_id: User identifier -- can be user ID, login (email), or shortname.

    Returns:
        JSON string with list of groups the user belongs to, including
        group ID, name, type, and description.
    """
    async with _get_client() as client:
        uid = await _resolve_user_id(client, user_id)
        response = await client.get(f"/api/v1/users/{uid}/groups")
        response.raise_for_status()
        groups = response.json()

    return json.dumps(
        {
            "user_id": uid,
            "total_groups": len(groups),
            "groups": [
                {
                    "id": g.get("id"),
                    "name": g.get("profile", {}).get("name"),
                    "description": g.get("profile", {}).get("description"),
                    "type": g.get("type"),
                }
                for g in groups
            ],
        },
        indent=2,
    )


@mcp.tool()
async def get_recent_auth_events(
    user_id: str,
    limit: int = 25,
    event_type: str | None = None,
) -> str:
    """Get recent authentication events for a user from the system log.

    Args:
        user_id: User identifier -- can be user ID, login (email), or shortname.
        limit: Maximum number of events to return (1-100).
        event_type: Optional filter for event type (e.g., user.session.start,
                    user.authentication.auth_via_mfa, user.account.lock).

    Returns:
        JSON string with recent auth events including timestamp, event type,
        outcome, IP address, user agent, and geolocation.
    """
    params: dict[str, Any] = {
        "filter": f'actor.id eq "{user_id}" or actor.alternateId eq "{user_id}"',
        "limit": min(limit, 100),
        "sortOrder": "DESCENDING",
    }
    if event_type:
        params["filter"] += f' and eventType eq "{event_type}"'

    async with _get_client() as client:
        response = await client.get("/api/v1/logs", params=params)
        response.raise_for_status()
        events = response.json()

    return json.dumps(
        {
            "user_id": user_id,
            "total_events": len(events),
            "events": [
                {
                    "timestamp": e.get("published"),
                    "event_type": e.get("eventType"),
                    "display_message": e.get("displayMessage"),
                    "outcome": e.get("outcome", {}).get("result"),
                    "outcome_reason": e.get("outcome", {}).get("reason"),
                    "client_ip": (e.get("client", {}) or {}).get("ipAddress"),
                    "user_agent": (e.get("client", {}) or {}).get("userAgent", {}).get("rawUserAgent"),
                    "geo": {
                        "city": (e.get("client", {}) or {}).get("geographicalContext", {}).get("city"),
                        "country": (e.get("client", {}) or {}).get("geographicalContext", {}).get("country"),
                    },
                    "authentication_context": {
                        "auth_provider": e.get("authenticationContext", {}).get("authenticationProvider"),
                        "credential_type": e.get("authenticationContext", {}).get("credentialType"),
                    },
                }
                for e in events
            ],
        },
        indent=2,
    )


async def _resolve_user_id(client: httpx.AsyncClient, user_id: str) -> str:
    """Resolve a user login/email to an Okta user ID if needed."""
    if user_id.startswith("00u"):
        return user_id
    response = await client.get(f"/api/v1/users/{user_id}")
    response.raise_for_status()
    return response.json().get("id", user_id)


if __name__ == "__main__":
    mcp.run()
