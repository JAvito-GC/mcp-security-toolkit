"""Tests for the SIEM MCP server.

Uses mocked HTTP responses to validate tool behavior without a real SIEM backend.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

import httpx
import pytest

# Set required env vars before importing the server module
import os

os.environ["SIEM_API_URL"] = "https://test-siem.example.com/api"
os.environ["SIEM_API_KEY"] = "test-api-key"

from servers.siem.server import (
    get_alert_details,
    get_alert_stats,
    query_logs,
    search_alerts,
)


def _mock_response(data: dict, status_code: int = 200) -> httpx.Response:
    """Create a mock httpx.Response."""
    return httpx.Response(
        status_code=status_code,
        json=data,
        request=httpx.Request("GET", "https://test-siem.example.com/api"),
    )


@pytest.fixture
def mock_client():
    """Fixture that patches _get_client to return a mocked async client."""
    mock = AsyncMock(spec=httpx.AsyncClient)
    mock.__aenter__ = AsyncMock(return_value=mock)
    mock.__aexit__ = AsyncMock(return_value=False)

    with patch("servers.siem.server._get_client", return_value=mock):
        yield mock


@pytest.mark.asyncio
async def test_search_alerts_returns_alerts(mock_client):
    mock_client.get.return_value = _mock_response(
        {
            "total": 2,
            "alerts": [
                {
                    "id": "alert-001",
                    "title": "Suspicious login from unusual location",
                    "severity": "high",
                    "status": "new",
                    "source": "auth-monitor",
                    "timestamp": "2026-04-23T10:00:00Z",
                    "assignee": None,
                },
                {
                    "id": "alert-002",
                    "title": "Brute force attempt detected",
                    "severity": "medium",
                    "status": "new",
                    "source": "ids",
                    "timestamp": "2026-04-23T09:30:00Z",
                    "assignee": "analyst-1",
                },
            ],
        }
    )

    result = json.loads(await search_alerts(query="login", time_range="24h"))

    assert result["total"] == 2
    assert result["returned"] == 2
    assert len(result["alerts"]) == 2
    assert result["alerts"][0]["id"] == "alert-001"
    assert result["alerts"][0]["severity"] == "high"
    assert result["alerts"][1]["title"] == "Brute force attempt detected"


@pytest.mark.asyncio
async def test_search_alerts_with_filters(mock_client):
    mock_client.get.return_value = _mock_response(
        {"total": 1, "alerts": [{"id": "alert-003", "severity": "critical", "status": "new"}]}
    )

    result = json.loads(
        await search_alerts(severity="critical", status="new", limit=10)
    )

    assert result["total"] == 1
    mock_client.get.assert_called_once()
    call_kwargs = mock_client.get.call_args
    params = call_kwargs.kwargs.get("params") or call_kwargs.args[1] if len(call_kwargs.args) > 1 else call_kwargs.kwargs.get("params", {})
    if isinstance(params, dict):
        assert params.get("severity") == "critical"
        assert params.get("status") == "new"


@pytest.mark.asyncio
async def test_search_alerts_empty_result(mock_client):
    mock_client.get.return_value = _mock_response({"total": 0, "alerts": []})

    result = json.loads(await search_alerts(query="nonexistent"))

    assert result["total"] == 0
    assert result["returned"] == 0
    assert result["alerts"] == []


@pytest.mark.asyncio
async def test_search_alerts_limit_capped(mock_client):
    mock_client.get.return_value = _mock_response({"total": 0, "alerts": []})

    await search_alerts(limit=500)

    call_kwargs = mock_client.get.call_args
    params = call_kwargs.kwargs.get("params") or {}
    assert params.get("limit", 0) <= 200


@pytest.mark.asyncio
async def test_get_alert_details_returns_full_alert(mock_client):
    mock_client.get.return_value = _mock_response(
        {
            "id": "alert-001",
            "title": "Suspicious login from unusual location",
            "description": "User logged in from IP 198.51.100.1 in country X.",
            "severity": "high",
            "status": "new",
            "source": "auth-monitor",
            "rule_name": "Unusual Login Location",
            "rule_id": "rule-auth-001",
            "mitre_tactics": ["Initial Access"],
            "mitre_techniques": ["T1078"],
            "affected_entities": [
                {"type": "user", "value": "john.doe@example.com"},
                {"type": "ip", "value": "198.51.100.1"},
            ],
            "raw_events": [{"timestamp": "2026-04-23T10:00:00Z", "message": "Login success"}],
            "timeline": [],
            "created_at": "2026-04-23T10:00:05Z",
            "updated_at": "2026-04-23T10:00:05Z",
            "assignee": None,
            "tags": ["geo-anomaly"],
        }
    )

    result = json.loads(await get_alert_details("alert-001"))

    assert result["id"] == "alert-001"
    assert result["severity"] == "high"
    assert result["mitre_tactics"] == ["Initial Access"]
    assert result["mitre_techniques"] == ["T1078"]
    assert len(result["affected_entities"]) == 2
    assert result["tags"] == ["geo-anomaly"]


@pytest.mark.asyncio
async def test_get_alert_details_http_error(mock_client):
    mock_client.get.return_value = _mock_response(
        {"error": "Not found"}, status_code=404
    )
    mock_client.get.return_value.raise_for_status = lambda: (_ for _ in ()).throw(
        httpx.HTTPStatusError(
            "Not found",
            request=httpx.Request("GET", "https://test-siem.example.com/api/v1/alerts/bad-id"),
            response=mock_client.get.return_value,
        )
    )

    with pytest.raises(httpx.HTTPStatusError):
        await get_alert_details("bad-id")


@pytest.mark.asyncio
async def test_query_logs_returns_events(mock_client):
    mock_client.post.return_value = _mock_response(
        {
            "total": 3,
            "events": [
                {"timestamp": "2026-04-23T10:00:00Z", "source": "firewall", "message": "DROP"},
                {"timestamp": "2026-04-23T09:59:00Z", "source": "firewall", "message": "DROP"},
                {"timestamp": "2026-04-23T09:58:00Z", "source": "firewall", "message": "ACCEPT"},
            ],
        }
    )

    result = json.loads(await query_logs(query="src_ip=198.51.100.1", index="firewall"))

    assert result["total"] == 3
    assert result["returned"] == 3
    assert result["query"] == "src_ip=198.51.100.1"
    assert result["index"] == "firewall"
    assert len(result["events"]) == 3


@pytest.mark.asyncio
async def test_query_logs_limit_capped(mock_client):
    mock_client.post.return_value = _mock_response({"total": 0, "events": []})

    await query_logs(query="*", limit=1000)

    call_kwargs = mock_client.post.call_args
    payload = call_kwargs.kwargs.get("json", {})
    assert payload.get("limit", 0) <= 500


@pytest.mark.asyncio
async def test_get_alert_stats_returns_breakdown(mock_client):
    mock_client.get.return_value = _mock_response(
        {
            "total_alerts": 142,
            "by_severity": {
                "critical": 3,
                "high": 18,
                "medium": 67,
                "low": 54,
            },
            "by_status": {
                "new": 45,
                "in_progress": 22,
                "resolved": 75,
            },
            "top_rules": [
                {"rule": "Brute Force", "count": 34},
                {"rule": "Unusual Login", "count": 21},
            ],
            "top_sources": [
                {"source": "auth-monitor", "count": 55},
            ],
            "trend": [],
        }
    )

    result = json.loads(await get_alert_stats(time_range="7d"))

    assert result["time_range"] == "7d"
    assert result["total_alerts"] == 142
    assert result["by_severity"]["critical"] == 3
    assert result["by_severity"]["high"] == 18
    assert len(result["top_rules"]) == 2
    assert "generated_at" in result


@pytest.mark.asyncio
async def test_search_alerts_output_is_valid_json(mock_client):
    mock_client.get.return_value = _mock_response({"total": 0, "alerts": []})

    raw = await search_alerts()
    parsed = json.loads(raw)

    assert isinstance(parsed, dict)
    assert "total" in parsed
    assert "alerts" in parsed
    assert isinstance(parsed["alerts"], list)
