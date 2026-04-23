"""MCP server for threat intelligence lookups.

Connects to threat intelligence APIs (VirusTotal, AbuseIPDB-style) to check
reputation of IPs, domains, and file hashes, and to look up CVE details.

Environment variables:
    VT_API_KEY: VirusTotal API key
    ABUSEIPDB_API_KEY: AbuseIPDB API key
    NVD_API_KEY: NVD (National Vulnerability Database) API key (optional, increases rate limit)
"""

from __future__ import annotations

import json
import os

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("threat-intel")

VT_API_KEY = os.environ.get("VT_API_KEY", "")
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")


def _vt_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url="https://www.virustotal.com/api/v3",
        headers={"x-apikey": VT_API_KEY},
        timeout=30.0,
    )


def _abuseipdb_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url="https://api.abuseipdb.com/api/v2",
        headers={
            "Key": ABUSEIPDB_API_KEY,
            "Accept": "application/json",
        },
        timeout=30.0,
    )


def _nvd_client() -> httpx.AsyncClient:
    headers = {"Accept": "application/json"}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY
    return httpx.AsyncClient(
        base_url="https://services.nvd.nist.gov/rest/json",
        headers=headers,
        timeout=30.0,
    )


@mcp.tool()
async def check_ip_reputation(ip_address: str) -> str:
    """Check the reputation of an IP address across threat intelligence sources.

    Queries both VirusTotal and AbuseIPDB for comprehensive IP analysis.

    Args:
        ip_address: The IPv4 or IPv6 address to check.

    Returns:
        JSON string with reputation data including malicious detection count,
        abuse confidence score, associated hostnames, and recent reports.
    """
    result: dict = {"ip": ip_address, "sources": {}}

    if VT_API_KEY:
        async with _vt_client() as client:
            try:
                response = await client.get(f"/ip_addresses/{ip_address}")
                response.raise_for_status()
                vt = response.json().get("data", {}).get("attributes", {})
                stats = vt.get("last_analysis_stats", {})
                result["sources"]["virustotal"] = {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "as_owner": vt.get("as_owner"),
                    "asn": vt.get("asn"),
                    "country": vt.get("country"),
                    "reputation": vt.get("reputation"),
                    "last_analysis_date": vt.get("last_analysis_date"),
                }
            except httpx.HTTPStatusError as e:
                result["sources"]["virustotal"] = {"error": str(e)}

    if ABUSEIPDB_API_KEY:
        async with _abuseipdb_client() as client:
            try:
                response = await client.get(
                    "/check",
                    params={
                        "ipAddress": ip_address,
                        "maxAgeInDays": 90,
                        "verbose": "",
                    },
                )
                response.raise_for_status()
                abuse = response.json().get("data", {})
                result["sources"]["abuseipdb"] = {
                    "abuse_confidence_score": abuse.get("abuseConfidenceScore"),
                    "total_reports": abuse.get("totalReports"),
                    "is_public": abuse.get("isPublic"),
                    "is_tor": abuse.get("isTor"),
                    "isp": abuse.get("isp"),
                    "domain": abuse.get("domain"),
                    "country_code": abuse.get("countryCode"),
                    "last_reported_at": abuse.get("lastReportedAt"),
                    "usage_type": abuse.get("usageType"),
                }
            except httpx.HTTPStatusError as e:
                result["sources"]["abuseipdb"] = {"error": str(e)}

    vt_data = result["sources"].get("virustotal", {})
    abuse_data = result["sources"].get("abuseipdb", {})
    malicious_count = vt_data.get("malicious", 0) if isinstance(vt_data.get("malicious"), int) else 0
    abuse_score = abuse_data.get("abuse_confidence_score", 0) if isinstance(abuse_data.get("abuse_confidence_score"), int) else 0

    if malicious_count >= 5 or abuse_score >= 80:
        result["verdict"] = "malicious"
    elif malicious_count >= 1 or abuse_score >= 25:
        result["verdict"] = "suspicious"
    else:
        result["verdict"] = "clean"

    return json.dumps(result, indent=2)


@mcp.tool()
async def check_domain_reputation(domain: str) -> str:
    """Check the reputation of a domain using VirusTotal.

    Args:
        domain: The domain name to check (e.g., example.com).

    Returns:
        JSON string with domain analysis including malicious detection count,
        categories, WHOIS data, DNS records, and reputation score.
    """
    async with _vt_client() as client:
        response = await client.get(f"/domains/{domain}")
        response.raise_for_status()
        attrs = response.json().get("data", {}).get("attributes", {})

    stats = attrs.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)

    if malicious >= 5:
        verdict = "malicious"
    elif malicious >= 1:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return json.dumps(
        {
            "domain": domain,
            "verdict": verdict,
            "analysis_stats": {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            },
            "reputation": attrs.get("reputation"),
            "categories": attrs.get("categories", {}),
            "creation_date": attrs.get("creation_date"),
            "registrar": attrs.get("registrar"),
            "last_dns_records": [
                {
                    "type": r.get("type"),
                    "value": r.get("value"),
                    "ttl": r.get("ttl"),
                }
                for r in attrs.get("last_dns_records", [])[:10]
            ],
            "last_analysis_date": attrs.get("last_analysis_date"),
            "tags": attrs.get("tags", []),
        },
        indent=2,
    )


@mcp.tool()
async def check_hash_reputation(file_hash: str) -> str:
    """Check the reputation of a file hash using VirusTotal.

    Args:
        file_hash: MD5, SHA-1, or SHA-256 hash of the file.

    Returns:
        JSON string with file analysis including detection ratio,
        file metadata, engine results, and threat classification.
    """
    async with _vt_client() as client:
        response = await client.get(f"/files/{file_hash}")
        response.raise_for_status()
        attrs = response.json().get("data", {}).get("attributes", {})

    stats = attrs.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    total = sum(stats.values()) if stats else 0

    if malicious >= 5:
        verdict = "malicious"
    elif malicious >= 1:
        verdict = "suspicious"
    else:
        verdict = "clean"

    top_detections = {}
    for engine, result in list(attrs.get("last_analysis_results", {}).items())[:20]:
        if result.get("category") == "malicious":
            top_detections[engine] = result.get("result")

    return json.dumps(
        {
            "hash": file_hash,
            "verdict": verdict,
            "detection_ratio": f"{malicious}/{total}",
            "analysis_stats": {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            },
            "file_info": {
                "sha256": attrs.get("sha256"),
                "sha1": attrs.get("sha1"),
                "md5": attrs.get("md5"),
                "size": attrs.get("size"),
                "type_description": attrs.get("type_description"),
                "meaningful_name": attrs.get("meaningful_name"),
            },
            "threat_classification": attrs.get("popular_threat_classification", {}),
            "tags": attrs.get("tags", []),
            "first_submission_date": attrs.get("first_submission_date"),
            "last_analysis_date": attrs.get("last_analysis_date"),
            "top_detections": top_detections,
        },
        indent=2,
    )


@mcp.tool()
async def get_cve_details(cve_id: str) -> str:
    """Get details for a CVE from the National Vulnerability Database.

    Args:
        cve_id: The CVE identifier (e.g., CVE-2024-12345).

    Returns:
        JSON string with CVE details including description, CVSS scores,
        affected products, references, and published/modified dates.
    """
    async with _nvd_client() as client:
        response = await client.get(
            "/cves/2.0",
            params={"cveId": cve_id.upper()},
        )
        response.raise_for_status()
        data = response.json()

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return json.dumps({"cve_id": cve_id, "error": "CVE not found"}, indent=2)

    cve = vulns[0].get("cve", {})

    descriptions = cve.get("descriptions", [])
    en_desc = next(
        (d["value"] for d in descriptions if d.get("lang") == "en"),
        descriptions[0]["value"] if descriptions else "",
    )

    metrics = cve.get("metrics", {})
    cvss_v31 = None
    cvss_v2 = None

    if "cvssMetricV31" in metrics:
        m = metrics["cvssMetricV31"][0]["cvssData"]
        cvss_v31 = {
            "version": "3.1",
            "score": m.get("baseScore"),
            "severity": m.get("baseSeverity"),
            "vector": m.get("vectorString"),
            "attack_vector": m.get("attackVector"),
            "attack_complexity": m.get("attackComplexity"),
            "privileges_required": m.get("privilegesRequired"),
            "user_interaction": m.get("userInteraction"),
        }
    if "cvssMetricV2" in metrics:
        m = metrics["cvssMetricV2"][0]["cvssData"]
        cvss_v2 = {
            "version": "2.0",
            "score": m.get("baseScore"),
            "vector": m.get("vectorString"),
        }

    references = [
        {"url": r.get("url"), "source": r.get("source"), "tags": r.get("tags", [])}
        for r in cve.get("references", [])[:15]
    ]

    weaknesses = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("lang") == "en":
                weaknesses.append(d["value"])

    return json.dumps(
        {
            "cve_id": cve.get("id"),
            "description": en_desc,
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "status": cve.get("vulnStatus"),
            "cvss_v31": cvss_v31,
            "cvss_v2": cvss_v2,
            "weaknesses": weaknesses,
            "references": references,
        },
        indent=2,
    )


if __name__ == "__main__":
    mcp.run()
