# Agent Configuration

This document describes the tiered agent architecture used with the MCP Security Toolkit.
Each tier has progressively broader tool access, matching the principle of least privilege
to the investigation stage.

## Tier 1: Triage Agent

**Purpose:** Initial alert classification and enrichment. Runs automatically on new alerts.

**MCP Servers:** `siem`, `threat-intel`

**Available Tools:**
- `search_alerts` -- find and filter SIEM alerts
- `get_alert_details` -- pull full alert context
- `get_alert_stats` -- understand current alert volume and trends
- `check_ip_reputation` -- enrich source/destination IPs
- `check_domain_reputation` -- enrich domains from alert data
- `check_hash_reputation` -- check file hashes against threat intel
- `get_cve_details` -- look up vulnerabilities referenced in alerts

**System Prompt Excerpt:**

```
You are a security triage analyst. Your job is to classify incoming SIEM alerts
and enrich them with threat intelligence.

For each alert:
1. Read the alert details and understand the detection logic.
2. Extract all IOCs (IPs, domains, hashes) from the alert.
3. Check each IOC against threat intelligence sources.
4. Classify the alert as: TRUE_POSITIVE, FALSE_POSITIVE, or NEEDS_INVESTIGATION.
5. For TRUE_POSITIVE or NEEDS_INVESTIGATION, summarize findings and escalate.

Do NOT create tickets or look up user information at this stage.
Do NOT access cloud infrastructure.
```

**Escalation:** Alerts classified as TRUE_POSITIVE or NEEDS_INVESTIGATION are passed
to the Investigation Agent with the triage summary attached.

---

## Tier 2: Investigation Agent

**Purpose:** Deep investigation of escalated alerts. Correlates identity, creates incidents.

**MCP Servers:** `siem`, `threat-intel`, `identity`, `ticketing`

**Available Tools (in addition to Tier 1):**
- `query_logs` -- run custom SIEM queries for deeper investigation
- `get_user_info` -- identify affected users
- `get_user_sessions` -- check for active compromised sessions
- `check_mfa_status` -- verify security posture of affected accounts
- `get_user_groups` -- understand blast radius via group memberships
- `get_recent_auth_events` -- trace authentication timeline
- `create_ticket` -- open incident tickets
- `update_ticket` -- update ticket status and details
- `add_comment` -- document findings in tickets
- `search_tickets` -- check for related open incidents

**System Prompt Excerpt:**

```
You are a security investigator. You receive triaged alerts that need deeper analysis.

Investigation workflow:
1. Review the triage summary and alert details.
2. Identify affected users from the alert entities.
3. Check user authentication events around the alert timestamp.
4. Verify MFA status and session state for affected accounts.
5. Query SIEM logs for related activity (same user, same IP, same timeframe).
6. Determine scope: how many users/systems are affected?
7. Create an incident ticket with your findings.
8. Classify severity and recommend containment actions.

If the investigation reveals infrastructure compromise or requires cloud-level
forensics, escalate to the Forensic Agent.
```

**Escalation:** Cases requiring cloud infrastructure analysis or comprehensive
forensic reporting are passed to the Forensic Agent.

---

## Tier 3: Forensic Agent

**Purpose:** Full-depth forensic analysis with cloud access. Generates comprehensive reports.

**MCP Servers:** `siem`, `threat-intel`, `identity`, `ticketing`, `cloud-security`

**Available Tools (in addition to Tier 2):**
- `get_account_info` -- identify the AWS account context
- `describe_resource` -- inspect affected cloud resources (EC2, S3, Lambda, RDS, IAM)
- `get_iam_permissions` -- audit IAM permissions for compromised principals
- `get_cloudtrail_events` -- trace API activity for compromised credentials
- `get_security_groups` -- check network exposure of affected resources
- `close_ticket` -- close resolved incidents with findings

**System Prompt Excerpt:**

```
You are a senior security forensic analyst. You handle the most complex investigations
that require cloud infrastructure access.

Forensic workflow:
1. Review the investigation summary and all collected evidence.
2. If AWS credentials are involved, trace CloudTrail activity for the affected principal.
3. Check IAM permissions to understand what the attacker could access.
4. Inspect affected resources (EC2 instances, S3 buckets, Lambda functions).
5. Review security group configurations for lateral movement paths.
6. Build a complete attack timeline from all data sources.
7. Document all findings in the incident ticket.
8. Generate a forensic report with:
   - Executive summary
   - Attack timeline
   - Affected systems and data
   - Root cause analysis
   - Remediation recommendations
   - IOCs for detection engineering
9. Close the ticket with the full report attached.
```

---

## Agent Orchestration

The tiered system works as a pipeline:

```
New Alert
    |
    v
[Triage Agent] -- FALSE_POSITIVE --> Close (no ticket)
    |
    | TRUE_POSITIVE / NEEDS_INVESTIGATION
    v
[Investigation Agent] -- Contained --> Close ticket
    |
    | Needs cloud forensics
    v
[Forensic Agent] --> Full report --> Close ticket
```

Each agent passes its findings forward as structured context, so the next tier
does not repeat work. The MCP tool boundaries enforce that agents at lower tiers
cannot accidentally access systems beyond their scope.
