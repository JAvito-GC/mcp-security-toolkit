# MCP Security Toolkit

Model Context Protocol servers for security operations -- connect Claude (or any MCP client) to your security stack.

Built from real-world experience running an autonomous SOC that integrates 6+ security platforms through MCP, achieving 9x faster alert triage and 78% automation coverage.

## Included Servers

| Server | Path | Description |
|--------|------|-------------|
| **SIEM** | `servers/siem/` | Search alerts, query logs, get statistics from your SIEM platform |
| **Identity** | `servers/identity/` | Look up users, sessions, MFA status, and authentication events (Okta-style) |
| **Ticketing** | `servers/ticketing/` | Create and manage security incident tickets (Jira-style) |
| **Threat Intel** | `servers/threat_intel/` | Check IP/domain/hash reputation, look up CVEs (VirusTotal, AbuseIPDB) |
| **Cloud** | `servers/cloud/` | Query AWS resources, IAM permissions, CloudTrail events, security groups |

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure environment variables

Copy the example config and fill in your API credentials:

```bash
cp config/mcp.json.example config/mcp.json
```

Each server requires its own set of environment variables. See individual server files for details.

### 3. Register servers in your MCP client

Add the servers to your Claude Code or Claude Desktop configuration:

```json
{
  "mcpServers": {
    "siem": {
      "command": "python",
      "args": ["servers/siem/server.py"],
      "env": {
        "SIEM_API_URL": "https://your-siem.example.com/api",
        "SIEM_API_KEY": "your-api-key"
      }
    },
    "identity": {
      "command": "python",
      "args": ["servers/identity/server.py"],
      "env": {
        "IDENTITY_API_URL": "https://your-org.okta.com",
        "IDENTITY_API_KEY": "your-api-token"
      }
    }
  }
}
```

See `config/mcp.json.example` for the full configuration with all 5 servers.

### 4. Run a single server (standalone)

```bash
SIEM_API_URL=https://your-siem.example.com/api \
SIEM_API_KEY=your-key \
python servers/siem/server.py
```

## Architecture

```
                    +-------------------+
                    |   MCP Client      |
                    |  (Claude Code /   |
                    |   Claude Desktop) |
                    +--------+----------+
                             |
              +--------------+--------------+
              |              |              |
     +--------v--+  +--------v--+  +--------v--+
     |  Triage   |  | Investigate|  | Forensic  |
     |  Agent    |  |   Agent    |  |   Agent   |
     +--------+--+  +--------+--+  +--------+--+
              |              |              |
    +---------+--------------+--------------+----------+
    |                   MCP Layer                       |
    |  +------+ +--------+ +-------+ +------+ +-----+  |
    |  | SIEM | |Identity| |Ticket | |Threat| |Cloud|  |
    |  |Server| | Server | |Server | |Intel | |Sec. |  |
    |  +--+---+ +---+----+ +--+----+ +--+---+ +--+--+  |
    +-----|---------|---------|---------|---------|------+
          |         |         |         |         |
    +-----v-+ +----v----+ +--v---+ +---v----+ +--v--+
    | Splunk | |  Okta   | | Jira | |  VT /  | | AWS |
    | Elastic| | Entra   | |      | |AbuseIP | |     |
    +--------+ +---------+ +------+ +--------+ +-----+
```

### Agent Tiers

The toolkit supports a tiered agent architecture where each tier has progressively broader tool access:

- **Triage Agent** -- SIEM alerts + Threat Intel lookups. Handles initial alert classification.
- **Investigation Agent** -- Adds Identity + Ticketing. Correlates user activity and creates incidents.
- **Forensic Agent** -- Full access including Cloud. Deep-dive analysis and comprehensive reporting.

See `config/agents.md` for detailed agent configuration and system prompt examples.

### Design Principles

- **Minimal permissions**: Each MCP server connects to exactly one platform with the least privilege needed.
- **Independent auditing**: Every server logs its own tool invocations for compliance and debugging.
- **Stateless tools**: Each tool call is independent. State lives in the AI conversation, not the server.
- **Structured output**: Tools return JSON-serializable data that agents can reason about.

## Blog Post

For the full story on building an autonomous SOC with MCP:

- [Building an Autonomous SOC with MCP and Claude](https://javiermorales.tech/blog/autonomous-soc-mcp/)

## Author

**Javier Morales** -- Staff Security Engineer

- Web: [javiermorales.tech](https://javiermorales.tech)
- GitHub: [@JAvito-GC](https://github.com/JAvito-GC)
- LinkedIn: [linkedin.com/in/javimoralesgc](https://linkedin.com/in/javimoralesgc)

## License

MIT License. See [LICENSE](LICENSE) for details.
