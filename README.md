# CDE Attack Path — AWS Cloud Security Posture & Attack-Path Platform

A full-stack **Cloud Security Posture Management (CSPM)** and **MITRE ATT&CK Attack-Path Analysis** platform for AWS environments. It combines a read-only AWS account scanner, multi-project audit JSON workspaces, an interactive attack-path graph UI, and an authenticated **Model Context Protocol (MCP)** server so security engineers and AI agents can query findings, trace blast radius, and synthesize multi-hop exploit paths.

---

## Table of Contents

- [What It Is About](#what-it-is-about)
- [How It Works](#how-it-works)
- [Architecture & Project Structure](#architecture--project-structure)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [How to Run the Services](#how-to-run-the-services)
- [Using the Web Application](#using-the-web-application)
- [Standalone AWS CLI Audit Usage](#standalone-aws-cli-audit-usage)
- [Connecting AI Agents via MCP](#connecting-ai-agents-via-mcp)
- [REST API Overview](#rest-api-overview)
- [Environment Variables](#environment-variables)
- [Running Tests](#running-tests)
- [Security Design Notes](#security-design-notes)

---

## What It Is About

Traditional cloud scanners emit flat lists of misconfigurations that are difficult to prioritize in isolation. This platform ingests or directly executes AWS security audits and transforms them into actionable attack intelligence:

1. **Direct Read-Only AWS Scanning (`audit/` + `Backend/scanner.py`)**
   Audits IAM, KMS & Secrets Manager, S3, CloudTrail, EC2/EBS/Security Groups, ELBv2, RDS, ACM, VPC/Network, Lambda, and SNS/SQS without making mutating API calls.
2. **MITRE ATT&CK Attack-Path Graph (`Backend/main.py` + `GraphView`)**
   Maps misconfigurations and permission gaps into a 7-stage ATT&CK kill chain, links checks to affected AWS resources, highlights cross-phase pivot resources, and discovers shortest/highest-risk attacker chains.
3. **Multi-Project Workspaces (`Backend/storage.py`)**
   Upload multiple AWS audit JSON reports or store live scan outputs per user, switch between environments cleanly, or preview JSON files locally in the browser.
4. **AI Agent Integration via MCP (`mcp/server.py`)**
   Exposes curated read/write project tools, graph traversal, attack-path synthesis, pivot detection, schema documentation, and investigation prompts over Streamable HTTP.

---

## How It Works

### 1. End-to-End Data Flow

```text
  +--------------------+        (A) Live Scan via UI/API (boto3 read-only)
  |   AWS Account(s)   | ------------------------------------------------+
  +--------------------+                                                 v
                                                                 +---------------+
  +--------------------+        (B) Upload JSON Report           | Backend API   |
  | audit/auidnew.py   | --------------------------------------> | FastAPI :8000 |
  | or custom JSON     |                                         +---------------+
  +--------------------+                                            |         |
                                                                    |         | builds MITRE graph,
                                       saves normalized report.json |         | BFS paths & pivots
                                       into Backend/data/uploads/   v         v
  +--------------------+   HTTP + JWT     +---------------------------------------+
  | React + Cytoscape  | <--------------> |  Per-User SQLite Auth & Project Store |
  | Frontend (SPA)     |                  +---------------------------------------+
  +--------------------+                                     ^
                                                             | HTTP + API Key (csk_...)
                                                             v
                                                  +---------------------+
                                                  | MCP Server :8765    |
                                                  | (FastMCP Streamable)|
                                                  +---------------------+
                                                             ^
                                                             |
                                                  +---------------------+
                                                  | OpenCode / AI Agent |
                                                  +---------------------+
```

### 2. AWS Audit Engine (`audit/`)
- Rules live in `audit/rules/*.py` and register automatically via the `@rule(...)` decorator in `audit/rules/base.py` using `rules.load_rules()`.
- **Global rules** (`scope="global"`, run once per scan):
  - `iam` (`order=10`): Root MFA, password policy, inactive/unused users, MFA enforcement, inline/admin policies, privilege-escalation combos, role trust policies & permission boundaries.
  - `kms` (`order=20`): KMS keys pending deletion, automatic CMK rotation, wildcard/cross-account key policies, Secrets Manager CMK encryption.
  - `s3` (`order=30`): Public Access Block, public ACLs, bucket policy wildcards/cross-account access, VPC endpoint conditions, default encryption, versioning, MFA Delete, access logging, Object Lock, replication.
  - `cloudtrail` (`order=40`): Multi-region trails, log file validation, SSE-KMS encryption, trail logging status, management/data events, lookback check for root API activity and suspicious user creation patterns.
- **Regional rules** (`scope="region"`, run across every selected AWS region):
  - `ec2` (`order=50`): IMDSv1, public IPs, stale stopped-instance roles, detailed monitoring, user-data secrets, unrestricted security groups, unencrypted EBS volumes, externally shared AMIs/snapshots, serial console, unused key pairs/ENIs.
  - `elb` (`order=60`): Internet-facing ELBv2, access logging, deletion protection, cross-zone balancing, HTTP-to-HTTPS redirect, TLS policies, target health counts.
  - `rds` (`order=70`): Publicly accessible DBs, storage encryption, Multi-AZ, backup retention, deletion protection, minor version upgrades, default usernames/ports, unencrypted or public manual snapshots.
  - `acm` (`order=80`): Expired ACM certificates.
  - `network` (`order=90`): VPCs, Flow Logs, Network ACLs, route tables, cross-org VPC peering connections, exposed/cross-account VPC endpoints.
  - `lambda` (`order=100`): Runtime support, admin execution roles, Function URLs, exposed/cross-account resource policies, shared admin roles.
  - `messaging` (`order=110`): SNS topic & SQS queue KMS encryption, public exposure, cross-account policies.
- Access denials from AWS (`AccessDenied`, `UnauthorizedOperation`, etc.) are captured separately under `permission_gaps` rather than silently ignored, surfacing blind spots in your audit IAM policy.

### 3. MITRE ATT&CK Classification & Attack-Path Graph
`Backend/main.py` normalizes every uploaded or scanned report and classifies each finding into seven MITRE ATT&CK phases:

| Order | Phase | MITRE Tactic | Examples Mapped |
|---|---|---|---|
| 1 | `Initial Access` | `TA0001` | Public SGs, internet-facing ELBs, public S3 buckets, public EC2 IPs |
| 2 | `Credential Access` | `TA0006` | IMDSv1, weak IAM password policy, unrotated CMKs, Secrets without CMK |
| 3 | `Privilege Escalation` | `TA0004` | Admin/PowerUser policies, wildcard `Action:*`, missing permission boundaries |
| 4 | `Defense Evasion` | `TA0005` | CloudTrail gaps/disabled logging, S3/ELB logging disabled, permission gaps |
| 5 | `Lateral Movement` | `TA0008` | Exposed VPC endpoints, NACLs, stale EC2 roles, buckets lacking VPCE restriction |
| 6 | `Data Exfiltration` | `TA0010` | Shared AMIs/EBS snapshots, unencrypted EBS/RDS, S3 versioning/replication gaps |
| 7 | `Impact & Persistence` | `TA0040` | Missing termination/deletion protection, outdated Lambda runtimes |

The graph builder constructs nodes (`attacker`, `acct`, `domain`, `check`, `finding`) and directed edges:
- `root` (`attacker -> Initial Access`), `acctDomain` (`acct -> domain`)
- `dc` (`domain -> check`), `cf` (`check -> finding`)
- `attackPath` along `MAIN_CHAIN` (`Initial Access -> Credential Access -> Privilege Escalation -> Defense Evasion -> Lateral Movement -> Data Exfiltration -> Impact & Persistence`)
- `crossPath` shortcuts (`Initial Access -> Privilege Escalation`, `Credential Access -> Defense Evasion`, `Privilege Escalation -> Data Exfiltration`)

Endpoints such as `/api/graph/paths`, `/api/graph/build-paths`, and `/api/graph/pivots` run BFS shortest-path search, score synthesized exploit chains by severity weight + shared pivot resources, and identify resources appearing across multiple attack phases.

### 4. Multi-Project Storage & Authentication
- Auth state lives in SQLite (`Backend/data/cspm.db`, WAL mode, foreign keys enabled) managed by `Backend/db.py` and `Backend/auth.py`:
  - Passwords hashed with **PBKDF2-HMAC-SHA256** (600,000 default rounds).
  - Web UI sessions use short-lived **HS256 JWT** access/refresh tokens.
  - MCP clients authenticate with long-lived **`csk_...` API keys** (stored as SHA-256 hashes, revocable at any time).
- Reports live per user under `Backend/data/uploads/<user_id>/`:
  - `active.json` tracks the selected `project_id`.
  - `projects/<project_id>/report.json` stores the normalized CSPM JSON report.
  - `projects/<project_id>/meta.json` stores name, regions, timestamp, SHA-256, byte count, and severity totals.

---

## Architecture & Project Structure

```text
Cloud/
├── audit/
│   ├── auidnew.py                  # Standalone CLI AWS read-only audit script
│   ├── examples/example_rule.py    # Template demonstrating @rule contract
│   └── rules/                      # Auto-discovered AWS audit rule modules
│       ├── __init__.py             # pkgutil loader (load_rules)
│       ├── base.py                 # Finding, safe_call, paginator, @rule registry
│       ├── acm.py
│       ├── cloudtrail.py
│       ├── ec2.py
│       ├── elb.py
│       ├── iam.py
│       ├── kms.py
│       ├── lambda.py
│       ├── messaging.py
│       ├── network.py
│       ├── rds.py
│       └── s3.py
├── Backend/
│   ├── auth.py                     # PBKDF2 password hashing, JWT, API keys
│   ├── db.py                       # SQLite WAL database (users, refresh_tokens, api_keys)
│   ├── main.py                     # FastAPI app, graph engine, scanner & report APIs, SPA serving
│   ├── scanner.py                  # Background AWS scan manager wrapping audit/rules
│   ├── storage.py                  # Per-user multi-project storage & report normalization
│   └── tests/
│       ├── test_projects_and_api.py
│       └── test_scanner.py
├── frontend/
│   ├── app/                        # React 19 + TypeScript + Vite + Tailwind v4 + Cytoscape source
│   │   ├── package.json
│   │   └── src/
│   │       ├── App.tsx
│   │       ├── types.ts
│   │       ├── lib/                # API client, query engine, client-side parser, constants
│   │       └── components/         # TopBar, OverviewView, GraphView, FindingsView,
│   │                               # ProjectsView, ScanView, SettingsView, AccountView, ...
│   └── dist/                       # Production SPA bundle served by FastAPI
├── mcp/
│   └── server.py                   # FastMCP Streamable HTTP server for AI agents
├── opencode.json                   # Example OpenCode MCP client configuration
├── requirements.txt                # Python dependencies
└── start_services.py               # Process manager for Backend (:8000) & MCP (:8765)
```

---

## Prerequisites

- **Python** 3.11+ (tested with Python 3.14 in venv)
- **Node.js & npm** (only needed if modifying and rebuilding `frontend/app`)
- **AWS Credentials** (optional, required only when running live AWS scans via the `AWS Scan` UI or `audit/auidnew.py`) with read-only permissions such as AWS managed `ReadOnlyAccess` / `SecurityAudit`.

---

## Installation

### 1. Python Environment

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

> **Note for `start_services.py`:** `start_services.py` looks for `mcp/venv/bin/python` first and automatically falls back to the currently active Python interpreter (`sys.executable`). Running `python start_services.py ...` from your activated virtual environment uses that venv directly.

### 2. Frontend Build (Optional — pre-built bundle lives in `frontend/dist/`)

If you edit files under `frontend/app/`:

```bash
cd frontend/app
npm install
npm run build
cd ../..
```

This outputs the production bundle to `frontend/dist/`, which FastAPI serves automatically at `http://0.0.0.0:8000/`.

---

## How to Run the Services

### Recommended: Unified Service Orchestrator (`start_services.py`)

From the repository root (using your Python virtual environment):

```bash
# Start both Backend (:8000) and MCP Server (:8765)
python start_services.py start

# Check live health and PIDs
python start_services.py status

# Restart both services
python start_services.py restart

# Stop both services
python start_services.py stop
```

Service logs and PID files are written to `/tmp/opencode/`:
- Backend log: `/tmp/opencode/backend.log` (`http://0.0.0.0:8000`, Swagger docs at `/docs`)
- MCP server log: `/tmp/opencode/mcp.log` (`http://0.0.0.0:8765/mcp`)

### Running Services Manually (Development Mode)

Run each component in its own terminal if you want hot-reload or custom ports:

```bash
# Terminal 1 — FastAPI Backend
cd Backend
uvicorn main:app --host 0.0.0.0 --port 8000 --reload

# Terminal 2 — MCP Server
cd mcp
python server.py --host 0.0.0.0 --port 8765 --api-url http://127.0.0.1:8000

# Terminal 3 — Frontend Vite Dev Server (proxies /api -> Backend)
cd frontend/app
npm run dev
```

---

## Using the Web Application

1. Open `http://127.0.0.1:8000/` in your browser.
2. **Register / Sign In** to create your isolated user workspace.
3. Choose one of two ways to populate a project:
   - **Scan an AWS Account Live (`AWS Scan` tab):**
     - Pick an authentication mode:
       - **AWS Profile** (discovers profile names & regions from `~/.aws/config` and `~/.aws/credentials`, never reading secrets to the frontend).
       - **Access Keys** (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN` — held strictly in server RAM during execution and never saved to disk, DB, or reports).
       - **IAM Role / Env** (server boto3 credential chain).
     - Optionally expand **Cross-Account STS AssumeRole** (`Role ARN` + `External ID`).
     - Click **Test STS Identity** to verify connectivity via `sts:GetCallerIdentity`.
     - Choose primary + additional regions, CloudTrail lookback (`1–90` days), trusted org account IDs, and rule modules, then click **Start AWS Security Scan**.
     - Watch real-time progress and logs; when complete, the report is stored under `Backend/data/uploads/<user_id>/projects/<project_id>/report.json` and can be opened immediately in **Attack Graph** or **Overview**.
   - **Upload Existing JSON (`Upload JSON` button or `Projects` tab):**
     - Drag & drop or upload any audit JSON file (`auidnew.py` output or compatible wrapped report schemas).
     - Switch between multiple server projects anytime from the top project switcher, rename/download/delete projects, or inspect JSON locally in browser-only mode.
4. **Investigate Posture & Attack Paths:**
   - **Overview:** Severity KPIs, top critical/high checks, MITRE phase breakdown, and scanned resource counts.
   - **Attack Graph:** Interactive Cytoscape graph with domain filters, severity filters, `fcose` / hierarchical layouts, path highlighting, and node inspector with remediation details.
   - **Findings:** Searchable and filterable table supporting structured queries (`sev:CRITICAL`, `dom:Initial Access`, `svc:IAM`, `res:...`, `gap:true`).

---

## Standalone AWS CLI Audit Usage

You can also run the scanner directly from the terminal without starting the web server:

```bash
python audit/auidnew.py \
  --profile my-readonly-profile \
  --region us-east-1 \
  --regions us-west-2 eu-west-1 \
  --lookback 30 \
  --org-accounts 111122223333 444455556666 \
  --output cde_report.json
```

Then upload `cde_report.json` through the web UI or via the API / MCP `upload_report` tool.

To add a custom check, copy `audit/examples/example_rule.py` into `audit/rules/` and decorate your function with `@rule(...)`. It will be auto-discovered on the next run.

---

## Connecting AI Agents via MCP

The MCP server (`http://127.0.0.1:8765/mcp`) exposes read-only and project-management tools over Streamable HTTP and requires an API key (`csk_...`) scoped to your user account.

### 1. Create an API Key
In the web UI, open the user menu -> **MCP API Keys** -> generate a key (or `POST /api/keys` with your JWT).

### 2. Configure Your MCP Client (Example: `opencode.json`)

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "cspm": {
      "type": "remote",
      "url": "http://127.0.0.1:8765/mcp",
      "enabled": true,
      "headers": {
        "Authorization": "Bearer csk_your_api_key_here"
      }
    }
  }
}
```

(`X-API-Key: csk_your_api_key_here` is also supported.)

### 3. Exposed MCP Capabilities

- **Account & Projects:** `whoami`, `list_projects`, `select_project`, `rename_project`, `get_dataset_info`, `upload_report`, `delete_project`, `delete_report`
- **Posture & Remediation:** `report_overview`, `list_checks`, `remediation_plan`
- **Findings & Resources:** `list_findings`, `query_findings`, `get_check_findings`, `list_resources`, `get_resource`
- **Attack Graph & Path Synthesis:** `graph_build_attack_paths`, `graph_resource_pivots`, `graph_stats`, `graph_list_nodes`, `graph_get_node`, `graph_list_edges`, `graph_neighbors`, `graph_search`, `graph_query`, `graph_attack_paths`
- **Resource & Prompts:**
  - Resource: `cspm://schema/graph` (MITRE phases, edge kinds, severity levels, query syntax)
  - Prompts: `build_attack_path_report`, `investigate_resource_blast_radius`

---

## REST API Overview

Interactive OpenAPI documentation is available at `http://127.0.0.1:8000/docs` when running. Main endpoint groups:

- **Health & Auth:** `/api/health`, `/api/auth/{register,login,refresh,logout,me}`, `/api/keys`, `/api/keys/{key_id}`
- **Projects & Datasets:** `/api/projects`, `/api/projects/{project_id}/{select,download}`, `/api/dataset`
- **Findings & Resources:** `/api/meta`, `/api/checks`, `/api/checks/list`, `/api/findings`, `/api/query`, `/api/resources`, `/api/resource`
- **Attack Graph:** `/api/graph/{stats,nodes,node,edges,neighbors,search,query,paths,pivots,build-paths}`
- **AWS Scanner:** `/api/scanner/info`, `/api/scanner/test-credentials`, `/api/scanner/jobs`, `/api/scanner/jobs/{job_id}`, `/api/scanner/jobs/{job_id}/cancel`

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `CSPM_DATA_DIR` | `Backend/data` | Directory holding `cspm.db`, `.jwt_secret`, and `uploads/` |
| `CSPM_JWT_SECRET` | Auto-generated (`.jwt_secret`) | HS256 signing secret (minimum 32 bytes if set) |
| `CSPM_ACCESS_TTL` | `3600` | JWT access token lifetime in seconds |
| `CSPM_REFRESH_TTL` | `604800` | JWT refresh token lifetime in seconds |
| `CSPM_PBKDF2_ROUNDS` | `600000` | PBKDF2-HMAC-SHA256 work factor for password hashing |
| `CSPM_API_URL` | `http://127.0.0.1:8000` | Backend base URL used by `mcp/server.py` |
| `CSPM_MCP_HOST` | `0.0.0.0` | Listen host for MCP server |
| `CSPM_MCP_PORT` | `8765` | Listen port for MCP server |
| `CSPM_MCP_PATH` | `/mcp` | Streamable HTTP mount path for MCP server |
| `CSPM_MCP_TIMEOUT` | `30` | HTTP client timeout (seconds) from MCP server to Backend API |

---

## Running Tests

Backend integration and scanner tests run against isolated `tmp_path` directories and mocked `boto3` sessions so local `Backend/data/` state is untouched:

```bash
pytest Backend/tests -v
```

---

## Security Design Notes

- **Read-only AWS auditing:** Scanner rules perform read-only `describe_*` / `list_*` / `get_*` AWS API calls.
- **No persisted AWS secrets:** Ephemeral `aws_access_key_id`, `aws_secret_access_key`, and `aws_session_token` supplied to `/api/scanner/jobs` or `/api/scanner/test-credentials` remain in RAM only during the call/job and are stripped before saving `report.json` or returning job status.
- **Per-user tenant isolation:** Projects, uploaded reports, API keys, and active scan jobs are strictly scoped to the authenticated `user_id`.
- **File permissions:** SQLite DB sidecars and `.jwt_secret` are locked down with `0600` permissions; per-user upload directories use `0700`.
- **Keep secrets out of git:** Do not commit `Backend/data/` or real credentials/API keys in client config files such as `opencode.json`.
