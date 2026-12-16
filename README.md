# Port Guardian

Serverless IP whitelist manager for EC2 management ports across multi-account, multi-region AWS environments.

Port Guardian provides a web UI where authenticated users can view their current IP and whitelist status, and update AWS Managed Prefix Lists across all target regions with one click. Security Groups reference these Prefix Lists, so a single update propagates everywhere instantly.

## Features

- **Web UI** — Login, view IP & whitelist status, one-click update, entries management; installable as a PWA (desktop and mobile home screen)
- **IP info** — Shows ISP, CIDR block, range and country via RDAP, plus how many addresses the block grants
- **Whitelist entries** — View, add, edit, pin and delete prefix list entries directly from the UI; blocks of a /16 or wider are highlighted
- **Multi-account** — Primary account (direct) + secondary account (STS AssumeRole) + an optional AWS China account, reached without access keys through IAM outbound identity federation
- **Multi-region** — One primary list (primary account, Lambda's region) is the source of truth; each write lands there first and every other list is then made identical to it, so a failed write can't leave the lists diverged
- **Drift detection** — The UI flags lists that differ from the primary and entries missing from some lists, and previews a sync before applying it
- **RDAP prefix lookup** — Whitelists the ISP allocation block that contains the IP, clamped to `max_prefix_len` (default /16), instead of a /32, reducing churn. Clients inside AWS's published ranges get a /32: their address is static, and the space around it belongs to other tenants
- **CIDR containment** — Checks if IP falls within any existing prefix, not just exact match
- **FIFO eviction** — Auto-removes oldest entry when prefix list is full; pinned entries (see below) are never evicted
- **Pinned entries** — Mark an entry with the pin icon in the UI to exempt it from expiry and FIFO eviction (stored as a `[PIN]` marker in its description); adding a new IP fails with a clear error if the list is full and every entry is pinned
- **Entry lifetime** — Each entry can expire after 1, 7, 30, 90 or 180 days, or never, chosen when adding; editing sets an exact expiry date. A daily job removes expired entries everywhere. Entries that never expire are retired by FIFO or kept with a pin
- **Manual entries** — Add any public CIDR with a description, and edit an entry's description or expiry from the UI. Entries added outside Port Guardian (console, CLI) are tagged `external`
- **Tag-driven SG sync** — A `port-guardian=<ports>` tag on a Security Group is the single source of truth for which ports it opens. The UI's **Security Groups** dialog lists every SG that uses the whitelist — untagged ones included, since an exit sync would remove their rules — and previews changes before applying; removing the tag and confirming the exit unmanages the SG
- **Cognito auth** — API endpoints protected by Cognito User Pool authorizer; sign-in supports TOTP MFA. Any signed-in user can view; only members of `cognito.admin_group` can make changes

## Architecture

```
Browser → API Gateway + Cognito → Lambda ─┐
                                          ├→ primary Prefix List → replica Prefix Lists (multi-accounts × multi-regions)
EventBridge (daily) → sweep Lambda ───────┘                ↓
                                                  Security Groups (referencing the lists)
```

| Component | Technology |
|-----------|-----------|
| Backend | AWS Lambda (Python 3.13, arm64; API 1024MB, scheduled functions 256MB) via Chalice ≥ 1.34 |
| API | API Gateway with Cognito authorizer |
| Auth | Cognito User Pool (USER_PASSWORD_AUTH, optional TOTP MFA) |
| Network | AWS Managed Prefix Lists → Security Groups |
| Cross-account | STS AssumeRole with credential caching; China partition via `GetWebIdentityToken` → China STS `AssumeRoleWithWebIdentity` |
| Expiry | EventBridge schedule (00:05 UTC+8) → `sweep_expired` Lambda |

## Project Structure

```
├── config.yaml.example    # Configuration template (copy to config.yaml)
├── pyproject.toml          # Python dependencies and version
├── CHANGELOG.md            # Release notes
├── setup.py                # Deployment & SG sync script
├── tests/                  # pytest suite with in-memory fakes; no AWS or network access
└── app/
    ├── app.py              # Routes, primary-list write-through, admin gate, daily expiry sweep
    ├── chalicelib/
    │   ├── prefix_list_service.py  # EC2 clients, RDAP lookup, entry format and lifetime, list writes and sync
    │   ├── sg_sync_service.py      # Tag-driven SG reconcile, shared by the Lambda and setup.py
    │   ├── index.html              # Single-page web UI
    │   └── pwa/                    # Manifest, service worker and icons
    └── .chalice/
        ├── config.json.example     # Chalice config template (auto-generated on deploy)
        └── policy-prod.json        # IAM policy
```

> `config.yaml` is the single source of truth. `config.json` is auto-generated by `setup.py` on every deploy — do not edit it manually. The Lambda has no built-in defaults for account IDs or Cognito settings: a missing value fails the deploy.

## Setup

### Prerequisites

- Python 3.13+
- AWS CLI configured
- Cognito User Pool with an app client: no client secret, USER_PASSWORD_AUTH enabled. Users with TOTP MFA are prompted for a code; other challenges (SMS/email MFA, forced password change) are not handled by the UI
- A Cognito group for the people allowed to make changes (`cognito.admin_group`)
- A local AWS profile named `lab` for the secondary account: `setup.py` uses it for the cross-account IAM role, which every deploy checks

### Configuration

```bash
cp config.yaml.example config.yaml
# Edit config.yaml with your account IDs, regions, Cognito settings
```

Besides accounts, regions and Cognito (including `cognito.admin_group`, the group allowed to make changes), `config.yaml.example` documents `max_entries` (FIFO eviction threshold), `max_prefix_len` (widest block one IP may whitelist) and `lambda.log_retention_days` (CloudWatch retention, applied to every function on deploy).

`app/.chalice/config.json` will be auto-generated from `config.yaml` on first deploy. If you need to change Chalice-specific settings (memory, architecture), edit `config.json.example` and delete `config.json` to regenerate.

### Deploy

All commands read `config.yaml` as the single source of truth, auto-sync to Chalice config, and deploy before any additional steps.

```bash
# Install dependencies
uv sync

# Deploy only (syncs config.yaml → Lambda env vars)
uv run setup.py

# Full init: deploy + IAM role + prefix lists + SG rule sync
uv run setup.py --init

# Deploy + sync SG ingress rules (run after adding/changing a port-guardian tag)
uv run setup.py --sync-sg

# Use a named AWS profile for the primary account (defaults to default credentials)
uv run setup.py --sync-sg --profile myprofile
```

| Flag | What it does |
|------|-------------|
| (none) | Sync config + deploy Chalice app, set log retention on every function, make the secondary account's role trust every Lambda role |
| `--init` | + create IAM role, prefix lists, sync SG rules |
| `--sync-sg` | + reconcile SG ingress rules to each SG's `port-guardian` tag |
| `--profile NAME` | AWS profile for the primary account (default: default credentials) |

Manage which ports a Security Group opens by setting its `port-guardian` tag value, e.g. `port-guardian=22,8443`. Running `--sync-sg` reconciles that SG's ingress rules to the tag; removing the tag revokes the rules on the next sync.

### Tests

```bash
uv sync --group dev
uv run pytest
```

### Custom Domain (Optional)

To use a custom domain instead of the default API Gateway URL:

1. Create a custom domain in API Gateway
2. Map the `/api` stage to `/` (base path)
3. The frontend uses relative paths, so it works on any domain automatically

## API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/` | No | HTML web UI |
| GET | `/manifest.webmanifest`, `/sw.js`, `/icon*.{svg,png}`, `/apple-touch-icon.png` | No | PWA assets |
| GET | `/ip` | No | Returns `{"ip": "x.x.x.x"}` |
| GET | `/ipinfo` | Yes | IP details: org, CIDR, range, country (via RDAP) |
| GET | `/status` | Yes | IP status across all regions, entries from every list, and drift against the primary list |
| POST | `/update` | Admin | Add the caller's IP to the primary list (`{"lifetime_days": 0}`), then sync the others |
| POST | `/entries` | Admin | Add any public CIDR: `{"cidr", "label", "lifetime_days", "pinned"}` |
| DELETE | `/entries` | Admin | Remove a CIDR from the primary list, then sync the others |
| PATCH | `/entries` | Admin | `{"cidr", "pinned"}` pins or unpins; `{"cidr", "label"?, "expires"?}` edits the description or sets the last valid day (`YYYY-MM-DD`, or `null` for never) |
| POST | `/sync-entries` | Admin* | Make every list match the primary; `{"dry_run": true}` for a preview (*dry run open to any user) |
| GET | `/sgs` | Yes | Every Security Group that uses the whitelist, per account/region, tagged or not |
| POST | `/sync-sg` | Admin* | Reconcile SG ingress to each SG's `port-guardian` tag; `{"dry_run": true}` for a preview (*dry run open to any user), `{"allow_exit": true}` to also revoke rules on untagged SGs |

"Yes" means any signed-in user; "Admin" means a member of `cognito.admin_group`.

## Security

- All endpoints except the page, `/ip` and the PWA assets require Cognito authentication; changes additionally require the admin group
- Lambda IAM role follows least-privilege: `ec2:Describe*`/`ec2:Modify*` scoped to `ManagedBy=port-guardian`-tagged prefix lists; `AuthorizeSecurityGroupIngress` requires the `port-guardian` tag, `RevokeSecurityGroupIngress` does not (needed for the SG-sync exit path — see `.dev/AGENTS.md`)
- Cross-account access via scoped AssumeRole; each Lambda function has its own role, and the secondary account's role trusts exactly those
- Management ports only open to prefix list IPs — no 0.0.0.0/0 rules
- boto3 clients configured with short timeouts and no retries to fail fast
- `/status` logs the caller's IP; the log group's retention comes from `lambda.log_retention_days`
- The service worker caches only the app shell; API responses are never cached
