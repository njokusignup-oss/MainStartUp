# CredentialGuard Admin Dashboard — Specification

Status: v1 spec. Backend contract: [`api/openapi.yaml`](api/openapi.yaml), payload schema: [`api/event.schema.json`](api/event.schema.json), storage: [`db/schema.sql`](db/schema.sql). A runnable reference ingest/read server is in [`server/ingest-server.js`](server/ingest-server.js).

## 1. Goals

1. Let IT deploy and tune CredentialGuard without touching each device (policy → Google Admin Console / Intune / Jamf).
2. Give the SOC a real-time queue of credential-phishing incidents, with the **corporate password reuse** signal treated as the highest-priority alert. It's the strongest indicator that a user is under active attack.
3. Prove the privacy guarantees to employees, works councils and auditors: **the backend never receives passwords, hashes or fingerprints**. Only the URL (origin + path), reason codes and the user's decision.

Non-goals: browsing history collection, keystroke analytics, content inspection.

## 2. Personas & roles

| Role | Who | Can |
|---|---|---|
| `admin` | IT / security engineering | Everything: edit policy, rotate ingest keys, manage alert routes, export, manage users |
| `analyst` | SOC | View & triage incidents, add notes, mark domains malicious/benign, export incidents |
| `viewer` | IT leadership, auditors | Read-only dashboards and the privacy page |

Auth: OIDC SSO against the org's IdP (Okta / Entra ID / Google Workspace), short-lived bearer tokens, role from IdP group claim. Every write is recorded in `audit_log`.

## 3. Information architecture

### 3.1 Overview (home)
KPI tiles for the selected window (24h / 7d / 30d / 90d):
- **Credential reuse blocked**: count of `CORPORATE_PASSWORD_REUSE` incidents (red; click → filtered queue).
- **Phishing pages blocked**: high-severity incidents without reuse.
- **User reports**: `USER_REPORTED` events.
- **Bypasses**: `USER_BYPASSED` (only non-zero if `allowUserBypass=true`; links to review list).
- **Active devices**: distinct `deviceId` seen (deployment health).

Charts:
- Incidents over time, stacked by severity (daily bars).
- Trigger reasons, horizontal bars (`byReason`).
- Top flagged domains table (host, hits, distinct users, reuse hits, first seen, verdict).
- Top targeted users (users with the most blocks; helps target training. Hidden for `viewer` if the privacy setting "pseudonymise users in dashboards" is on).
- Impersonated brands (from `impersonatedBrand`).

### 3.2 Incident queue
Table, newest first, default filter `triage_status = new`, sorted by severity then time.
Columns: severity badge · opened at · user · flagged host · reasons (chips) · user decision (`BLOCKED_AND_EXITED` ✓, `USER_BYPASSED` ⚠, `BLOCKED` = no decision yet) · triage status · assignee.
Filters: severity, reason, user, domain, decision, triage status, date range. Bulk actions: assign, set status, mark domain malicious.

Auto-priority rules:
- `CORPORATE_PASSWORD_REUSE` + `USER_BYPASSED` → **P1** (user may have submitted the corporate password elsewhere): suggest forced password reset + session revocation in the IdP.
- `CORPORATE_PASSWORD_REUSE` + `BLOCKED_AND_EXITED` → P2 (attack confirmed, user safe): suggest domain takedown/block.
- Same host flagged for ≥ 3 distinct users within 1 h → campaign banner on the overview.

### 3.3 Incident detail
- Timeline of all events with this `incidentId` (BLOCKED → decision), device ID, extension version.
- Flagged URL (defanged: `hxxps://evil[.]example/auth`), copy button, links to VirusTotal / urlscan lookups (opened by the analyst, never automatically).
- Reason codes with the same plain-English explanations the user saw.
- Other incidents on the same host / same user (last 30 days).
- Actions: set triage status, assign, add note, **mark domain malicious** (adds to `flagged_domains` + optional export to secure web gateway / DNS blocklist), **mark false positive** → one-click "add to `approvedDomains`" which creates a new policy version (audited).

### 3.4 Domains
`flagged_domains` view with verdict management and CSV/STIX export of malicious hosts for proxy/DNS/EDR blocklists.

### 3.5 Policy & deployment
Form editor for every field in `managed_schema.json`, with validation identical to the extension (`lib/policy.js`: https-only endpoints, domain normalisation, `protectedLoginDomains` defaulting to `approvedDomains`). Versioned (`policies` table) with diff view and rollback.

The **Deploy** tab renders ready-to-paste artifacts for the current version (templates in [`policies/`](policies/)):
- Google Admin Console: "Policy for extensions" JSON (`{"key": {"Value": …}}` format).
- Microsoft Intune: `.reg` + PowerShell remediation script (Chrome and Edge 3rd-party policy keys).
- Jamf Pro: plist for preference domain `com.google.Chrome.extensions.<id>`.
- Linux: `/etc/opt/chrome/policies/managed/*.json`.

Deployment health: devices reporting per extension version, devices whose last event is older than N days, policy errors (surfaced by the extension when e.g. `apiEndpoint` isn't HTTPS).

### 3.6 Alerts & integrations
- Extension-direct Slack (`slackWebhookUrl`, high/critical only) for zero-backend setups.
- Server-side routes (`alert_routes`): Slack, Teams, PagerDuty, email, generic SIEM webhook, Splunk HEC, Microsoft Sentinel. Each route has min severity and reason filter.
- Recommended default: `CORPORATE_PASSWORD_REUSE` → PagerDuty (P1 when bypassed); all high/critical → Slack `#sec-phishing`; everything → SIEM.

### 3.7 Ingest keys
List keys (label, created, last used, revoked). Mint shows the key **once**; only SHA-256 is stored. Rotation flow: mint new → update policy → wait until all devices report with new key → revoke old.

### 3.8 Privacy page (visible to all employees on request)
Static explanation generated from the live policy: what is collected (URL origin+path, reason codes, decision, email if `reportUserEmail`, random device ID, extension version), what is never collected (passwords, hashes, fingerprints, browsing history, page content, keystrokes), retention period, data region.

## 4. Data flow

```
Extension (Business Mode)                 Backend
───────────────────────────               ──────────────────────────────────────────
content.js detects risk ─┐
                         ├─ INCIDENT_OPENED → background.js
user decision ───────────┘   build event (allow-listed fields,
                             assertNoSecrets, strip query/fragment)
                             persistent queue (chrome.storage.local)
                             POST /v1/events  ──────────────────►  auth (org-bound key, sha256 lookup)
                             retry: exp. backoff ≤ 6h, 15 tries     schema validate (additionalProperties=false)
                             Slack webhook (high/critical) ──►      dedupe on eventId → events (partitioned)
                                                                    upsert incidents / flagged_domains
                                                                    alert_routes fan-out
                                                                    Dashboard ◄── read API (OIDC, RBAC)
```

## 5. Non-functional requirements

- **Ingest**: p99 < 200 ms, horizontally scalable stateless workers; 16 KiB body limit; per-key rate limit (e.g. 50 req/s burst, 429 → client backoff).
- **Idempotency**: `eventId` unique per org; retries return 202 `duplicate: true`.
- **Retention**: per-org `retention_days` (default 180), enforced by dropping monthly partitions.
- **Security**: TLS 1.2+, ingest keys are write-only and org-bound (a leaked key cannot read data or write to another tenant), admin API behind SSO, secrets (Slack URLs, route targets) encrypted with KMS, full audit log.
- **Tenant isolation**: every query is scoped by `org_id` (row-level security recommended).
- **Compliance**: data-processing documentation generated from §3.8; DSAR export/delete by `user_email`.

## 6. Event semantics (reference)

| userAction | Sent when | Severity |
|---|---|---|
| `BLOCKED` | Warning shown (high/critical) | as detected |
| `BLOCKED_AND_EXITED` | User clicked "Leave This Site Safely" | same incident |
| `USER_BYPASSED` | User allowlisted the domain (only possible if `allowUserBypass=true`) | same incident |
| `USER_CONTINUED` | Reserved: medium warnings are local-only in v1 | — |
| `USER_REPORTED` | "Report Suspicious Page to IT" in the popup | medium |

An incident with only `BLOCKED` means the user closed the tab or navigated away without choosing.
