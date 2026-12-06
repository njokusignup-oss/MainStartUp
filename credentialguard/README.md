# CredentialGuard

A Manifest V3 Chrome extension that stops people from typing passwords into phishing or unverified sites, and blocks reuse of protected passwords, as they type. One codebase runs in two modes:

| | **Consumer Mode** (default) | **Business Mode** |
|---|---|---|
| Activated when | `chrome.storage.managed` is empty | managed policy contains `orgId` **and** `apiEndpoint` |
| Settings | User-editable in the popup | Locked; protection always on |
| Trusted / home domains | User's own lists | `approvedDomains` / `protectedLoginDomains` from policy |
| "I Trust This Site" | Available (two-step confirm) | Only if `allowUserBypass: true` |
| Network traffic | **None.** 100% local | Telemetry to `apiEndpoint` (+ optional Slack) |

## How it works

```
content.js (every frame, document_start)            background.js (service worker)
───────────────────────────────────────             ─────────────────────────────────
password-field detection                            mode detection (managed storage)
  • type=password, -webkit-text-security,           settings / fingerprints / stats
    password fonts, autocomplete, JS masking        incident lifecycle + sender validation
  • MutationObserver (SPA modals)                   telemetry queue (Business only)
  • open + closed shadow roots                      alarms: policy refresh 30m,
lib/heuristics.js  → risk level                            telemetry flush 5m, maintenance 24h
lib/fingerprint.js → reuse check (sync)
overlay.js         → closed-shadow-DOM <dialog>
```

### Detection signals (`lib/heuristics.js`)

| Code | Severity | Trigger |
|---|---|---|
| `IP_ADDRESS_HOST` | high | Raw public IPv4/IPv6 host (private LAN IPs are informational only) |
| `PUNYCODE_HOMOGRAPH` | high | `xn--` label that decodes to a brand look-alike or mixes alphabets (built-in RFC 3492 decoder + confusables map) |
| `INTERNATIONALIZED_DOMAIN` | medium | Benign-looking IDN (e.g. `münchen.de`) |
| `BRAND_IMPERSONATION` | high | Brand keyword (Microsoft, Google, Okta, Chase, PayPal, … ~30 brands, plus org `protectedBrandKeywords`) anywhere in a host whose eTLD+1 is not an official domain |
| `LOOKALIKE_DOMAIN` | high | Leetspeak (`micros0ft`, `rn`→`m`) or edit distance 1 (`micosoft`) from a brand |
| `SUSPICIOUS_KEYWORD` | medium | Lure word (`login`, `verify`, `secure`, …) in the *registrable* label |
| `INSECURE_HTTP` | medium | Password page over `http:` |
| `EXFIL_FORM_ACTION` | high | Form posts to Telegram bot API, Discord webhooks, webhook.site, Apps Script, `mailto:` … |
| `EXFIL_SCRIPT_ENDPOINT` | high | Inline script references those endpoints |
| `EXTERNAL_FORM_ACTION` / `INSECURE_FORM_ACTION` | medium | Form posts to another (non-IdP) domain / over http |
| `BRAND_CONTENT_MISMATCH` | medium | Page title claims a brand the domain doesn't own |
| `NEW_DOMAIN` | low | First visit < 24 h ago (ignored in the first 3 days after install) |
| `SUSPICIOUS_TLD` | low | `.zip`, `.top`, `.xyz`, … |
| `LOCAL_FILE_PAGE` / `BLOB_OR_DATA_URL` | high | HTML-attachment and HTML-smuggling login pages |

Escalation: any high → high; two mediums → high; `NEW_DOMAIN` + suspicious form action → high; lure word + abused TLD → high. **High** blocks input with no "continue" option; **medium** shows a warning that can be continued once per page.

eTLD+1 uses an embedded suffix list that includes free-hosting platforms (`web.app`, `github.io`, `herokuapp.com`, `pages.dev`, `blob.core.windows.net`, …), so attacker subdomains on those platforms are never treated as the platform itself, and an allowlist entry for a bare public suffix never matches its subdomains.

### Zero-knowledge password-reuse protection (`lib/fingerprint.js`)

- On a **Home Domain** (consumer) or `protectedLoginDomains` (business; defaults to `approvedDomains`), the password is fingerprinted on submit / Enter / sign-in click:
  `prefix = SHA-256(salt ‖ 0x00 ‖ password)[0:16 bits]`, stored with its length. The salt is 128 random bits per install, kept in `chrome.storage.local`.
- On every other, non-trusted domain the **prospective** value is checked inside a capture-phase `beforeinput` listener registered before any page script. SHA-256 is a synchronous pure-JS implementation (`lib/sha256.js`), so the keystroke that would complete a reused password is cancelled before the page receives it. `paste`, `input` (autofill), Enter and `submit` are covered too.
- 16 bits gives k-anonymity: a leaked store cannot confirm a password guess. The length gate keeps the false-positive rate at about 1/65 536 per same-length candidate, verified by a test.
- Plaintext never leaves the content script's isolated world. Prefixes are never shown in the popup or sent in telemetry.

### Tamper-resistant warning (`overlay.js`)

Closed Shadow DOM, random custom-element tag, `!important` inline host styles, and a `<dialog>` opened with `showModal()`. That puts the warning in the browser **top layer**, above any z-index, and makes the page inert. A MutationObserver re-attaches it if the page removes it, and Escape cannot dismiss it. While it is open, keystrokes are stopped at the window capture phase, so a user who keeps typing from muscle memory doesn't feed page keyloggers. Warnings triggered inside iframes are relayed to the top frame. The stylesheet is read by the service worker, so there are no `web_accessible_resources` a page could probe to fingerprint the extension.

## Install (development)

1. `chrome://extensions` → enable Developer mode → **Load unpacked** → select this `credentialguard/` folder.
2. A welcome tab opens. Add your important sites (e.g. `mail.google.com`, your bank, your SSO) as **Home Domains**, then sign in to each once.

## Enterprise deployment

1. Publish the extension (Chrome Web Store, unlisted, or self-hosted CRX) and note its ID.
2. Force-install it and push the managed policy (schema: [`managed_schema.json`](managed_schema.json)). Templates are in [`admin/policies/`](admin/policies/):
   - Google Admin Console → Devices → Chrome → Apps & extensions → *Policy for extensions*: [`google-admin-console.json`](admin/policies/google-admin-console.json)
   - Microsoft Intune (Chrome + Edge): [`intune-windows.reg`](admin/policies/intune-windows.reg) or [`intune-deploy.ps1`](admin/policies/intune-deploy.ps1)
   - Jamf Pro: [`jamf-com.google.Chrome.extensions.EXTENSIONID.plist`](admin/policies/jamf-com.google.Chrome.extensions.EXTENSIONID.plist)
   - Linux: [`linux-chrome-policy.json`](admin/policies/linux-chrome-policy.json)
3. Point `apiEndpoint` at an implementation of [`admin/api/openapi.yaml`](admin/api/openapi.yaml). For a quick start, use the reference server:
   ```bash
   INGEST_KEYS="org_12345:your-ingest-key" ADMIN_TOKEN=change-me node admin/server/ingest-server.js
   ```

| Policy key | Type | Meaning |
|---|---|---|
| `orgId` | string | Tenant ID. Required for Business Mode |
| `orgName` | string | "Managed by …" badge |
| `apiEndpoint` | string | HTTPS ingest URL. Required for Business Mode |
| `apiKey` | string | Write-only, org-bound ingest token (`Authorization: Bearer`) |
| `approvedDomains` | string[] | Corporate SSO + approved SaaS (subdomains included) |
| `allowUserBypass` | boolean | Default **false**: no "I Trust This Site" on high/critical blocks |
| `slackWebhookUrl` | string | Optional direct Slack alerts for high/critical |
| `protectedLoginDomains` | string[] | Optional: which domains' passwords are fingerprinted (default `approvedDomains`) |
| `protectedBrandKeywords` | string[] | Optional: your brand words, flagged outside `approvedDomains` |
| `safeRedirectUrl` | string | Optional: where "Leave This Site Safely" goes |
| `includeFullUrl` | boolean | Default false: query/fragment stripped from `flaggedUrl` |
| `reportUserEmail` | boolean | Default true: include the Chrome profile email |

### Telemetry payload (Business Mode only)

```json
{
  "eventId": "c7bf7d52-ad4f-4065-9f19-3eb4b9ef8e60",
  "timestamp": "2026-12-06T05:52:30.153Z",
  "orgId": "org_12345",
  "userEmail": "jane@acme.com",
  "flaggedUrl": "https://suspicious-login.example.com/auth",
  "triggerReason": ["CORPORATE_PASSWORD_REUSE", "BRAND_IMPERSONATION"],
  "userAction": "BLOCKED_AND_EXITED",
  "incidentId": "0974d3aa-9b7d-4896-95b1-d35a43cb954b",
  "severity": "critical",
  "impersonatedBrand": "microsoft",
  "deviceId": "dc120169-7eaa-4564-8ccb-1a70f6b89d09",
  "extensionVersion": "1.0.0",
  "schemaVersion": 1
}
```

Built from an allow-list of fields, checked by `assertNoSecrets()` before sending, and rejected server-side by `additionalProperties: false`. A `BLOCKED` event is sent when the warning appears; a second event with the same `incidentId` records the decision. Events are queued in `chrome.storage.local` and retried with exponential backoff (up to 6 h, 15 attempts). Admin dashboard design: [`admin/ADMIN_DASHBOARD_SPEC.md`](admin/ADMIN_DASHBOARD_SPEC.md). Database: [`admin/db/schema.sql`](admin/db/schema.sql).

## Tests

```bash
npm test                     # unit tests: heuristics, eTLD+1, Punycode, SHA-256, fingerprints, policy, telemetry, ingest server
npm run test:e2e             # real Chromium + unpacked extension, HTTPS test pages under fake hostnames
sudo npm run test:e2e:business   # also Business Mode via Linux managed-policy files + reference ingest server
```

E2E requires Playwright with a Chromium that supports extensions (`channel: 'chromium'`) and `openssl`.

## Permissions

`storage`, `alarms`, `tabs`, `activeTab`. `identity` + `identity.email` are only used in Business Mode, to fill `userEmail` via `chrome.identity.getProfileUserInfo`. Host permissions (`https://*/*`, loopback) are needed so the service worker can POST telemetry to an admin-configured endpoint. Content scripts run on `<all_urls>`. To protect local HTML attachments (`file://`), users or admins must enable "Allow access to file URLs".

## Known limitations

- A page sees the keystrokes **before** the one that completes a reused password. Reuse is detected on the final character, so up to *n−1* characters of the password can reach a keylogger on that page. Phishing-heuristic blocks happen on focus, before any typing.
- Password fields rendered entirely on `<canvas>`, or in cross-origin iframes that the content script cannot run in (e.g. `chrome://`), are not detected.
- The embedded public-suffix list is a curated subset, not the full PSL.
- Fingerprints are per device (not synced) by design.
