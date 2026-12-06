/*
 * CredentialGuard — privacy-preserving telemetry payloads (Business Mode only).
 *
 * The payload is built from an explicit allow-list of fields and then passed
 * through assertNoSecrets(), which throws if anything resembling a password,
 * hash, fingerprint or salt slipped in. Consumer Mode never calls this module.
 */
(function (root) {
  'use strict';

  const TRIGGER_REASONS = new Set([
    'PASSWORD_REUSE', 'CORPORATE_PASSWORD_REUSE', 'BRAND_IMPERSONATION', 'BRAND_CONTENT_MISMATCH', 'LOOKALIKE_DOMAIN',
    'PUNYCODE_HOMOGRAPH', 'INTERNATIONALIZED_DOMAIN', 'INSECURE_HTTP', 'IP_ADDRESS_HOST', 'PRIVATE_IP_HOST',
    'SUSPICIOUS_KEYWORD', 'SUSPICIOUS_TLD', 'EXTERNAL_FORM_ACTION', 'INSECURE_FORM_ACTION', 'EXFIL_FORM_ACTION',
    'EXFIL_SCRIPT_ENDPOINT', 'NEW_DOMAIN', 'LOCAL_FILE_PAGE', 'BLOB_OR_DATA_URL', 'USER_REPORTED'
  ]);

  const USER_ACTIONS = new Set([
    'BLOCKED',              // overlay shown, no decision yet
    'BLOCKED_AND_EXITED',   // user clicked "Leave This Site Safely"
    'USER_BYPASSED',        // user allowlisted the domain (only if allowUserBypass)
    'USER_CONTINUED',       // user continued past a medium-risk warning
    'USER_REPORTED'         // "Report Suspicious Page to IT"
  ]);

  const FORBIDDEN_KEY_RE = /pass(word|wd)?|pwd|hash|fingerprint|prefix|salt|secret|credential|typed|keystroke/i;

  /** Remove query string and fragment (they often carry victim emails / tokens). */
  function sanitizeUrl(raw, includeFull) {
    try {
      const u = new URL(raw);
      if (u.protocol === 'blob:') return 'blob:' + sanitizeUrl(u.pathname, includeFull);
      if (u.protocol === 'file:') return 'file:///[local-file]';
      u.username = '';
      u.password = '';
      if (!includeFull) { u.search = ''; u.hash = ''; }
      return u.href.slice(0, 2048);
    } catch (_) {
      return '';
    }
  }

  function assertNoSecrets(obj, path) {
    path = path || '$';
    if (obj && typeof obj === 'object') {
      for (const [k, v] of Object.entries(obj)) {
        if (FORBIDDEN_KEY_RE.test(k)) throw new Error(`Telemetry guard: forbidden field ${path}.${k}`);
        assertNoSecrets(v, `${path}.${k}`);
      }
    }
    return obj;
  }

  function uuidv4() {
    if (root.crypto && typeof root.crypto.randomUUID === 'function') return root.crypto.randomUUID();
    const b = new Uint8Array(16);
    root.crypto.getRandomValues(b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const hex = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  /**
   * @param {object} p
   *   orgId, userEmail, url, reasons[], userAction, severity, incidentId,
   *   brand, extensionVersion, includeFullUrl, deviceId, now
   */
  function buildEvent(p) {
    const reasons = (p.reasons || []).filter((r) => TRIGGER_REASONS.has(r));
    const userAction = USER_ACTIONS.has(p.userAction) ? p.userAction : 'BLOCKED';
    const evt = {
      eventId: uuidv4(),
      timestamp: new Date(p.now || Date.now()).toISOString(),
      orgId: String(p.orgId || ''),
      userEmail: String(p.userEmail || ''),
      flaggedUrl: sanitizeUrl(p.url, !!p.includeFullUrl),
      triggerReason: reasons.length ? reasons : ['USER_REPORTED'],
      userAction,
      // --- extensions to the base contract (all non-sensitive) ---
      incidentId: p.incidentId || null,
      severity: ['critical', 'high', 'medium', 'low', 'info'].includes(p.severity) ? p.severity : 'high',
      impersonatedBrand: p.brand || null,
      deviceId: p.deviceId || null,
      extensionVersion: p.extensionVersion || null,
      schemaVersion: 1
    };
    return assertNoSecrets(evt);
  }

  function slackMessage(evt, orgName) {
    const emoji = evt.severity === 'critical' ? ':rotating_light:' : ':warning:';
    const host = (() => { try { return new URL(evt.flaggedUrl).host; } catch (_) { return evt.flaggedUrl; } })();
    return {
      text: `${emoji} CredentialGuard ${evt.severity.toUpperCase()}: ${evt.triggerReason.join(', ')} on ${host}`,
      blocks: [
        { type: 'header', text: { type: 'plain_text', text: `${evt.severity === 'critical' ? 'Critical' : 'High-risk'} credential event — ${orgName || evt.orgId}` } },
        {
          type: 'section',
          fields: [
            { type: 'mrkdwn', text: `*User*\n${evt.userEmail || '(unknown)'}` },
            { type: 'mrkdwn', text: `*Action*\n${evt.userAction}` },
            { type: 'mrkdwn', text: `*Reasons*\n${evt.triggerReason.join(', ')}` },
            { type: 'mrkdwn', text: `*URL*\n\`${evt.flaggedUrl}\`` }
          ]
        },
        { type: 'context', elements: [{ type: 'mrkdwn', text: `event ${evt.eventId} · incident ${evt.incidentId || '-'} · ${evt.timestamp}` }] }
      ]
    };
  }

  const api = { TRIGGER_REASONS, USER_ACTIONS, sanitizeUrl, assertNoSecrets, buildEvent, slackMessage, uuidv4 };
  root.CGTelemetry = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : self);
