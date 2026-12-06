/*
 * CredentialGuard — mode resolution and policy normalisation.
 *
 * Business Mode is activated *only* when Chrome Enterprise managed storage
 * (deployed via Google Admin Console, Microsoft Intune or Jamf) contains both
 * `orgId` and `apiEndpoint`. Anything else is Consumer Mode: privacy-first,
 * 100% local, zero network telemetry.
 */
(function (root) {
  'use strict';
  const D = root.CGDomain || (typeof require === 'function' ? require('./domain.js') : null);

  const MODES = Object.freeze({ CONSUMER: 'consumer', BUSINESS: 'business' });

  function str(v, max) {
    return typeof v === 'string' ? v.trim().slice(0, max || 2048) : '';
  }

  function strList(v, max) {
    return Array.isArray(v) ? v.filter((x) => typeof x === 'string').map((x) => x.trim()).filter(Boolean).slice(0, max || 1000) : [];
  }

  /** Accept https endpoints; plain http only for loopback (local testing). */
  function validEndpoint(u) {
    try {
      const url = new URL(u);
      if (url.protocol === 'https:') return url.href;
      if (url.protocol === 'http:' && /^(localhost|127\.0\.0\.1|\[::1\])$/.test(url.hostname)) return url.href;
    } catch (_) { /* invalid */ }
    return '';
  }

  /**
   * @param {object|null|undefined} managed  raw chrome.storage.managed contents
   * @returns {{mode:string, policy:object|null, errors:string[]}}
   */
  function resolveMode(managed) {
    const m = managed && typeof managed === 'object' ? managed : {};
    const orgId = str(m.orgId, 128);
    const rawEndpoint = str(m.apiEndpoint);
    if (!orgId || !rawEndpoint) return { mode: MODES.CONSUMER, policy: null, errors: [] };

    const errors = [];
    const apiEndpoint = validEndpoint(rawEndpoint);
    if (!apiEndpoint) errors.push('apiEndpoint must be an https:// URL; telemetry disabled until fixed.');
    const slackWebhookUrl = str(m.slackWebhookUrl) ? validEndpoint(str(m.slackWebhookUrl)) : '';
    if (str(m.slackWebhookUrl) && !slackWebhookUrl) errors.push('slackWebhookUrl must be an https:// URL; Slack alerts disabled.');

    const approvedDomains = D.uniqueDomains(strList(m.approvedDomains));
    const protectedLoginDomains = D.uniqueDomains(strList(m.protectedLoginDomains));

    const policy = {
      orgId,
      orgName: str(m.orgName, 120) || orgId,
      apiEndpoint,
      apiKey: str(m.apiKey, 4096),
      approvedDomains,
      // Domains whose passwords are fingerprinted ("corporate passwords").
      // Defaults to every approved domain (Okta / Entra ID / Google Workspace SSO).
      protectedLoginDomains: protectedLoginDomains.length ? protectedLoginDomains : approvedDomains,
      allowUserBypass: m.allowUserBypass === true, // secure default: no bypass
      slackWebhookUrl,
      protectedBrandKeywords: strList(m.protectedBrandKeywords, 50).map((k) => k.toLowerCase()),
      safeRedirectUrl: validEndpoint(str(m.safeRedirectUrl)) || '',
      includeFullUrl: m.includeFullUrl === true,
      reportUserEmail: m.reportUserEmail !== false
    };
    return { mode: MODES.BUSINESS, policy, errors };
  }

  /** Copy of the policy that is safe to expose to the popup / content scripts. */
  function publicPolicy(policy) {
    if (!policy) return null;
    const { apiKey, slackWebhookUrl, ...rest } = policy; // eslint-disable-line no-unused-vars
    return Object.assign(rest, { telemetryConfigured: !!policy.apiEndpoint, slackConfigured: !!slackWebhookUrl });
  }

  const api = { MODES, resolveMode, publicPolicy, validEndpoint };
  root.CGPolicy = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : self);
