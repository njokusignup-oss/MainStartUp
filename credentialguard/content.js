/*
 * CredentialGuard — content script (runs at document_start in every frame).
 *
 * Responsibilities
 *   1. Detect password fields: <input type=password>, disguised fields
 *      (-webkit-text-security, password fonts, autocomplete hints, JS masking),
 *      fields injected later (MutationObserver) and fields inside open *and*
 *      closed shadow roots (chrome.dom.openOrClosedShadowRoot).
 *   2. Run the phishing heuristics on first engagement (focus / keystroke /
 *      paste / submit) and block input on high-risk pages.
 *   3. Learn zero-knowledge fingerprints on Home Domains and detect password
 *      reuse on every other domain — synchronously, in `beforeinput`, so the
 *      keystroke that would complete a reused password never reaches the page.
 *
 * Plaintext passwords never leave this isolated world. Only {prefix, length}
 * fingerprints are sent to the service worker, and only on Home Domains.
 */
(() => {
  'use strict';
  if (globalThis.__credentialGuardLoaded) return;
  globalThis.__credentialGuardLoaded = true;

  const D = globalThis.CGDomain;
  const H = globalThis.CGHeuristics;
  const FP = globalThis.CGFingerprint;
  const Overlay = globalThis.CGOverlay;
  const IS_TOP = window === window.top;

  const nativeValueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  const nativeFormAction = (form) => form.getAttribute('action');

  let config = null;
  let fpIndex = new Map();
  let configPromise = null;

  const page = {
    blocked: false,          // keystrokes into password fields are currently suppressed
    acknowledged: false,     // user chose "Continue" on a medium-risk warning
    reuseSilenced: false,    // user trusted the site after a reuse alert (until config reload)
    incidentId: null,
    incidentPromise: null,
    firstSeenAt: null,
    domainNoted: false,
    inlineScriptHit: null,
    lastAssessment: null,
    assessedAt: 0
  };
  const fields = new Set();
  const observedRoots = new WeakSet();
  const capturedThisPage = new Set();

  // ---------------------------------------------------------------------------
  // Messaging / config
  // ---------------------------------------------------------------------------
  function send(msg) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(msg, (resp) => { void chrome.runtime.lastError; resolve(resp || null); });
      } catch (_) { resolve(null); } // extension reloaded: context invalidated
    });
  }

  function loadConfig() {
    configPromise = send({ type: 'GET_CONFIG' }).then((cfg) => {
      if (cfg && cfg.ok) {
        config = cfg.config;
        fpIndex = FP.buildIndex(config.fingerprints);
        page.reuseSilenced = false;
      }
      return config;
    });
    return configPromise;
  }
  loadConfig();

  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if ((area === 'local' && changes.cg_config_rev) || area === 'managed') loadConfig();
    });
  } catch (_) { /* storage unavailable in this frame */ }

  // ---------------------------------------------------------------------------
  // Location helpers
  // ---------------------------------------------------------------------------
  function effectiveUrl() {
    const proto = location.protocol;
    if (proto === 'http:' || proto === 'https:' || proto === 'file:' || proto === 'blob:') return location.href;
    try { if (window.origin && window.origin !== 'null') return window.origin + '/'; } catch (_) { /* ignore */ }
    return location.href;
  }

  function currentHost() {
    try {
      let u = new URL(effectiveUrl());
      if (u.protocol === 'blob:') u = new URL(u.pathname);
      return D.normalizeHost(u.hostname);
    } catch (_) { return ''; }
  }

  const isTrustedHere = () => !!(config && D.matchesAny(currentHost(), config.trustedDomains));
  const isHomeHere = () => !!(config && D.matchesAny(currentHost(), config.homeDomains));
  const protectionOn = () => !!(config && config.protectionEnabled);

  // ---------------------------------------------------------------------------
  // Password field detection
  // ---------------------------------------------------------------------------
  const TEXTLIKE = new Set(['text', 'tel', 'search', '']);
  const NAME_HINT_RE = /(^|[^a-z])(pass(?!port)|passwd|pwd|passwort|contrase|senha|mot.?de.?passe|parola|wachtwoord|lösenord|salasana)/i;
  const MASK_RE = /^[•*●∙·•●]+$/;

  function isPasswordLike(el) {
    if (!el || el.nodeType !== 1 || el.tagName !== 'INPUT') return false;
    const type = (el.getAttribute('type') || '').toLowerCase();
    if (type === 'password') return true;
    if (!TEXTLIKE.has(type)) return false;
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    if (/(current|new)-password/.test(ac)) return true;
    let cs = null;
    try { cs = getComputedStyle(el); } catch (_) { /* detached */ }
    if (cs) {
      const sec = cs.getPropertyValue('-webkit-text-security');
      if (sec && sec !== 'none') return true;
      if (/text-security|password|dotsfont|pass-?font|disc-font/i.test(cs.fontFamily || '')) return true;
    }
    if (el.value && el.value.length >= 3 && MASK_RE.test(el.value)) return true; // JS-masked
    const hint = [el.name, el.id, el.getAttribute('aria-label'), el.getAttribute('placeholder'), el.getAttribute('data-testid')]
      .filter(Boolean).join(' ');
    return NAME_HINT_RE.test(hint) && !/user|login.?id|email|hint|forgot|confirm.?email/i.test(hint);
  }

  function shadowOf(el) {
    try {
      if (chrome.dom && chrome.dom.openOrClosedShadowRoot) return chrome.dom.openOrClosedShadowRoot(el);
    } catch (_) { /* ignore */ }
    return el.shadowRoot || null;
  }

  /** Resolve the real event target, piercing open and closed shadow roots. */
  function deepTarget(e) {
    let t = typeof e.composedPath === 'function' ? e.composedPath()[0] : e.target;
    for (let i = 0; i < 12 && t && t.nodeType === 1 && t.tagName !== 'INPUT'; i++) {
      const sr = shadowOf(t);
      if (!sr || !sr.activeElement) break;
      t = sr.activeElement;
    }
    return t;
  }

  function registerField(el) {
    if (fields.has(el)) return;
    fields.add(el);
    const root = el.getRootNode && el.getRootNode();
    if (root && root !== document && root.nodeType === 11) observeRoot(root);
    if (fields.size === 1) onFirstPasswordField();
  }

  function liveFields() {
    for (const f of fields) if (!f.isConnected) fields.delete(f);
    return [...fields];
  }

  async function onFirstPasswordField() {
    if (!config) await configPromise;
    if (!protectionOn() || isTrustedHere() || page.domainNoted) return;
    page.domainNoted = true;
    const resp = await send({ type: 'NOTE_DOMAIN' });
    if (resp && resp.firstSeenAt) page.firstSeenAt = resp.firstSeenAt;
  }

  // ---- MutationObserver: SPA login modals, late-injected fields -------------
  let pendingNodes = [];
  let scanTimer = null;
  const observer = new MutationObserver((records) => {
    for (const r of records) {
      if (r.type === 'attributes') { pendingNodes.push(r.target); continue; }
      for (const n of r.addedNodes) if (n.nodeType === 1) pendingNodes.push(n);
    }
    if (!scanTimer && pendingNodes.length) scanTimer = setTimeout(flushScan, 150);
  });

  function observeRoot(root) {
    if (observedRoots.has(root)) return;
    observedRoots.add(root);
    observer.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ['type', 'autocomplete', 'style', 'class'] });
    root.addEventListener('submit', onSubmit, true); // `submit` is not composed
  }

  function scanNode(node, budget) {
    if (node.tagName === 'INPUT') {
      if (isPasswordLike(node)) registerField(node);
      return budget - 1;
    }
    if (!node.querySelectorAll) return budget;
    const inputs = node.querySelectorAll('input');
    for (let i = 0; i < inputs.length && budget > 0; i++, budget--) {
      if (isPasswordLike(inputs[i])) registerField(inputs[i]);
    }
    // Descend into shadow roots of added elements (bounded).
    const all = node.querySelectorAll('*');
    for (let i = 0; i < all.length && i < 3000 && budget > 0; i++) {
      const sr = shadowOf(all[i]);
      if (sr) { observeRoot(sr); budget = scanNode(sr, budget); }
    }
    const own = node.nodeType === 1 ? shadowOf(node) : null;
    if (own) { observeRoot(own); budget = scanNode(own, budget); }
    return budget;
  }

  function flushScan() {
    scanTimer = null;
    const nodes = pendingNodes;
    pendingNodes = [];
    let budget = 800;
    for (const n of nodes) {
      if (budget <= 0) break;
      if (n.isConnected) budget = scanNode(n, budget);
    }
  }

  function startObserving() {
    observeRoot(document);
    const kick = () => { pendingNodes.push(document.documentElement); flushScan(); };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', kick, { once: true });
    else kick();
  }

  // ---------------------------------------------------------------------------
  // Assessment
  // ---------------------------------------------------------------------------
  function collectFormActions(extraField) {
    const forms = new Set();
    for (const f of liveFields()) if (f.form) forms.add(f.form);
    if (extraField && extraField.form) forms.add(extraField.form);
    const actions = [];
    for (const form of forms) {
      const raw = nativeFormAction(form);
      if (raw && raw.trim() && !/^javascript:/i.test(raw.trim())) {
        try { actions.push(new URL(raw.trim(), document.baseURI).href); } catch (_) { /* ignore */ }
      }
      for (const b of form.querySelectorAll('[formaction]')) {
        try { actions.push(new URL(b.getAttribute('formaction'), document.baseURI).href); } catch (_) { /* ignore */ }
      }
    }
    return actions;
  }

  function scanInlineScripts() {
    let total = 0;
    for (const s of document.scripts) {
      if (s.src) continue;
      const t = s.textContent || '';
      total += t.length;
      if (H.scriptTextLooksExfil(t)) return true;
      if (total > 3e6) break;
    }
    return false;
  }

  function assessPage(field) {
    return H.assess({
      url: effectiveUrl(),
      title: document.title || '',
      formActions: collectFormActions(field),
      inlineScriptHit: scanInlineScripts(),
      firstSeenAt: page.firstSeenAt,
      installedAt: config.installedAt,
      now: Date.now()
    }, {
      trustedDomains: config.trustedDomains,
      approvedDomains: config.approvedDomains,
      protectedBrandKeywords: config.protectedBrandKeywords,
      orgName: config.orgName
    });
  }

  /**
   * Synchronous risk gate. Returns true if input must be blocked right now.
   * Called on focus, first keystroke, paste and submit.
   */
  function engage(field) {
    if (!config || !protectionOn()) return false;
    if (page.blocked) return true;
    if (page.acknowledged || isTrustedHere()) return false;
    // Re-assess at most every 3 s (engage() runs on every keystroke).
    let a = page.lastAssessment;
    if (!a || Date.now() - page.assessedAt > 3000) {
      a = assessPage(field);
      page.lastAssessment = a;
      page.assessedAt = Date.now();
    }
    if (a.level === 'high' || a.level === 'critical' || a.level === 'medium') {
      triggerBlock({ kind: 'phishing', severity: a.level === 'medium' ? 'medium' : 'high', assessment: a, field });
      return true;
    }
    return false;
  }

  // ---------------------------------------------------------------------------
  // Password reuse (zero-knowledge)
  // ---------------------------------------------------------------------------
  function checkReuse(field, candidate) {
    if (!config || !protectionOn() || !config.salt || page.reuseSilenced) return false;
    if (isHomeHere() || isTrustedHere()) return false;
    const host = currentHost();
    const match = FP.findMatch(fpIndex, config.salt, candidate, (fp) => !D.hostMatches(host, fp.homeDomain));
    if (!match) return false;
    const assessment = page.lastAssessment || assessPage(field);
    triggerBlock({ kind: 'reuse', severity: 'critical', field, fingerprint: match, assessment });
    return true;
  }

  function prospectiveValue(el, data, inputType) {
    const v = el.value || '';
    let s = v.length, e = v.length;
    try { if (el.selectionStart != null) { s = el.selectionStart; e = el.selectionEnd; } } catch (_) { /* ignore */ }
    if (inputType && inputType.startsWith('delete')) return null;
    if (inputType === 'insertReplacementText' || inputType === 'insertFromPaste' || inputType === 'insertText' ||
        inputType === 'insertFromDrop' || inputType === 'insertCompositionText' || !inputType) {
      return v.slice(0, s) + (data || '') + v.slice(e);
    }
    return null;
  }

  function captureHomeFingerprint(field) {
    if (!config || !protectionOn() || !config.salt || !isHomeHere()) return;
    const fp = FP.createFingerprint(config.salt, field.value || '');
    if (!fp) return;
    const key = fp.prefix + ':' + fp.length;
    if (capturedThisPage.has(key)) return;
    capturedThisPage.add(key);
    if ((config.fingerprints || []).some((x) => x.prefix === fp.prefix && x.length === fp.length && D.hostMatches(currentHost(), x.homeDomain))) return;
    send({ type: 'RECORD_FINGERPRINT', prefix: fp.prefix, length: fp.length });
  }

  function captureAllHomeFields() {
    if (!isHomeHere()) return;
    for (const f of liveFields()) if (f.value) captureHomeFingerprint(f);
  }

  // ---------------------------------------------------------------------------
  // Blocking + overlay
  // ---------------------------------------------------------------------------
  function clearField(el) {
    if (!el) return;
    try {
      nativeValueSetter.call(el, '');
      el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      el.blur();
    } catch (_) { /* ignore */ }
  }

  function clearAllPasswordFields(primary) {
    clearField(primary);
    for (const f of liveFields()) if (f !== primary && f.value) clearField(f);
  }

  function hostForDisplay(assessment) {
    return (assessment && assessment.host) || currentHost() || location.href.slice(0, 80);
  }

  function buildModel(opts) {
    const a = opts.assessment || { signals: [] };
    const host = hostForDisplay(a);
    const business = config.mode === 'business';
    const notApproved = business ? 'which is not an approved company domain' : null;
    const model = {
      severity: opts.severity,
      kind: opts.kind,
      host,
      mode: config.mode,
      orgName: config.orgName || null,
      reasons: [],
      explanation: [],
      cleared: true,
      allowTrust: business ? !!config.allowUserBypass : true,
      allowContinue: opts.severity === 'medium'
    };

    if (opts.kind === 'reuse') {
      const fp = opts.fingerprint;
      const label = fp.label || fp.homeDomain;
      model.badge = business && fp.corporate ? 'Critical: Corporate Password Reuse Blocked' : 'Critical: Password Reuse Blocked';
      model.title = 'Stop — this is your protected password';
      model.explanation = [
        ['text', 'You are typing your '], ['strong', label], ['text', ' password on '], ['strong', host],
        ['text', business && fp.corporate ? `, ${notApproved}.` : `. You saved this password for ${fp.homeDomain}, not this site.`]
      ];
      model.reasons.push({ code: business && fp.corporate ? 'CORPORATE_PASSWORD_REUSE' : 'PASSWORD_REUSE',
        detail: `The password being typed matches the protected password for ${fp.homeDomain}. Attackers clone login pages to harvest exactly this.` });
    } else if (opts.severity === 'high') {
      const brand = a.brand;
      model.badge = 'High Risk: Phishing Suspected';
      model.title = 'This looks like a phishing page';
      model.explanation = brand
        ? [['text', 'This page appears to be impersonating '], ['strong', brand.label], ['text', '. You are about to enter a password on '],
           ['strong', host], ['text', business ? `, ${notApproved}.` : `, which is not an official ${brand.label} site.`]]
        : [['text', 'You are about to enter a password on '], ['strong', host],
           ['text', business ? `, ${notApproved}, and it shows strong signs of phishing.` : ', which shows strong signs of being a phishing site.']];
    } else {
      model.badge = 'Warning: Unverified Login Page';
      model.title = 'Check this site before signing in';
      model.explanation = [['strong', host], ['text', ' has characteristics of an unverified login page. Only continue if you are certain this is the site you meant to visit.']];
    }
    for (const s of a.signals || []) model.reasons.push({ code: s.code, detail: s.detail });
    return model;
  }

  function triggerBlock(opts) {
    page.blocked = true;
    clearAllPasswordFields(opts.field);
    const model = buildModel(opts);
    const reasonCodes = model.reasons.map((r) => r.code);

    page.incidentPromise = send({
      type: 'INCIDENT_OPENED',
      severity: opts.severity,
      kind: opts.kind,
      reasons: reasonCodes,
      brand: opts.assessment && opts.assessment.brand ? opts.assessment.brand.key : null,
      fingerprintId: opts.fingerprint ? opts.fingerprint.id : null,
      frame: IS_TOP ? 'top' : 'sub'
    }).then((r) => { page.incidentId = r && r.incidentId; return page.incidentId; });

    if (IS_TOP) {
      showLocalOverlay(model);
    } else {
      // Render in the top frame so a tiny/hidden iframe cannot hide the warning.
      page.incidentPromise.then((incidentId) =>
        send({ type: 'RELAY_OVERLAY', incidentId, model }).then(async (r) => {
          if (r && r.shown) return;
          const css = await send({ type: 'GET_OVERLAY_CSS' });
          if (css && css.css) Overlay.setCss(css.css);
          showLocalOverlay(model);
        }));
    }
  }

  function showLocalOverlay(model) {
    const act = (action) => page.incidentPromise.then((incidentId) => {
      if (!incidentId) return fallbackAction(action);
      return send({ type: 'INCIDENT_ACTION', incidentId, action }).then((r) => { if (!r || !r.ok) fallbackAction(action); });
    });
    renderOverlay(model, act);
  }

  function renderOverlay(model, act) {
    Overlay.show(model, {
      onLeave: () => act('EXIT'),
      onTrust: () => act('TRUST'),
      onContinue: () => act('CONTINUE')
    });
  }

  function fallbackAction(action) {
    // Service worker unreachable (e.g. extension updated mid-page).
    if (action === 'EXIT') { location.replace('about:blank'); return; }
    if (action === 'CONTINUE') { resolveLocally('CONTINUE'); Overlay.hide(); }
  }

  function resolveLocally(action) {
    page.blocked = false;
    if (action === 'CONTINUE') page.acknowledged = true;
    if (action === 'TRUST') { page.acknowledged = true; page.reuseSilenced = true; }
  }

  // ---------------------------------------------------------------------------
  // Event listeners (window, capture phase, registered before any page script)
  // ---------------------------------------------------------------------------
  function stop(e) { e.preventDefault(); e.stopImmediatePropagation(); }

  // While the warning is open, users often keep typing the rest of their
  // password from muscle memory. Those keystrokes land on the overlay, but
  // keyboard events are `composed` and would bubble out of the shadow root to
  // page-level keyloggers. This listener is registered first at
  // document_start, so it runs before any page listener; it stops propagation
  // without preventDefault(), so Tab/Enter/Space still operate our buttons.
  for (const type of ['keydown', 'keypress', 'keyup', 'beforeinput', 'input', 'paste', 'compositionupdate']) {
    window.addEventListener(type, (e) => { if (Overlay.isOpen()) e.stopImmediatePropagation(); }, true);
  }

  window.addEventListener('focusin', (e) => {
    const t = deepTarget(e);
    if (!isPasswordLike(t)) return;
    registerField(t);
    if (config) engage(t);
    else configPromise.then(() => engage(t));
  }, true);

  window.addEventListener('beforeinput', (e) => {
    const t = deepTarget(e);
    if (!isPasswordLike(t)) return;
    registerField(t);
    if (page.blocked) { stop(e); return; }
    if (engage(t)) { stop(e); return; }
    const next = prospectiveValue(t, e.data, e.inputType);
    if (next && checkReuse(t, next)) stop(e);
  }, true);

  window.addEventListener('input', (e) => {
    const t = deepTarget(e);
    if (!isPasswordLike(t)) return;
    if (page.blocked) { if (t.value) nativeValueSetter.call(t, ''); return; }
    if (t.value && checkReuse(t, t.value)) e.stopImmediatePropagation();
  }, true);

  window.addEventListener('paste', (e) => {
    const t = deepTarget(e);
    if (!isPasswordLike(t)) return;
    registerField(t);
    if (page.blocked || engage(t)) { stop(e); return; }
    let text = '';
    try { text = e.clipboardData ? e.clipboardData.getData('text/plain') : ''; } catch (_) { /* ignore */ }
    const next = prospectiveValue(t, text, 'insertFromPaste');
    if (next && checkReuse(t, next)) stop(e);
  }, true);

  window.addEventListener('keydown', (e) => {
    const t = deepTarget(e);
    if (!isPasswordLike(t)) return;
    if (page.blocked) {
      if (e.key !== 'Tab' && e.key !== 'Escape') stop(e);
      return;
    }
    if (e.key === 'Enter') {
      if (isHomeHere()) captureAllHomeFields();
      else if (t.value && (engage(t) || checkReuse(t, t.value))) stop(e);
    }
  }, true);

  // Clicks on sign-in buttons in SPAs that never fire `submit`.
  window.addEventListener('pointerdown', (e) => {
    if (!config || !isHomeHere()) return;
    const t = deepTarget(e);
    const btn = t && t.closest && t.closest('button, [type=submit], [role=button], a');
    if (btn) captureAllHomeFields();
  }, true);

  function onSubmit(e) {
    const form = e.target;
    if (!form || form.tagName !== 'FORM') return;
    const pw = [...form.querySelectorAll('input')].filter(isPasswordLike);
    if (!pw.length) return;
    pw.forEach(registerField);
    const filled = pw.filter((f) => f.value);
    if (!filled.length) return;
    if (page.blocked) { stop(e); return; }
    if (isHomeHere()) { filled.forEach(captureHomeFingerprint); return; }
    if (engage(filled[0])) { stop(e); return; }
    for (const f of filled) if (checkReuse(f, f.value)) { stop(e); return; }
  }
  window.addEventListener('submit', onSubmit, true);

  // ---------------------------------------------------------------------------
  // Messages from the service worker
  // ---------------------------------------------------------------------------
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || sender.id !== chrome.runtime.id) return;
    if (msg.type === 'SHOW_OVERLAY' && IS_TOP) {
      const incidentId = msg.incidentId;
      renderOverlay(msg.model, (action) => send({ type: 'INCIDENT_ACTION', incidentId, action }));
      Overlay.setIncident(incidentId);
      sendResponse({ shown: true });
      return;
    }
    if (msg.type === 'INCIDENT_RESOLVED') {
      if (page.incidentId && page.incidentId === msg.incidentId) {
        resolveLocally(msg.action);
        Overlay.hide();
      } else if (Overlay.currentIncident() === msg.incidentId) {
        Overlay.hide();
      }
      return;
    }
    if (msg.type === 'OVERLAY_CSS') {
      Overlay.setCss(msg.css);
    }
  });

  // Overlay stylesheet is read by the service worker (no web_accessible_resources
  // needed, so pages cannot fingerprint the extension by probing its files).
  if (IS_TOP) send({ type: 'GET_OVERLAY_CSS' }).then((r) => { if (r && r.css) Overlay.setCss(r.css); });

  startObserving();
})();
