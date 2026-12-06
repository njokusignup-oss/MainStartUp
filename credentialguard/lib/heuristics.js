/*
 * CredentialGuard — real-time phishing heuristics engine.
 *
 * Pure and synchronous: given a page context it returns a risk assessment.
 * No network access, no page DOM access (the content script collects the
 * context). This keeps the engine unit-testable and identical in Consumer and
 * Business mode.
 */
(function (root) {
  'use strict';

  const req = (name, path) => root[name] || (typeof require === 'function' ? require(path) : null);
  const D = req('CGDomain', './domain.js');
  const B = req('CGBrands', './brands.js');

  const SEVERITY_RANK = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };

  // Code -> default severity. Content script adds PASSWORD_REUSE / CORPORATE_PASSWORD_REUSE (critical).
  const SIGNALS = {
    INSECURE_HTTP: 'medium',
    IP_ADDRESS_HOST: 'high',
    PRIVATE_IP_HOST: 'low',
    PUNYCODE_HOMOGRAPH: 'high',
    INTERNATIONALIZED_DOMAIN: 'medium',
    LOOKALIKE_DOMAIN: 'high',
    BRAND_IMPERSONATION: 'high',
    BRAND_CONTENT_MISMATCH: 'medium',
    SUSPICIOUS_KEYWORD: 'medium',
    SUSPICIOUS_TLD: 'low',
    EXTERNAL_FORM_ACTION: 'medium',
    INSECURE_FORM_ACTION: 'medium',
    EXFIL_FORM_ACTION: 'high',
    EXFIL_SCRIPT_ENDPOINT: 'high',
    NEW_DOMAIN: 'low',
    LOCAL_FILE_PAGE: 'high',
    BLOB_OR_DATA_URL: 'high'
  };

  // Endpoints commonly used by phishing kits to exfiltrate credentials.
  const EXFIL_HOST_PATTERNS = [
    /(^|\.)api\.telegram\.org$/, /(^|\.)webhook\.site$/, /(^|\.)pipedream\.net$/, /(^|\.)requestbin\.(net|com)$/,
    /(^|\.)requestcatcher\.com$/, /(^|\.)formspree\.io$/, /(^|\.)getform\.io$/, /(^|\.)formsubmit\.co$/,
    /(^|\.)submit-form\.com$/, /(^|\.)formcarry\.com$/, /(^|\.)usebasin\.com$/, /(^|\.)burpcollaborator\.net$/,
    /(^|\.)oast\.(fun|live|me|online|pro|site)$/, /(^|\.)interact\.sh$/, /(^|\.)hooks\.slack\.com$/,
    /(^|\.)ngrok(-free)?\.(io|app)$/, /(^|\.)trycloudflare\.com$/, /(^|\.)000webhostapp\.com$/
  ];
  const EXFIL_URL_PATTERNS = [
    /^https?:\/\/(ptb\.|canary\.)?discord(app)?\.com\/api\/webhooks\//i,
    /^https?:\/\/script\.google\.com\/macros\//i,
    /^https?:\/\/api\.telegram\.org\/bot/i
  ];
  // Indicators searched in inline <script> text.
  const EXFIL_SCRIPT_RE = /api\.telegram\.org\/bot|discord(?:app)?\.com\/api\/webhooks|webhook\.site\/|hooks\.slack\.com\/services|script\.google\.com\/macros\/s\//i;

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------
  const CONFUSABLES = {
    // Cyrillic
    'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'з': '3', 'і': 'i', 'ї': 'i', 'ј': 'j', 'к': 'k', 'м': 'm', 'н': 'h',
    'о': 'o', 'р': 'p', 'с': 'c', 'т': 't', 'у': 'y', 'х': 'x', 'ѕ': 's', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'ӏ': 'l',
    'һ': 'h', 'ү': 'y', 'ɡ': 'g', 'ь': 'b', 'п': 'n',
    // Greek
    'α': 'a', 'β': 'b', 'ε': 'e', 'η': 'n', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u',
    'χ': 'x', 'γ': 'y', 'ω': 'w',
    // Armenian / misc
    'օ': 'o', 'ս': 'u', 'հ': 'h', 'ց': 'g', 'զ': 'q', 'ı': 'i', 'ł': 'l', 'ø': 'o', 'đ': 'd', 'ħ': 'h', 'ŀ': 'l'
  };

  function scriptOf(ch) {
    const cp = ch.codePointAt(0);
    if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a) || (cp >= 0xc0 && cp <= 0x24f)) return 'latin';
    if (cp >= 0x400 && cp <= 0x52f) return 'cyrillic';
    if (cp >= 0x370 && cp <= 0x3ff) return 'greek';
    if (cp >= 0x530 && cp <= 0x58f) return 'armenian';
    if (cp < 0x80) return 'common';
    return 'other';
  }

  /** Map a Unicode label onto an ASCII "skeleton" for confusable comparison. */
  function skeleton(label) {
    let out = '';
    for (const ch of String(label).toLowerCase()) {
      if (CONFUSABLES[ch]) { out += CONFUSABLES[ch]; continue; }
      const base = ch.normalize('NFKD').replace(/[̀-ͯ]/g, '');
      out += base;
    }
    return out;
  }

  function hasMixedScripts(label) {
    const scripts = new Set();
    for (const ch of label) {
      const s = scriptOf(ch);
      if (s !== 'common') scripts.add(s);
    }
    return scripts.has('latin') && (scripts.has('cyrillic') || scripts.has('greek') || scripts.has('armenian'));
  }

  const LEET_L = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '9': 'g' };
  const LEET_I = Object.assign({}, LEET_L, { '1': 'i' });
  function deLeet(s, map) {
    return s.replace(/[0-9]/g, (c) => map[c] || c).replace(/rn/g, 'm').replace(/vv/g, 'w');
  }

  function levenshtein(a, b, max) {
    if (Math.abs(a.length - b.length) > max) return max + 1;
    let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      let rowMin = i;
      for (let j = 1; j <= b.length; j++) {
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
        if (cur[j] < rowMin) rowMin = cur[j];
      }
      if (rowMin > max) return max + 1;
      prev = cur;
    }
    return prev[b.length];
  }

  /** Hostname split into labels (without public suffix) and finer tokens. */
  function hostParts(host) {
    const reg = D.getRegistrableDomain(host);
    const suffix = D.getPublicSuffix(host);
    const withoutSuffix = suffix && host.endsWith('.' + suffix) ? host.slice(0, -(suffix.length + 1)) : host;
    const labels = withoutSuffix.split('.').filter(Boolean);
    const regLabel = reg.slice(0, reg.length - (suffix ? suffix.length + 1 : 0));
    const tokens = withoutSuffix.split(/[.\-_]+|(?<=[a-z])(?=\d)|(?<=\d)(?=[a-z])/).filter(Boolean);
    return { reg, suffix, labels, regLabel, tokens };
  }

  function keywordHit(parts, kw, mode) {
    if (mode === 'sub') return parts.labels.some((l) => l.replace(/[-_]/g, '').includes(kw));
    if (mode === 'prefix') return parts.tokens.some((t) => t.startsWith(kw));
    return parts.tokens.some((t) => t === kw);
  }

  function isOfficialFor(brand, host) {
    const reg = D.getRegistrableDomain(host);
    if ((brand.domains || []).some((d) => D.hostMatches(host, d) && D.getRegistrableDomain(d) === reg)) return true;
    return (brand.domainPatterns || []).some((re) => re.test(reg));
  }

  function findOfficialBrand(host, brands) {
    return brands.find((b) => isOfficialFor(b, host)) || null;
  }

  function buildBrandList(cfg) {
    const list = B.BRANDS.slice();
    const orgKeywords = (cfg && cfg.protectedBrandKeywords) || [];
    if (orgKeywords.length) {
      list.unshift({
        key: 'org',
        label: (cfg.orgName || 'your organization'),
        keywords: orgKeywords.map((k) => [String(k).toLowerCase().replace(/[^a-z0-9]/g, ''), 'sub']).filter((k) => k[0].length >= 3),
        domains: (cfg.approvedDomains || []).slice(),
        text: orgKeywords.map((k) => String(k).toLowerCase())
      });
    }
    return list;
  }

  function isPrivateIPv4(host) {
    const m = host.split('.').map(Number);
    return m[0] === 10 || (m[0] === 172 && m[1] >= 16 && m[1] <= 31) || (m[0] === 192 && m[1] === 168) ||
      (m[0] === 169 && m[1] === 254) || (m[0] === 100 && m[1] >= 64 && m[1] <= 127);
  }
  function isLoopback(host) {
    const h = host.replace(/^\[|\]$/g, '');
    return h === 'localhost' || h.endsWith('.localhost') || /^127\./.test(h) || h === '::1';
  }

  function safeUrl(u, base) {
    try { return new URL(u, base); } catch (_) { return null; }
  }

  // ---------------------------------------------------------------------------
  // Main entry point
  // ---------------------------------------------------------------------------
  /**
   * @param {object} ctx
   *   url            string  — URL of the frame containing the password field
   *   title          string  — document.title (optional)
   *   formActions    string[]— resolved action URLs of forms containing password fields
   *   inlineScriptHit boolean— content script found an exfil indicator in inline scripts
   *   firstSeenAt    number  — ms epoch the registrable domain was first observed (optional)
   *   installedAt    number  — ms epoch the extension was installed (optional)
   *   now            number
   * @param {object} cfg
   *   trustedDomains, approvedDomains, protectedBrandKeywords, orgName
   */
  function assess(ctx, cfg) {
    cfg = cfg || {};
    const now = ctx.now || Date.now();
    let url = safeUrl(ctx.url);
    const result = {
      level: 'none', signals: [], brand: null, host: '', unicodeHost: '', registrableDomain: '',
      trusted: false, trustedBy: null, officialBrand: null
    };
    if (!url) return result;

    const signals = [];
    const add = (code, detail, extra) => {
      if (!signals.some((s) => s.code === code)) signals.push(Object.assign({ code, severity: SIGNALS[code], detail }, extra || {}));
    };

    if (url.protocol === 'file:') {
      add('LOCAL_FILE_PAGE', 'This login page was opened from a file on your computer (often an email attachment). Real services never ask you to sign in from a downloaded file.');
      return finalize(result, signals);
    }
    if (url.protocol === 'blob:' || url.protocol === 'data:') {
      add('BLOB_OR_DATA_URL', 'This login page was generated in your browser from hidden data instead of being loaded from a real website — a technique used to evade security filters.');
      const inner = url.protocol === 'blob:' ? safeUrl(url.pathname) : null;
      if (!inner) return finalize(result, signals);
      url = inner; // analyse the creator origin as well
    }

    const host = D.normalizeHost(url.hostname);
    result.host = host;
    result.unicodeHost = D.toUnicodeHost(host);
    result.registrableDomain = D.getRegistrableDomain(host);
    if (!host) return finalize(result, signals);

    // 1. Explicit trust always wins (admin approved list, user allowlist, home domains).
    const trustedBy = D.matchesAny(host, cfg.trustedDomains || []);
    if (trustedBy) { result.trusted = true; result.trustedBy = trustedBy; return result; }

    if (isLoopback(host)) return result; // local development servers

    const brands = buildBrandList(cfg);
    const official = findOfficialBrand(host, brands);
    if (official) { result.officialBrand = official.key; return result; }

    const parts = hostParts(host);
    const shownHost = result.unicodeHost;

    // 2. Transport
    if (url.protocol === 'http:') {
      // Router/NAS admin pages on the LAN are routinely plain HTTP; keep that informational.
      const lan = D.isIPv4(host) && isPrivateIPv4(host);
      add('INSECURE_HTTP', `This page is not encrypted (http://). Anything you type, including your password, can be read by others on the network.`, lan ? { severity: 'low' } : null);
    }

    // 3. Raw IP host
    if (D.isIPAddress(host)) {
      if (D.isIPv4(host) && isPrivateIPv4(host)) {
        add('PRIVATE_IP_HOST', `This page is addressed by a private network IP (${host}).`);
      } else {
        add('IP_ADDRESS_HOST', `This page uses a raw IP address (${host}) instead of a domain name. Legitimate sign-in pages virtually never do this.`);
      }
    }

    // 4. Punycode / IDN homographs
    const idnLabels = host.split('.').filter((l) => l.startsWith('xn--'));
    let idnBrand = null;
    if (idnLabels.length) {
      const uniLabels = result.unicodeHost.split('.');
      const skel = uniLabels.map(skeleton).join('.');
      const skelParts = hostParts(skel);
      idnBrand = brands.find((b) => b.keywords.some(([kw, mode]) => keywordHit(skelParts, kw, mode))) || null;
      const mixed = uniLabels.some(hasMixedScripts);
      if (idnBrand) {
        add('PUNYCODE_HOMOGRAPH', `The address "${shownHost}" uses look-alike international characters to imitate ${idnBrand.label}. Its real form is ${host}.`, { brand: idnBrand.key });
      } else if (mixed) {
        add('PUNYCODE_HOMOGRAPH', `The address "${shownHost}" mixes characters from different alphabets, a common trick to imitate a familiar domain (real form: ${host}).`);
      } else {
        add('INTERNATIONALIZED_DOMAIN', `The address uses international characters ("${shownHost}", encoded as ${host}). Make sure this is the site you expect.`);
      }
    }

    // 5. Brand impersonation (brand keyword in a hostname it does not own)
    let brand = idnBrand;
    const hostBrand = brands.find((b) => b.keywords.some(([kw, mode]) => keywordHit(parts, kw, mode)));
    if (hostBrand) {
      brand = brand || hostBrand;
      add('BRAND_IMPERSONATION', `The address contains "${hostBrand.label}", but ${parts.reg} is not an official ${hostBrand.label} domain.`, { brand: hostBrand.key });
    }

    // 6. Look-alike (typosquat / leetspeak) domains
    if (!hostBrand && !idnBrand) {
      const joined = parts.labels.join('.');
      const variants = [deLeet(joined, LEET_L), deLeet(joined, LEET_I)].filter((v) => v !== joined);
      let lookalike = null;
      for (const v of variants) {
        const vParts = hostParts(v + (parts.suffix ? '.' + parts.suffix : ''));
        lookalike = brands.find((b) => b.keywords.some(([kw, mode]) => keywordHit(vParts, kw, mode)));
        if (lookalike) break;
      }
      if (!lookalike) {
        outer: for (const b of brands) {
          for (const [kw, mode] of b.keywords) {
            if (mode === 'exact' || kw.length < 6) continue;
            for (const t of parts.tokens) {
              if (t !== kw && t.length >= 5 && levenshtein(t, kw, 1) <= 1) { lookalike = b; break outer; }
            }
          }
        }
      }
      if (lookalike) {
        brand = lookalike;
        add('LOOKALIKE_DOMAIN', `"${parts.reg}" is a look-alike of a ${lookalike.label} address (misspelled or using swapped characters such as 0 for o).`, { brand: lookalike.key });
      }
    }

    // 7. Generic lure keywords in the registrable label
    const regTokens = parts.regLabel.split(/[-_]+|(?<=[a-z])(?=\d)/).filter(Boolean);
    const lure = B.LURE_KEYWORDS.find((kw) => regTokens.includes(kw) || (kw.length >= 6 && parts.regLabel.replace(/-/g, '').includes(kw)));
    if (lure) {
      add('SUSPICIOUS_KEYWORD', `The domain name ${parts.reg} contains the word "${lure}", which is typical of credential-phishing sites.`);
    }

    // 8. Suspicious TLD
    const tld = host.split('.').pop();
    if (B.SUSPICIOUS_TLDS.has(tld)) add('SUSPICIOUS_TLD', `The domain ends in ".${tld}", a top-level domain heavily abused for phishing.`);

    // 9. Brand named in the page title but not in an official domain
    const title = String(ctx.title || '').toLowerCase();
    if (title) {
      const titleBrand = brands.find((b) => (b.text || []).some((w) => new RegExp('(^|[^a-z])' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^a-z])').test(title)));
      if (titleBrand) {
        brand = brand || titleBrand;
        add('BRAND_CONTENT_MISMATCH', `The page presents itself as ${titleBrand.label}, but it is hosted on ${parts.reg}.`, { brand: titleBrand.key });
      }
    }

    // 10. Form action analysis
    for (const raw of ctx.formActions || []) {
      const a = safeUrl(raw, url.href);
      if (!a) continue;
      if (a.protocol === 'mailto:') {
        add('EXFIL_FORM_ACTION', 'The login form emails whatever you type to an unknown address.');
        continue;
      }
      if (a.protocol !== 'http:' && a.protocol !== 'https:') continue;
      const ah = D.normalizeHost(a.hostname);
      if (EXFIL_URL_PATTERNS.some((re) => re.test(a.href)) || EXFIL_HOST_PATTERNS.some((re) => re.test(ah))) {
        add('EXFIL_FORM_ACTION', `The login form sends your credentials to ${ah}, a service commonly used by phishing kits (e.g. Telegram/Discord bots or webhook collectors).`);
        continue;
      }
      if (url.protocol === 'https:' && a.protocol === 'http:') {
        add('INSECURE_FORM_ACTION', `The login form submits your password unencrypted to ${ah}.`);
      }
      const aReg = D.getRegistrableDomain(ah);
      if (aReg && aReg !== parts.reg && !D.matchesAny(ah, cfg.trustedDomains || []) && !findOfficialBrand(ah, brands)) {
        add('EXTERNAL_FORM_ACTION', `The login form sends your password to a different website (${aReg}) than the one you are on.`);
      }
    }
    if (ctx.inlineScriptHit) {
      add('EXFIL_SCRIPT_ENDPOINT', 'Code on this page is wired to send data to a Telegram/Discord bot or webhook collector, a hallmark of phishing kits.');
    }

    // 11. Newly observed domain (ignored during the first days after install,
    //     when every domain is "new").
    const installedLongEnough = ctx.installedAt && now - ctx.installedAt > 3 * 86400e3;
    if (installedLongEnough && ctx.firstSeenAt && now - ctx.firstSeenAt < 86400e3) {
      add('NEW_DOMAIN', `You have never visited ${parts.reg} before today.`);
    }

    result.brand = brand ? { key: brand.key, label: brand.label } : null;
    return finalize(result, signals);
  }

  function finalize(result, signals) {
    let rank = 0;
    for (const s of signals) rank = Math.max(rank, SEVERITY_RANK[s.severity]);
    const codes = new Set(signals.map((s) => s.code));
    const mediums = signals.filter((s) => s.severity === 'medium').length;
    // Escalation rules
    if (rank < SEVERITY_RANK.high) {
      if (mediums >= 2) rank = SEVERITY_RANK.high;
      if (codes.has('NEW_DOMAIN') && (codes.has('EXTERNAL_FORM_ACTION') || codes.has('INSECURE_FORM_ACTION') || codes.has('BRAND_CONTENT_MISMATCH'))) rank = SEVERITY_RANK.high;
      if (codes.has('SUSPICIOUS_TLD') && codes.has('SUSPICIOUS_KEYWORD')) rank = SEVERITY_RANK.high;
    }
    result.signals = signals.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
    result.level = Object.keys(SEVERITY_RANK).find((k) => SEVERITY_RANK[k] === rank);
    return result;
  }

  function scriptTextLooksExfil(text) { return EXFIL_SCRIPT_RE.test(String(text || '')); }

  /** Label for a "home" domain, used in reuse alerts ("your Microsoft 365 password"). */
  function labelForDomain(host, cfg) {
    const brand = findOfficialBrand(D.normalizeHost(host), buildBrandList(cfg || {}));
    if (brand && brand.key !== 'org') return brand.label;
    return D.getRegistrableDomain(host) || host;
  }

  const api = {
    SIGNALS, SEVERITY_RANK, assess, skeleton, hasMixedScripts, levenshtein, scriptTextLooksExfil,
    labelForDomain, findOfficialBrand, buildBrandList
  };
  root.CGHeuristics = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : self);
