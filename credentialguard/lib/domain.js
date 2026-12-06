/*
 * CredentialGuard — domain utilities: registrable domain (eTLD+1), allowlist
 * matching, IP detection and RFC 3492 Punycode decoding.
 *
 * The extension ships no network-fetched Public Suffix List (consumer mode is
 * 100% offline), so we embed the multi-label suffixes that matter most for
 * phishing: country second-level domains and, critically, free hosting
 * platforms where *every subdomain is attacker-controlled*
 * (e.g. `microsoft-login.web.app` must resolve to its own registrable domain,
 * never to `web.app`).
 */
(function (root) {
  'use strict';

  const MULTI_LABEL_SUFFIXES = new Set([
    // Country second-level domains
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'ltd.uk', 'plc.uk', 'me.uk', 'net.uk', 'nhs.uk', 'police.uk',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'id.au', 'asn.au',
    'co.nz', 'org.nz', 'net.nz', 'govt.nz', 'ac.nz',
    'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp', 'ad.jp', 'ed.jp', 'gr.jp', 'lg.jp',
    'co.kr', 'or.kr', 'ne.kr', 'go.kr', 'ac.kr',
    'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
    'com.mx', 'org.mx', 'gob.mx', 'net.mx', 'edu.mx',
    'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'firm.in', 'gen.in', 'ind.in',
    'co.za', 'org.za', 'gov.za', 'ac.za', 'net.za',
    'com.sg', 'edu.sg', 'gov.sg', 'org.sg', 'net.sg',
    'com.hk', 'org.hk', 'gov.hk', 'edu.hk', 'net.hk',
    'com.tw', 'org.tw', 'gov.tw', 'edu.tw', 'net.tw',
    'com.tr', 'gov.tr', 'org.tr', 'net.tr', 'edu.tr',
    'com.ar', 'gob.ar', 'org.ar', 'net.ar',
    'com.co', 'gov.co', 'org.co', 'net.co',
    'com.pe', 'gob.pe', 'com.ve', 'com.ec', 'com.uy', 'com.py', 'com.bo',
    'co.il', 'org.il', 'gov.il', 'ac.il',
    'co.id', 'or.id', 'go.id', 'ac.id', 'web.id',
    'com.my', 'gov.my', 'org.my', 'edu.my',
    'com.ph', 'gov.ph', 'org.ph',
    'com.vn', 'gov.vn', 'net.vn',
    'com.ua', 'gov.ua', 'org.ua', 'net.ua',
    'com.pl', 'net.pl', 'org.pl', 'gov.pl',
    'co.th', 'ac.th', 'go.th', 'in.th', 'or.th',
    'com.eg', 'gov.eg', 'com.sa', 'gov.sa', 'com.pk', 'gov.pk', 'com.ng', 'gov.ng',
    'co.ke', 'or.ke', 'go.ke', 'com.gh', 'co.tz', 'co.ug',
    'com.qa', 'gov.qa', 'com.kw', 'com.bh', 'com.om', 'co.ae', 'gov.ae', 'ac.ae',
    'gv.at', 'co.at', 'or.at', 'com.es', 'gob.es', 'org.es', 'com.pt', 'gov.pt', 'com.gr', 'gov.gr',
    'com.ru', 'org.ru', 'net.ru', 'msk.ru', 'spb.ru', 'com.by',
    // Free hosting / user-content platforms (attacker-controlled subdomains)
    'github.io', 'gitlab.io', 'netlify.app', 'vercel.app', 'pages.dev', 'workers.dev', 'herokuapp.com',
    'azurewebsites.net', 'azurestaticapps.net', 'cloudapp.net', 'web.app', 'firebaseapp.com', 'appspot.com',
    'blogspot.com', 'wixsite.com', 'weebly.com', 'glitch.me', 'repl.co', 'replit.app', 'replit.dev',
    'onrender.com', 'ngrok.io', 'ngrok-free.app', 'ngrok.app', 'trycloudflare.com', 'cloudfront.net',
    'r2.dev', 'fly.dev', 'surge.sh', 'neocities.org', '000webhostapp.com', 'square.site', 'framer.website',
    'framer.app', 'webflow.io', 'godaddysites.com', 'myshopify.com', 'carrd.co', 'notion.site',
    'sites.google.com', 'storage.googleapis.com', 'web.core.windows.net', 'blob.core.windows.net',
    's3.amazonaws.com', 'amplifyapp.com', 'deno.dev', 'run.app', 'cprapid.com', 'translate.goog',
    'dweb.link', 'ipfs.io', 'w3s.link', 'typedream.app', 'wordpress.com', 'tumblr.com', 'bitbucket.io'
  ]);

  const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

  function stripBrackets(host) {
    return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  }

  function isIPv4(host) { return IPV4_RE.test(host); }
  function isIPv6(host) { const h = stripBrackets(host); return h.includes(':') && /^[0-9a-f:.]+$/i.test(h); }
  function isIPAddress(host) { return isIPv4(host) || isIPv6(host); }

  function normalizeHost(host) {
    return String(host || '').trim().toLowerCase().replace(/\.+$/, '');
  }

  /** Registrable domain (eTLD+1). IP addresses are returned unchanged. */
  function getRegistrableDomain(hostname) {
    const host = normalizeHost(hostname);
    if (!host) return '';
    if (isIPAddress(host)) return host;
    const labels = host.split('.');
    if (labels.length <= 2) return host;
    for (const n of [3, 2]) { // longest suffix first
      if (labels.length > n && MULTI_LABEL_SUFFIXES.has(labels.slice(-n).join('.'))) {
        return labels.slice(-(n + 1)).join('.');
      }
    }
    return labels.slice(-2).join('.');
  }

  /** The public-suffix part of a host (best effort). */
  function getPublicSuffix(hostname) {
    const reg = getRegistrableDomain(hostname);
    const i = reg.indexOf('.');
    return i === -1 ? '' : reg.slice(i + 1);
  }

  /**
   * Normalise an admin- or user-supplied allowlist entry:
   *   "https://Login.Example.com/path" -> "login.example.com"
   *   "*.example.com"                  -> "example.com"
   * Returns '' for invalid input.
   */
  function normalizeDomainEntry(entry) {
    let s = String(entry || '').trim().toLowerCase();
    if (!s) return '';
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
    s = s.split(/[/?#]/)[0];
    s = s.replace(/^\*\./, '').replace(/^\.+/, '');
    if (s.startsWith('[')) {
      const end = s.indexOf(']');
      s = end === -1 ? '' : s.slice(0, end + 1);
    } else {
      s = s.replace(/:\d+$/, '');
    }
    s = s.replace(/\.+$/, '');
    if (!s || s.length > 253) return '';
    if (!/^[a-z0-9.\-_[\]:]+$/.test(s)) return '';
    if (!isIPAddress(s) && !s.includes('.') && s !== 'localhost') return '';
    return s;
  }

  /** True when `host` equals `pattern` or is a subdomain of it. */
  function hostMatches(host, pattern) {
    const h = normalizeHost(host);
    const p = normalizeDomainEntry(pattern);
    if (!h || !p) return false;
    if (h === p) return true;
    // A bare public suffix ("web.app", "co.uk") must never match its
    // subdomains: those are owned by unrelated (possibly hostile) parties.
    if (MULTI_LABEL_SUFFIXES.has(p) || !p.includes('.')) return false;
    return h.endsWith('.' + p);
  }

  function matchesAny(host, patterns) {
    if (!patterns) return null;
    for (const p of patterns) if (hostMatches(host, p)) return p;
    return null;
  }

  function uniqueDomains(list) {
    const out = [];
    const seen = new Set();
    for (const raw of list || []) {
      const d = normalizeDomainEntry(raw);
      if (d && !seen.has(d)) { seen.add(d); out.push(d); }
    }
    return out;
  }

  // ---------------------------------------------------------------------------
  // RFC 3492 Punycode (decode only — we only need to *inspect* IDN labels).
  // ---------------------------------------------------------------------------
  const BASE = 36, T_MIN = 1, T_MAX = 26, SKEW = 38, DAMP = 700, INITIAL_BIAS = 72, INITIAL_N = 128;

  function adapt(delta, numPoints, firstTime) {
    let k = 0;
    delta = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    for (; delta > ((BASE - T_MIN) * T_MAX) >> 1; k += BASE) delta = Math.floor(delta / (BASE - T_MIN));
    return Math.floor(k + ((BASE - T_MIN + 1) * delta) / (delta + SKEW));
  }

  function basicToDigit(cp) {
    if (cp >= 0x30 && cp <= 0x39) return cp - 22;
    if (cp >= 0x41 && cp <= 0x5a) return cp - 0x41;
    if (cp >= 0x61 && cp <= 0x7a) return cp - 0x61;
    return BASE;
  }

  /** Decode a single Punycode payload (without the "xn--" prefix). Throws on bad input. */
  function punycodeDecode(input) {
    const output = [];
    let n = INITIAL_N, i = 0, bias = INITIAL_BIAS;
    let basic = input.lastIndexOf('-');
    if (basic < 0) basic = 0;
    for (let j = 0; j < basic; j++) {
      const cp = input.charCodeAt(j);
      if (cp >= 0x80) throw new RangeError('non-basic code point');
      output.push(cp);
    }
    for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
      const oldi = i;
      for (let w = 1, k = BASE; ; k += BASE) {
        if (idx >= input.length) throw new RangeError('truncated punycode');
        const digit = basicToDigit(input.charCodeAt(idx++));
        if (digit >= BASE) throw new RangeError('bad punycode digit');
        i += digit * w;
        const t = k <= bias ? T_MIN : k >= bias + T_MAX ? T_MAX : k - bias;
        if (digit < t) break;
        w *= BASE - t;
        if (w > 0x7fffffff) throw new RangeError('overflow');
      }
      const out = output.length + 1;
      bias = adapt(i - oldi, out, oldi === 0);
      n += Math.floor(i / out);
      i %= out;
      if (n > 0x10ffff) throw new RangeError('overflow');
      output.splice(i++, 0, n);
    }
    return String.fromCodePoint(...output);
  }

  /** Convert an ASCII (A-label) hostname to Unicode. Undecodable labels are kept as-is. */
  function toUnicodeHost(hostname) {
    return normalizeHost(hostname).split('.').map((label) => {
      if (!label.startsWith('xn--')) return label;
      try { return punycodeDecode(label.slice(4)); } catch (_) { return label; }
    }).join('.');
  }

  const api = {
    MULTI_LABEL_SUFFIXES,
    isIPv4, isIPv6, isIPAddress, normalizeHost,
    getRegistrableDomain, getPublicSuffix, normalizeDomainEntry, hostMatches, matchesAny, uniqueDomains,
    punycodeDecode, toUnicodeHost
  };
  root.CGDomain = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : self);
