/*
 * CredentialGuard — tamper-resistant in-page warning.
 *
 * Defences against a hostile page:
 *   - Closed Shadow DOM: page scripts cannot query, restyle or click into it.
 *   - Rendered with <dialog>.showModal(): the dialog lives in the browser's
 *     *top layer*, above every page element regardless of z-index, and makes
 *     the rest of the page inert (no clicks, no focus, no typing).
 *   - Host element has a random tag name and `!important` inline styles (which
 *     beat any author stylesheet), and a MutationObserver re-attaches /
 *     re-opens it if the page removes or hides it.
 *   - Escape cannot dismiss it; all text is set with textContent (no HTML
 *     injection from attacker-controlled hostnames).
 */
(function (root) {
  'use strict';

  let cssText = null;
  let host = null;
  let dialog = null;
  let guard = null;
  let incident = null;

  const HOST_STYLE = [
    ['all', 'initial'], ['display', 'block'], ['position', 'fixed'], ['inset', '0'], ['width', '0'], ['height', '0'],
    ['z-index', '2147483647'], ['visibility', 'visible'], ['opacity', '1'], ['pointer-events', 'auto'],
    ['contain', 'none'], ['filter', 'none'], ['transform', 'none'], ['clip-path', 'none']
  ];

  const FALLBACK_CSS = `
    dialog{all:initial;display:block;box-sizing:border-box;max-width:560px;width:calc(100vw - 32px);margin:auto;padding:28px;
      border-radius:16px;background:#fff;color:#111;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
      box-shadow:0 24px 80px rgba(0,0,0,.45);position:fixed;inset:0;height:fit-content;max-height:calc(100vh - 32px);overflow:auto}
    dialog::backdrop{background:rgba(10,10,20,.72)}
    .badge{display:inline-block;padding:4px 10px;border-radius:999px;background:#b91c1c;color:#fff;font-weight:700;font-size:12px}
    h1{font-size:22px;margin:14px 0 8px} button{font:inherit;padding:12px 16px;border-radius:10px;border:1px solid #ccc;cursor:pointer;margin:6px 6px 0 0}
    .primary{background:#15803d;color:#fff;border-color:#15803d;font-weight:700}`;

  function applyHostStyle(el) {
    for (const [k, v] of HOST_STYLE) el.style.setProperty(k, v, 'important');
  }

  function h(tag, props, children) {
    const el = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v == null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (const c of [].concat(children || [])) {
      if (c == null || c === false) continue;
      el.append(c.nodeType ? c : document.createTextNode(String(c)));
    }
    return el;
  }

  function svgIcon(severity) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('class', 'icon');
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', 'M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3z');
    p.setAttribute('class', 'shield');
    const mark = document.createElementNS(ns, 'path');
    mark.setAttribute('d', severity === 'medium' ? 'M12 7v6m0 3v.01' : 'M9 9l6 6m0-6-6 6');
    mark.setAttribute('class', 'mark');
    svg.append(p, mark);
    return svg;
  }

  function build(model, handlers) {
    const sev = ['critical', 'high', 'medium'].includes(model.severity) ? model.severity : 'high';
    const titleId = 'cg-t', descId = 'cg-d';

    const explanation = h('p', { class: 'explanation', id: descId });
    for (const [kind, text] of model.explanation || []) {
      explanation.append(kind === 'strong' ? h('strong', { text: String(text) }) : document.createTextNode(String(text)));
    }

    const reasons = (model.reasons || []).filter((r) => r && r.detail);
    const reasonList = reasons.length
      ? h('details', { class: 'reasons', open: reasons.length <= 3 }, [
        h('summary', { text: `Why this page was flagged (${reasons.length})` }),
        h('ul', null, reasons.map((r) => h('li', null, [h('span', { class: 'code', text: r.code.replace(/_/g, ' ') }), h('span', { text: r.detail })])))
      ])
      : null;

    let busy = false;
    const once = (fn) => () => { if (busy) return; busy = true; setButtonsDisabled(true); Promise.resolve(fn()).finally(() => { busy = false; setButtonsDisabled(false); }); };

    const leave = h('button', { class: 'btn primary', type: 'button', onclick: once(handlers.onLeave) }, 'Leave This Site Safely');
    const actions = [leave];

    if (model.allowContinue) {
      actions.push(h('button', { class: 'btn secondary', type: 'button', onclick: once(handlers.onContinue) }, 'Continue to this site'));
    }
    if (model.allowTrust) {
      // Two-step confirmation for high/critical blocks to defeat habituated clicking.
      // (Not `disabled` during the delay: that would drop keyboard focus.)
      let armedAt = sev === 'medium' ? 1 : 0;
      const trust = h('button', { class: 'btn ghost', type: 'button' }, 'I Trust This Site (Allowlist Domain)');
      trust.addEventListener('click', () => {
        if (!armedAt) {
          armedAt = Date.now();
          trust.textContent = `Confirm: always trust ${model.host}`;
          trust.classList.add('armed');
          return;
        }
        if (Date.now() - armedAt < 800) return; // ignore double-clicks
        once(handlers.onTrust)();
      });
      actions.push(trust);
    }

    const footerText = model.mode === 'business' && model.orgName
      ? `CredentialGuard · Managed by ${model.orgName}`
      : 'CredentialGuard · Checked locally on this device';

    const card = h('div', { class: 'card' }, [
      h('div', { class: 'top' }, [svgIcon(sev), h('span', { class: 'badge', text: model.badge || 'High Risk' })]),
      h('h1', { id: titleId, text: model.title || 'Password entry blocked' }),
      explanation,
      model.cleared ? h('p', { class: 'cleared' }, [h('span', { class: 'tick', text: '✓' }), 'What you typed was cleared. Nothing was sent from this field.']) : null,
      reasonList,
      h('div', { class: 'actions' }, actions),
      model.mode === 'business' && !model.allowTrust
        ? h('p', { class: 'policy', text: 'Your organization does not allow bypassing this warning. If you believe this is a mistake, contact IT.' })
        : null,
      h('p', { class: 'footer', text: footerText })
    ]);

    const d = h('dialog', { class: `cg sev-${sev}`, role: 'alertdialog', 'aria-modal': 'true', 'aria-labelledby': titleId, 'aria-describedby': descId }, card);
    d.addEventListener('cancel', (e) => e.preventDefault()); // Esc does not dismiss
    d.addEventListener('close', () => { if (dialog === d && host && host.isConnected) reopen(); });

    function setButtonsDisabled(v) { for (const b of d.querySelectorAll('button')) b.disabled = v; }
    d._focusTarget = leave;
    return d;
  }

  function reopen() {
    if (!dialog) return;
    try { if (!dialog.open) dialog.showModal(); } catch (_) { dialog.setAttribute('open', ''); }
  }

  function mount() {
    const parent = document.documentElement || document;
    if (!host.isConnected) parent.append(host);
    applyHostStyle(host);
    reopen();
  }

  function show(model, handlers) {
    hide();
    host = document.createElement('cg-shield-' + Math.random().toString(36).slice(2, 10));
    const shadow = host.attachShadow({ mode: 'closed' });
    const css = cssText || FALLBACK_CSS;
    try {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(css);
      shadow.adoptedStyleSheets = [sheet];
    } catch (_) {
      shadow.append(h('style', { text: css }));
    }
    dialog = build(model, handlers || {});
    shadow.append(dialog);
    mount();
    try { dialog._focusTarget.focus({ preventScroll: true }); } catch (_) { /* ignore */ }

    // Self-healing: re-attach if the page removes/hides us.
    guard = new MutationObserver(() => {
      if (!host) return;
      if (!host.isConnected || host.getAttribute('style') === null || host.style.getPropertyPriority('display') !== 'important') mount();
      else if (dialog && !dialog.open) reopen();
    });
    guard.observe(document.documentElement || document, { childList: true, subtree: false, attributes: false });
    guard.observe(host, { attributes: true });
  }

  function hide() {
    if (guard) { guard.disconnect(); guard = null; }
    const d = dialog, el = host;
    dialog = null; host = null; incident = null;
    if (d) { try { d.close(); } catch (_) { /* ignore */ } }
    if (el) el.remove();
  }

  const api = {
    show, hide,
    isOpen: () => !!dialog,
    setCss: (css) => { if (typeof css === 'string' && css) cssText = css; },
    setIncident: (id) => { incident = id; },
    currentIncident: () => incident
  };
  root.CGOverlay = api;
})(globalThis);
