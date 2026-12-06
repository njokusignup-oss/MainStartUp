/* CredentialGuard — popup (Consumer and Business views). */
'use strict';

const $ = (id) => document.getElementById(id);
let state = null;

function send(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
      if (resp && resp.ok === false && resp.error) return reject(new Error(resp.error));
      resolve(resp);
    });
  });
}

function showError(err) {
  const el = $('error');
  el.textContent = err ? (err.message || String(err)) : '';
  el.hidden = !err;
}

async function act(msg) {
  showError(null);
  try {
    await send(msg);
    await refresh();
  } catch (e) {
    showError(e);
  }
}

function el(tag, props, children) {
  const n = document.createElement(tag);
  Object.assign(n, props || {});
  for (const c of [].concat(children || [])) if (c != null) n.append(c);
  return n;
}

function fmtDate(ts) {
  if (!ts) return '';
  return new Date(ts).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

function renderList(ul, items, { empty, title, sub, onRemove, removeLabel }) {
  ul.replaceChildren();
  if (!items.length) {
    ul.append(el('li', { className: 'empty', textContent: empty }));
    return;
  }
  for (const item of items) {
    const main = el('div', { className: 'main' }, [
      el('div', { className: 'title', textContent: title(item) }),
      sub ? el('div', { className: 'sub', textContent: sub(item) }) : null
    ]);
    const li = el('li', null, [main]);
    if (onRemove) {
      const btn = el('button', { className: 'remove', textContent: '×', title: removeLabel || 'Remove' });
      btn.setAttribute('aria-label', `${removeLabel || 'Remove'} ${title(item)}`);
      btn.addEventListener('click', () => onRemove(item));
      li.append(btn);
    }
    ul.append(li);
  }
}

// ---------------------------------------------------------------------------
// Consumer view
// ---------------------------------------------------------------------------
function renderConsumer(s) {
  $('consumer-view').hidden = false;
  $('business-view').hidden = true;
  $('managed-badge').hidden = true;

  const on = s.protectionEnabled;
  $('protection-toggle').checked = on;
  $('status-line').textContent = on ? 'Protection is ON' : 'Protection is OFF';
  $('status-line').className = 'status-line ' + (on ? 'on' : 'off');

  $('blocked-count').textContent = s.stats.blocked || 0;
  $('fp-count').textContent = s.fingerprints.length;
  $('trusted-count').textContent = s.userTrustedDomains.length;

  // Current site
  const t = s.activeTab;
  const siteCard = $('current-site');
  if (!t || !t.supported) {
    siteCard.hidden = true;
  } else {
    siteCard.hidden = false;
    $('site-host').textContent = t.host;
    $('site-status').textContent = t.isHome
      ? 'Home Domain — passwords you sign in with here are protected.'
      : t.isTrusted ? 'Trusted by you — no warnings on this site.'
        : 'Monitored — phishing checks and password-reuse protection active.';
    $('add-home-current').hidden = t.isHome;
    $('trust-current').hidden = t.isTrusted;
    $('add-home-current').onclick = () => act({ type: 'ADD_HOME_DOMAIN', domain: t.host });
    $('trust-current').onclick = () => act({ type: 'ADD_TRUSTED', domain: t.registrableDomain });
  }

  renderList($('fp-list'), s.fingerprints, {
    empty: 'None yet. Add a Home Domain, then sign in there once.',
    title: (f) => `${f.label} password`,
    sub: (f) => `Learned on ${f.homeDomain} · ${fmtDate(s.fingerprintDates[f.id])}`,
    removeLabel: 'Stop protecting',
    onRemove: (f) => act({ type: 'REMOVE_FINGERPRINT', id: f.id })
  });
  $('clear-fps').hidden = !s.fingerprints.length;

  renderList($('home-list'), s.homeDomains, {
    empty: 'No home domains yet.',
    title: (d) => d,
    sub: (d) => {
      const n = s.fingerprints.filter((f) => f.homeDomain === d).length;
      return n ? `${n} protected password${n === 1 ? '' : 's'}` : 'Sign in here once to protect your password';
    },
    onRemove: (d) => {
      if (confirm(`Remove ${d}? Its protected password fingerprints will be deleted.`)) act({ type: 'REMOVE_HOME_DOMAIN', domain: d });
    }
  });

  renderList($('trusted-list'), s.userTrustedDomains, {
    empty: 'No trusted domains.',
    title: (d) => d,
    onRemove: (d) => act({ type: 'REMOVE_TRUSTED', domain: d })
  });
}

// ---------------------------------------------------------------------------
// Business view
// ---------------------------------------------------------------------------
function renderBusiness(s) {
  $('consumer-view').hidden = true;
  $('business-view').hidden = false;
  $('welcome').hidden = true;
  const org = (s.policy && s.policy.orgName) || 'your organization';

  const badge = $('managed-badge');
  badge.hidden = false;
  badge.textContent = `Managed by ${org}`;
  badge.title = `Managed by ${org}`;
  $('status-line').textContent = 'Protection is ON (managed)';
  $('status-line').className = 'status-line on';

  $('b-blocked-count').textContent = s.stats.blocked || 0;
  $('b-fp-count').textContent = s.fingerprints.filter((f) => f.corporate).length;

  const t = s.activeTab;
  const reportBtn = $('report-btn');
  if (t && t.supported) {
    $('report-target').textContent = `Report ${t.host} to your IT security team.`;
    reportBtn.disabled = false;
  } else {
    $('report-target').textContent = 'Open the suspicious page in this tab, then report it.';
    reportBtn.disabled = true;
  }
  reportBtn.onclick = async () => {
    const out = $('report-result');
    reportBtn.disabled = true;
    out.className = '';
    out.textContent = 'Sending…';
    try {
      await send({ type: 'REPORT_PAGE' });
      out.className = 'ok';
      out.textContent = '✓ Reported. Thank you — IT has been notified.';
    } catch (e) {
      out.className = 'err';
      out.textContent = e.message;
      reportBtn.disabled = false;
    }
  };

  renderList($('approved-list'), s.approvedDomains, {
    empty: 'No approved domains configured.',
    title: (d) => d
  });

  $('exceptions-card').hidden = !(s.allowUserBypass && s.userTrustedDomains.length);
  renderList($('exceptions-list'), s.userTrustedDomains, {
    empty: '',
    title: (d) => d,
    onRemove: (d) => act({ type: 'REMOVE_TRUSTED', domain: d })
  });

  const errBox = $('policy-errors');
  errBox.hidden = !(s.policyErrors && s.policyErrors.length);
  errBox.textContent = (s.policyErrors || []).join(' ');

  $('b-foot').textContent = `Managed Mode · ${org}` + (s.pendingTelemetry ? ` · ${s.pendingTelemetry} event(s) queued` : '');
}

// ---------------------------------------------------------------------------
async function refresh() {
  try {
    state = await send({ type: 'GET_POPUP_STATE' });
  } catch (e) {
    showError(e);
    return;
  }
  if (state.mode === 'business') renderBusiness(state);
  else renderConsumer(state);
}

function wireConsumer() {
  $('protection-toggle').addEventListener('change', (e) => act({ type: 'SET_PROTECTION', enabled: e.target.checked }));
  $('clear-fps').addEventListener('click', () => {
    if (confirm('Delete all protected password fingerprints?')) act({ type: 'CLEAR_FINGERPRINTS' });
  });
  const bindForm = (formId, inputId, type) => {
    $(formId).addEventListener('submit', async (e) => {
      e.preventDefault();
      const input = $(inputId);
      const domain = self.CGDomain.normalizeDomainEntry(input.value);
      if (!domain) { showError(new Error('Enter a valid domain, e.g. example.com')); return; }
      await act({ type, domain });
      input.value = '';
    });
  };
  bindForm('home-form', 'home-input', 'ADD_HOME_DOMAIN');
  bindForm('trusted-form', 'trusted-input', 'ADD_TRUSTED');
}

document.addEventListener('DOMContentLoaded', () => {
  const params = new URLSearchParams(location.search);
  if (params.get('welcome')) {
    document.body.classList.add('page');
    $('welcome').hidden = false;
  }
  wireConsumer();
  refresh();
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'managed' || (area === 'local' && (changes.cg_config_rev || changes.cg_stats || changes.cg_runtime))) refresh();
  });
});
