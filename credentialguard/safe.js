'use strict';
const params = new URLSearchParams(location.search);
const domain = (params.get('d') || '').slice(0, 253);
if (domain) document.getElementById('domain').textContent = domain;
const reasons = (params.get('r') || '').split(',').filter((r) => /^[A-Z_]{3,40}$/.test(r));
if (reasons.length) document.getElementById('reasons').textContent = 'Flagged for: ' + reasons.map((r) => r.replace(/_/g, ' ').toLowerCase()).join(' · ');
document.getElementById('close').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'CLOSE_SELF' }, () => { void chrome.runtime.lastError; });
});
document.getElementById('newtab').addEventListener('click', (e) => {
  e.preventDefault();
  chrome.tabs.update({ url: 'chrome://newtab' });
});
