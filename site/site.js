// Wires every button on the page to the settings in config.js.
(function () {
  'use strict';
  var cfg = window.CG_SITE || {};
  var email = cfg.contactEmail || '';
  var mailto = function (subject, body) {
    return 'mailto:' + email + '?subject=' + encodeURIComponent(subject) + (body ? '&body=' + encodeURIComponent(body) : '');
  };

  document.querySelectorAll('[data-install]').forEach(function (a) {
    if (cfg.chromeStoreUrl) {
      a.href = cfg.chromeStoreUrl;
      a.target = '_blank';
      a.rel = 'noopener';
    } else {
      // Not on the Chrome Web Store yet: collect launch interest instead.
      a.href = mailto('Notify me when CredentialGuard launches', 'Please let me know when CredentialGuard is available in the Chrome Web Store.');
      a.textContent = a.classList.contains('btn-sm') ? 'Get notified' : 'Get notified at launch';
    }
  });

  document.querySelectorAll('[data-demo]').forEach(function (a) {
    a.href = mailto('CredentialGuard demo request',
      'Company:\nNumber of employees:\nIdentity provider (Okta / Entra ID / Google Workspace / other):\nDevice management (Google Admin / Intune / Jamf / other):\n');
  });

  document.querySelectorAll('[data-contact]').forEach(function (a) { a.href = mailto('Hello'); });
  document.querySelectorAll('[data-company]').forEach(function (el) { if (cfg.companyName) el.textContent = cfg.companyName; });
  var y = document.getElementById('year');
  if (y) y.textContent = new Date().getFullYear();
})();
