# CredentialGuard landing page

Static site (no build step): `index.html`, `privacy.html`, `styles.css`, `site.js`, `assets/`.

- **Edit links in one place:** `config.js` sets the Chrome Web Store URL and contact email. Until `chromeStoreUrl` is set, "Add to Chrome" buttons become "Get notified at launch" email links.
- **Preview locally:** open `index.html` in a browser, or run `python3 -m http.server -d site 8000`.
- **Deploy:** `.github/workflows/pages.yml` publishes this folder to GitHub Pages on every push that touches `site/`. One-time setup: repo Settings > Pages > Source: "GitHub Actions".
- **Screenshots** in `assets/` are real captures from the extension's end-to-end test (`E2E_DSF=2 node credentialguard/test/e2e/run.js`).
- `privacy.html` is the privacy policy URL the Chrome Web Store listing requires.
