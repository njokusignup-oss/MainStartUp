# CredentialGuard marketing site

Next.js (App Router) + Tailwind CSS v4 + lucide-react, exported as a static site.

```bash
npm install
npm run dev     # http://localhost:3000
npm run build   # static output in out/
```

## Wiring up the buttons

Every CTA reads from `lib/site.ts`. Until a URL is set there, the button falls back to an email to `contactEmail`.

| Field | Used by |
| --- | --- |
| `chromeStoreUrl` | "Add to Chrome" buttons |
| `teamSignupUrl` | "Protect Your Team", "Deploy for Teams", team trial |
| `adminPortalUrl` | "Admin Login" |
| `contactEmail` | Contact, MSP partnerships, fallbacks |

## Deploying

`.github/workflows/pages.yml` builds this folder and publishes it to GitHub Pages on every push that touches `web/`.
One-time setup: repository Settings → Pages → Source: **GitHub Actions**.
For Vercel or Netlify, set the project root to `web/`; no other config is needed.
