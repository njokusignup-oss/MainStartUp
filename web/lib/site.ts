/**
 * Every outbound link on the site lives here. Fill these in as each piece goes live;
 * until then, CTAs fall back to a pre-filled email to `contactEmail` so no button is dead.
 */
export const site = {
  name: 'CredentialGuard',
  contactEmail: 'hello@example.com',
  /** Chrome Web Store listing, once published. */
  chromeStoreUrl: '',
  /** Team trial / checkout page (e.g. Stripe Checkout or a signup form). */
  teamSignupUrl: '',
  /** Admin portal login. */
  adminPortalUrl: '',
  /** Public docs (setup guides for Google Admin Console & Intune live in the repo README). */
  docsUrl: 'https://github.com/njokusignup-oss/MainStartUp/tree/claude/blissful-feynman-5lp8jw/credentialguard#enterprise-deployment',
  securityUrl: 'https://github.com/njokusignup-oss/MainStartUp/tree/claude/blissful-feynman-5lp8jw/credentialguard#how-it-works',
};

const mailto = (subject: string, body = '') =>
  `mailto:${site.contactEmail}?subject=${encodeURIComponent(subject)}${body ? `&body=${encodeURIComponent(body)}` : ''}`;

export const links = {
  install: site.chromeStoreUrl || mailto('Notify me when CredentialGuard launches', 'Please let me know when CredentialGuard is available in the Chrome Web Store.'),
  team: site.teamSignupUrl || mailto('CredentialGuard team trial',
    'Company:\nNumber of employees:\nIdentity provider (Okta / Entra ID / Google Workspace / other):\nDevice management (Google Admin / Intune / Jamf / other):\n'),
  msp: mailto('CredentialGuard MSP / partner program', 'Company:\nNumber of client seats under management:\n'),
  admin: site.adminPortalUrl || mailto('CredentialGuard admin portal access'),
  contact: mailto('Hello'),
  docs: site.docsUrl,
  security: site.securityUrl,
};

export const isExternal = (href: string) => /^(https?:|mailto:)/.test(href);
