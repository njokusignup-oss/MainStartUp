import type { Metadata } from 'next';
import Link from 'next/link';
import { ArrowLeft } from 'lucide-react';
import { Logo } from '@/components/Logo';
import { links } from '@/lib/site';

export const metadata: Metadata = {
  title: 'Privacy Policy — CredentialGuard',
  description: 'How the CredentialGuard Chrome extension handles your data. Your passwords never leave your browser.',
};

function H2({ children }: { children: React.ReactNode }) {
  return <h2 className="mt-12 text-xl font-semibold tracking-tight text-ink">{children}</h2>;
}

export default function PrivacyPage() {
  return (
    <>
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex h-16 max-w-3xl items-center justify-between px-5">
          <Link href="/" aria-label="CredentialGuard home"><Logo /></Link>
          <Link href="/" className="inline-flex items-center gap-1.5 text-sm text-slate-600 hover:text-ink">
            <ArrowLeft className="h-4 w-4" aria-hidden="true" /> Back to home
          </Link>
        </div>
      </header>

      <main className="mx-auto max-w-3xl px-5 py-16 text-[15px] leading-relaxed text-slate-700 [&_li]:mt-2 [&_p]:mt-4 [&_strong]:text-ink [&_ul]:mt-4 [&_ul]:list-disc [&_ul]:pl-5">
        <h1 className="text-4xl font-semibold tracking-tight text-ink">Privacy Policy</h1>
        <p className="text-slate-500">Effective date: December 6, 2026</p>
        <p>
          This policy explains what the CredentialGuard browser extension does with your information. In short: <strong>your passwords never leave
          your browser</strong>, and when you install it for personal use, the extension sends nothing to anyone.
        </p>

        <div className="mt-8 rounded-xl border border-emerald-200 bg-emerald-50 p-5">
          <p className="!mt-0 font-semibold text-ink">Zero-knowledge local hashing</p>
          <p className="!mt-1">
            To recognise a protected password, CredentialGuard keeps only the first 16 bits of a salted SHA-256 hash, together with the password's
            length. The salt is a random value generated on your device and never transmitted. A 16-bit fragment is deliberately far too small to
            recover or confirm your password, and it is never sent anywhere.
          </p>
        </div>

        <H2>1. What the extension does on your device</H2>
        <p>
          On pages that contain a password field, the extension checks the address, the login form's destination and the page title for signs of
          phishing. It also checks what you type into password fields so it can block a protected password from being entered on the wrong site.
          All of these checks run locally in your browser.
        </p>

        <H2>2. Information stored on your device</H2>
        <ul>
          <li><strong>Password fingerprints</strong>: a 16-bit salted-hash fragment and length for each password you protect.</li>
          <li><strong>A random salt</strong>: makes fingerprints unique to your device.</li>
          <li><strong>Your settings</strong>: Home Domains and Trusted Domains lists.</li>
          <li><strong>Domains where you have seen a login form</strong>, with the date first seen, used to recognise brand-new sites. Kept up to 180 days.</li>
          <li><strong>A count of blocked attempts</strong>, shown to you in the toolbar.</li>
        </ul>
        <p>The extension never stores or transmits your passwords, in any form, to us or anyone else.</p>

        <H2>3. Personal use: nothing is sent</H2>
        <p>
          When you install CredentialGuard yourself, it makes no network requests of its own. There is no account, no analytics and no
          advertising, and we receive no data from personal users.
        </p>

        <H2>4. Use at work (managed by your organization)</H2>
        <p>
          If your employer deploys CredentialGuard through Chrome enterprise policy, the extension shows &ldquo;Managed by [organization]&rdquo;. When it
          blocks a high-risk login attempt, or you report a page, it sends a security event to a server chosen by your organization. It may also
          send one to your organization's Slack. The event contains:
        </p>
        <ul>
          <li>The flagged page address (site and path; query strings and fragments are removed unless your organization turns that off)</li>
          <li>Reason codes for the block (for example &ldquo;look-alike domain&rdquo;) and the action you took</li>
          <li>Your Chrome profile email address, unless your organization turns this off</li>
          <li>A random installation ID, extension version, timestamp and your organization's ID</li>
        </ul>
        <p>
          The event <strong>never</strong> includes your password, any hash or fingerprint of it, your browsing history or page contents. Your
          organization controls that data under its own policies.
        </p>

        <H2>5. Permissions</H2>
        <ul>
          <li><strong>Access to websites</strong>: to detect password fields and phishing signals on pages you visit.</li>
          <li><strong>Storage</strong>: to keep the on-device data above.</li>
          <li><strong>Tabs / active tab</strong>: to show the current site in the popup and to take you to a safe page when you choose &ldquo;Leave This Site Safely&rdquo;.</li>
          <li><strong>Alarms</strong>: for routine local housekeeping.</li>
          <li><strong>Identity (email)</strong>: used only in managed workplace installs, to attach your work email to security events.</li>
        </ul>

        <H2>6. Chrome Web Store user data policy</H2>
        <p>
          CredentialGuard's use of information complies with the Chrome Web Store User Data Policy, including the Limited Use requirements. We do
          not sell user data, use it for advertising or creditworthiness, or transfer it except as described in section 4 at your
          organization's direction.
        </p>

        <H2>7. Your choices</H2>
        <p>
          You can view and delete protected-password fingerprints, Home Domains and Trusted Domains at any time from the toolbar popup.
          Uninstalling the extension deletes all of its on-device data.
        </p>

        <H2>8. Changes and contact</H2>
        <p>
          If this policy changes, we&rsquo;ll update the effective date above. Questions? <a href={links.contact} className="font-medium text-ink underline underline-offset-4">Contact us</a>.
        </p>
      </main>
    </>
  );
}
