'use client';

import { useState } from 'react';
import { ArrowRight, Bell, Building2, Globe, Puzzle, KeyRound, LogIn, ShieldCheck, Upload, User } from 'lucide-react';
import { links } from '@/lib/site';

type Audience = 'personal' | 'company';

const STEPS: Record<Audience, { icon: typeof Globe; title: string; body: string }[]> = {
  personal: [
    { icon: Puzzle, title: 'Add to Chrome', body: '1-click install from the Chrome Web Store. No account, no sign-up.' },
    { icon: LogIn, title: 'Log into your main accounts', body: 'CredentialGuard locally hashes fingerprints of your primary passwords. They never leave your device.' },
    { icon: ShieldCheck, title: 'Browse worry-free', body: 'Get an instant visual warning if you ever start typing those passwords on a fake site.' },
  ],
  company: [
    { icon: Globe, title: 'Create your workspace', body: "Add your company's approved SSO and SaaS domains: Okta, Entra ID, Google Workspace and the rest." },
    { icon: Upload, title: 'Push via Google Admin or Intune', body: 'Copy-paste our pre-built JSON policy to deploy silently across every employee browser.' },
    { icon: Bell, title: 'Get real-time alerts', body: 'Receive instant Slack alerts and audit logs whenever an employee is shielded from a phishing page.' },
  ],
};

export function Onboarding() {
  const [audience, setAudience] = useState<Audience>('personal');
  const steps = STEPS[audience];

  return (
    <div>
      <div role="tablist" aria-label="Who is CredentialGuard for?" className="mx-auto flex w-fit rounded-full border border-slate-200 bg-white p-1 shadow-sm">
        {([
          ['personal', 'For Myself', User],
          ['company', 'For My Company', Building2],
        ] as const).map(([key, label, Icon]) => {
          const active = audience === key;
          return (
            <button
              key={key}
              role="tab"
              type="button"
              aria-selected={active}
              aria-controls="onboarding-steps"
              onClick={() => setAudience(key)}
              className={`flex items-center gap-2 rounded-full px-5 py-2 text-sm font-medium transition ${
                active ? 'bg-ink text-white shadow' : 'text-slate-600 hover:text-ink'
              }`}
            >
              <Icon className="h-4 w-4" aria-hidden="true" />
              {label}
            </button>
          );
        })}
      </div>

      <ol id="onboarding-steps" role="tabpanel" key={audience} className="mt-12 grid gap-5 md:grid-cols-3">
        {steps.map((s, i) => (
          <li key={s.title} className="animate-pop relative rounded-xl border border-slate-200 bg-white p-6 shadow-sm" style={{ animationDelay: `${i * 60}ms` }}>
            <div className="flex items-center justify-between">
              <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-slate-100 text-ink">
                <s.icon className="h-5 w-5" aria-hidden="true" />
              </span>
              <span className="font-mono text-xs text-slate-400">0{i + 1}</span>
            </div>
            <h3 className="mt-5 font-semibold">{s.title}</h3>
            <p className="mt-1.5 text-sm leading-relaxed text-slate-600">{s.body}</p>
          </li>
        ))}
      </ol>

      <div className="mt-8 text-center">
        <a
          href={audience === 'personal' ? links.install : links.team}
          className="inline-flex items-center gap-2 text-sm font-semibold text-ink underline-offset-4 hover:underline"
        >
          {audience === 'personal' ? (
            <><KeyRound className="h-4 w-4" aria-hidden="true" /> Install the free extension</>
          ) : (
            <><Building2 className="h-4 w-4" aria-hidden="true" /> Start your 14-day team trial</>
          )}
          <ArrowRight className="h-4 w-4" aria-hidden="true" />
        </a>
      </div>
    </div>
  );
}
