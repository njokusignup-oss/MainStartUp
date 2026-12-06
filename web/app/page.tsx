import Link from 'next/link';
import {
  ArrowRight, BadgeCheck, Ban, Bell, Building2, Check, Download, EyeOff, Fingerprint, KeyRound, Landmark, Layers,
  Lock, Mail, Radar, ServerOff, ShieldCheck, Sparkles, User, Users, Wallet, Zap,
} from 'lucide-react';
import { HeroDemo } from '@/components/HeroDemo';
import { Onboarding } from '@/components/Onboarding';
import { Logo, LogoMark } from '@/components/Logo';
import { links } from '@/lib/site';

/* ---------------------------------------------------------------- primitives */

function Button({ href, children, variant = 'primary', className = '' }: { href: string; children: React.ReactNode; variant?: 'primary' | 'secondary' | 'ghost'; className?: string }) {
  const styles = {
    primary: 'bg-ink text-white shadow-sm hover:bg-slate-800',
    secondary: 'border border-slate-200 bg-white text-ink shadow-sm hover:border-slate-300 hover:bg-slate-50',
    ghost: 'text-slate-600 hover:text-ink',
  }[variant];
  return (
    <a
      href={href}
      className={`inline-flex items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-semibold transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ink ${styles} ${className}`}
    >
      {children}
    </a>
  );
}

function SectionHeader({ eyebrow, title, children }: { eyebrow: string; title: React.ReactNode; children?: React.ReactNode }) {
  return (
    <div className="mx-auto max-w-3xl text-center">
      <p className="font-mono text-xs font-medium uppercase tracking-widest text-slate-500">{eyebrow}</p>
      <h2 className="mt-3 text-balance text-3xl font-semibold tracking-tight sm:text-4xl">{title}</h2>
      {children && <p className="mt-4 text-pretty text-lg leading-relaxed text-slate-600">{children}</p>}
    </div>
  );
}

function CheckItem({ children }: { children: React.ReactNode }) {
  return (
    <li className="flex gap-3 text-sm leading-relaxed text-slate-700">
      <Check className="mt-0.5 h-4 w-4 shrink-0 text-safe" aria-hidden="true" />
      <span>{children}</span>
    </li>
  );
}

/* ---------------------------------------------------------------- sections */

function Nav() {
  const items = [
    ['How It Works', '#how-it-works'],
    ['Consumer vs. Business', '#plans'],
    ['Pricing', '#pricing'],
    ['Security & Privacy', '#security'],
  ];
  return (
    <header className="sticky top-0 z-40 border-b border-slate-200/80 bg-white/80 backdrop-blur-lg">
      <div className="mx-auto flex h-16 max-w-7xl items-center gap-3 px-4 sm:gap-6 sm:px-5">
        <Link href="/" aria-label="CredentialGuard home"><Logo /></Link>
        <nav aria-label="Main" className="mx-auto hidden items-center gap-6 whitespace-nowrap lg:flex">
          {items.map(([label, href]) => (
            <a key={href} href={href} className="text-sm text-slate-600 transition hover:text-ink">{label}</a>
          ))}
        </nav>
        <div className="ml-auto flex items-center gap-2 lg:ml-0">
          <a href={links.admin} className="hidden whitespace-nowrap px-2 text-sm text-slate-600 transition hover:text-ink sm:block">Admin Login</a>
          <Button href={links.team} variant="secondary" className="whitespace-nowrap max-md:hidden lg:max-xl:hidden">Deploy for Teams</Button>
          <Button href={links.install} className="whitespace-nowrap max-sm:px-3"><span className="sm:hidden">Add to Chrome</span><span className="hidden sm:inline">Add to Chrome — Free</span></Button>
        </div>
      </div>
    </header>
  );
}

function Hero() {
  return (
    <section className="relative overflow-hidden border-b border-slate-200 bg-white">
      <div
        className="pointer-events-none absolute inset-0 opacity-60 [background-image:linear-gradient(to_right,#f1f5f9_1px,transparent_1px),linear-gradient(to_bottom,#f1f5f9_1px,transparent_1px)] [background-size:44px_44px] [mask-image:radial-gradient(ellipse_at_top,black_30%,transparent_70%)]"
        aria-hidden="true"
      />
      <div className="relative mx-auto grid max-w-6xl grid-cols-1 items-center gap-14 px-5 pb-24 pt-16 lg:grid-cols-[1.05fr_1fr] lg:pt-24">
        <div>
          <span className="inline-flex max-w-full flex-wrap items-center gap-2 rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-medium text-slate-600 shadow-sm">
            <span className="h-1.5 w-1.5 rounded-full bg-safe" aria-hidden="true" />
            Manifest V3 • Zero-Knowledge Architecture • Chrome &amp; Edge
          </span>
          <h1 className="mt-6 text-balance text-4xl font-semibold leading-[1.05] tracking-tight sm:text-5xl lg:text-[3.6rem]">
            Stop Phishing Before You Finish Typing Your Password.
          </h1>
          <p className="mt-6 max-w-xl text-pretty text-lg leading-relaxed text-slate-600">
            CredentialGuard detects fake login pages and warns you the instant you start typing a sensitive password on an unverified site, before anything is submitted to the attacker.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Button href={links.install} className="px-5 py-3 text-[15px]">
              <Download className="h-4 w-4" aria-hidden="true" /> Add to Chrome — It&rsquo;s Free
            </Button>
            <Button href="#plans" variant="secondary" className="px-5 py-3 text-[15px]">
              <Users className="h-4 w-4" aria-hidden="true" /> Protect Your Team ($1/user/mo)
            </Button>
          </div>
          <ul className="mt-8 flex flex-wrap gap-x-6 gap-y-2 text-sm text-slate-500">
            <li className="flex items-center gap-1.5"><ServerOff className="h-4 w-4" aria-hidden="true" /> Runs 100% on-device</li>
            <li className="flex items-center gap-1.5"><EyeOff className="h-4 w-4" aria-hidden="true" /> No keystroke logging</li>
            <li className="flex items-center gap-1.5"><Zap className="h-4 w-4" aria-hidden="true" /> No account needed</li>
          </ul>
        </div>
        <HeroDemo />
      </div>
    </section>
  );
}

function SoWhat() {
  const cards = [
    {
      icon: KeyRound,
      title: 'Password managers are passive',
      body: 'Managers like 1Password and Bitwarden won’t autofill on a fake site. But if a convincing phishing email tricks you into manually typing your password, they stay silent.',
    },
    {
      icon: Sparkles,
      title: 'AI phishing beats blocklists',
      body: 'Brand-new look-alike domains spun up minutes ago slip past traditional URL blocklists. CredentialGuard inspects the login form and your password fingerprint in real time, so a domain that has never been seen before still gets caught.',
    },
    {
      icon: Layers,
      title: 'Enterprise-grade protection without the bloat',
      body: 'Chrome Enterprise Premium charges $6/user/month for heavy DLP suites most SMBs never use. Get universal password-reuse protection across Google, Microsoft 365, Okta and banking logins for $1/user/month.',
    },
  ];
  return (
    <section id="why" className="mx-auto max-w-6xl px-5 py-24">
      <SectionHeader eyebrow="The gap" title="Password Managers Don’t Stop Human Error. Enterprise Suites Cost $6+/Seat." />
      <div className="mt-14 grid gap-5 md:grid-cols-3">
        {cards.map((c) => (
          <article key={c.title} className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
            <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-slate-100">
              <c.icon className="h-5 w-5" aria-hidden="true" />
            </span>
            <h3 className="mt-5 font-semibold">{c.title}</h3>
            <p className="mt-2 text-sm leading-relaxed text-slate-600">{c.body}</p>
          </article>
        ))}
      </div>

      <div id="security" className="mt-10 flex flex-col gap-6 rounded-2xl border border-emerald-200 bg-gradient-to-br from-emerald-50 to-white p-8 sm:flex-row sm:items-center">
        <span className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl bg-white shadow-sm ring-1 ring-emerald-200">
          <Fingerprint className="h-7 w-7 text-safe" aria-hidden="true" />
        </span>
        <div className="flex-1">
          <p className="text-lg font-semibold tracking-tight">Your passwords never leave your browser.</p>
          <p className="mt-1 text-slate-600">
            CredentialGuard compares salted SHA-256 hash prefixes locally on your device. There's no plaintext storage and no keystroke logging.
          </p>
        </div>
        <div className="flex shrink-0 flex-col gap-2 text-sm">
          <Link href="/privacy/" className="inline-flex items-center gap-1 font-semibold text-emerald-700 hover:underline">
            Privacy policy <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
          <a href={links.security} className="inline-flex items-center gap-1 font-semibold text-emerald-700 hover:underline">
            Security architecture <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </a>
        </div>
      </div>

      <div className="mt-16 grid gap-x-10 gap-y-6 sm:grid-cols-2 lg:grid-cols-4">
        {[
          [Radar, 'Look-alike domains', 'micros0ft, paypa1, and fake-alphabet (Cyrillic) addresses.'],
          [Ban, 'Credential exfiltration', 'Forms posting to Telegram bots, Discord webhooks or another site.'],
          [Lock, 'Password reuse', 'Your protected password typed anywhere it doesn’t belong.'],
          [BadgeCheck, 'Brand impersonation', 'Microsoft, Google, Okta, PayPal, banks and 25+ more brands.'],
        ].map(([Icon, title, body]) => {
          const I = Icon as typeof Radar;
          return (
            <div key={title as string} className="flex gap-3">
              <I className="mt-0.5 h-5 w-5 shrink-0 text-slate-400" aria-hidden="true" />
              <div>
                <p className="text-sm font-semibold">{title as string}</p>
                <p className="mt-1 text-sm text-slate-500">{body as string}</p>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function Plans() {
  return (
    <section id="plans" className="border-y border-slate-200 bg-white">
      <div className="mx-auto max-w-6xl px-5 py-24">
        <SectionHeader eyebrow="Consumer vs. Business" title="One lightweight extension. Two modes.">
          The same extension runs privately on your laptop, or under central policy across your whole company. It switches automatically when IT deploys it.
        </SectionHeader>
        <div className="mt-14 grid gap-6 lg:grid-cols-2">
          <div className="flex flex-col rounded-2xl border border-slate-200 bg-canvas p-8">
            <div className="flex items-center gap-3">
              <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-white ring-1 ring-slate-200"><User className="h-5 w-5" aria-hidden="true" /></span>
              <div>
                <h3 className="font-semibold">For Individuals</h3>
                <p className="text-sm text-slate-500">Free forever</p>
              </div>
            </div>
            <ul className="mt-6 flex-1 space-y-3">
              <CheckItem>Protects personal banking, email and crypto passwords <span className="inline-flex gap-1 align-middle text-slate-400"><Landmark className="h-3.5 w-3.5" aria-hidden="true" /><Mail className="h-3.5 w-3.5" aria-hidden="true" /><Wallet className="h-3.5 w-3.5" aria-hidden="true" /></span></CheckItem>
              <CheckItem>Real-time fake login form &amp; look-alike domain alerts</CheckItem>
              <CheckItem>100% local execution, with zero data sent to any server</CheckItem>
            </ul>
            <Button href={links.install} variant="secondary" className="mt-8 w-full py-3">
              <Download className="h-4 w-4" aria-hidden="true" /> Install Free Chrome Extension
            </Button>
          </div>

          <div className="flex flex-col rounded-2xl border border-ink bg-ink p-8 text-white shadow-xl">
            <div className="flex items-center gap-3">
              <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-white/10 ring-1 ring-white/20"><Building2 className="h-5 w-5" aria-hidden="true" /></span>
              <div>
                <h3 className="font-semibold">For Teams &amp; SMBs</h3>
                <p className="text-sm text-slate-400">$29/mo for 25 seats, then $1/user/mo</p>
              </div>
            </div>
            <ul className="mt-6 flex-1 space-y-3 [&_li]:text-slate-200">
              <CheckItem>Prevents employees from reusing work SSO passwords on external sites</CheckItem>
              <CheckItem>3-minute silent deployment via Google Admin Console or Microsoft Intune</CheckItem>
              <CheckItem>Instant Slack &amp; Teams webhooks when a phishing attempt is blocked</CheckItem>
              <CheckItem>Exportable SOC 2 &amp; cyber-insurance compliance logs</CheckItem>
            </ul>
            <a
              href={links.team}
              className="mt-8 inline-flex w-full items-center justify-center gap-2 rounded-lg bg-safe px-4 py-3 text-sm font-semibold text-white shadow-sm transition hover:bg-emerald-600"
            >
              Start 14-Day Team Trial <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </a>
          </div>
        </div>
      </div>
    </section>
  );
}

function Pricing() {
  const tiers = [
    {
      name: 'Consumer',
      price: '$0',
      unit: 'forever',
      blurb: 'For individuals protecting their own accounts.',
      features: ['Unlimited local phishing heuristics', 'Up to 5 protected password fingerprints', 'Custom trusted-domain allowlist', 'Runs 100% on your device'],
      cta: 'Add to Chrome — Free',
      href: links.install,
      featured: false,
    },
    {
      name: 'Team Starter',
      price: '$29',
      unit: '/month',
      blurb: 'Includes up to 25 users, then $1/user/month. Or $10/user/year billed annually.',
      features: ['Managed Chrome policies', 'Unlimited corporate SSO protection', 'Slack / Teams incident alerts', 'CSV / PDF audit exports'],
      cta: 'Start 14-Day Team Trial',
      href: links.team,
      featured: true,
    },
    {
      name: 'MSP / Partner',
      price: '$0.75',
      unit: '/user/month',
      blurb: '100-seat minimum. Built for Managed Service Providers.',
      features: ['Multi-tenant admin console', 'Per-client policies & reporting', 'Everything in Team Starter'],
      cta: 'Talk to Partnerships',
      href: links.msp,
      featured: false,
    },
  ];
  return (
    <section id="pricing" className="mx-auto max-w-6xl px-5 py-24">
      <SectionHeader eyebrow="Pricing" title="Transparent pricing. No sales call required.">
        Free for individuals. Teams pay a dollar a seat, not six.
      </SectionHeader>
      <div className="mt-14 grid items-start gap-6 lg:grid-cols-3">
        {tiers.map((t) => (
          <div
            key={t.name}
            className={`relative flex flex-col rounded-2xl border bg-white p-7 ${t.featured ? 'border-ink shadow-xl ring-1 ring-ink lg:-mt-4 lg:pb-11' : 'border-slate-200 shadow-sm'}`}
          >
            {t.featured && (
              <span className="absolute -top-3 left-7 rounded-full bg-safe px-3 py-1 text-xs font-semibold text-white">Most Popular</span>
            )}
            <h3 className="font-semibold">{t.name}</h3>
            <p className="mt-4 flex items-baseline gap-1">
              <span className="text-4xl font-semibold tracking-tight">{t.price}</span>
              <span className="text-sm text-slate-500">{t.unit}</span>
            </p>
            <p className="mt-2 min-h-[3rem] text-sm text-slate-500">{t.blurb}</p>
            <ul className="mt-6 flex-1 space-y-3">
              {t.features.map((f) => <CheckItem key={f}>{f}</CheckItem>)}
            </ul>
            <Button href={t.href} variant={t.featured ? 'primary' : 'secondary'} className="mt-8 w-full py-3">{t.cta}</Button>
          </div>
        ))}
      </div>
    </section>
  );
}

function NowWhat() {
  return (
    <section id="how-it-works" className="border-t border-slate-200 bg-white">
      <div className="mx-auto max-w-6xl px-5 py-24">
        <SectionHeader eyebrow="How it works" title="Protected in Under 2 Minutes." />
        <div className="mt-10">
          <Onboarding />
        </div>
      </div>
    </section>
  );
}

function FinalCta() {
  return (
    <section className="px-5 py-24">
      <div className="relative mx-auto max-w-5xl overflow-hidden rounded-3xl bg-ink px-8 py-16 text-center text-white shadow-2xl sm:px-16">
        <div className="pointer-events-none absolute -top-24 left-1/2 h-64 w-[40rem] -translate-x-1/2 rounded-full bg-safe/20 blur-3xl" aria-hidden="true" />
        <ShieldCheck className="relative mx-auto h-10 w-10 text-safe" aria-hidden="true" />
        <h2 className="relative mx-auto mt-5 max-w-2xl text-balance text-3xl font-semibold tracking-tight sm:text-4xl">
          Don&rsquo;t Wait for a Compromised Password to Take Phishing Seriously.
        </h2>
        <div className="relative mt-9 flex flex-wrap justify-center gap-3">
          <a href={links.install} className="inline-flex items-center gap-2 rounded-lg bg-white px-5 py-3 text-sm font-semibold text-ink transition hover:bg-slate-100">
            <Download className="h-4 w-4" aria-hidden="true" /> Add to Chrome — Free
          </a>
          <a href={links.team} className="inline-flex items-center gap-2 rounded-lg bg-safe px-5 py-3 text-sm font-semibold text-white transition hover:bg-emerald-600">
            <Bell className="h-4 w-4" aria-hidden="true" /> Set Up Team Protection ($1/seat)
          </a>
        </div>
      </div>
    </section>
  );
}

function Footer() {
  const cols: [string, [string, string][]][] = [
    ['Product', [['How it works', '#how-it-works'], ['Pricing', '#pricing'], ['Admin Portal Login', links.admin]]],
    ['Trust', [['Privacy Policy', '/privacy/'], ['Security Architecture', links.security]]],
    ['Resources', [['Documentation', links.docs], ['Google Admin & Intune setup', links.docs], ['Contact / Support', links.contact]]],
  ];
  return (
    <footer className="border-t border-slate-200 bg-white">
      <div className="mx-auto grid max-w-6xl gap-10 px-5 py-14 md:grid-cols-[1.5fr_repeat(3,1fr)]">
        <div>
          <Logo />
          <p className="mt-3 max-w-xs text-sm text-slate-500">
            Zero-knowledge phishing and password-reuse protection. Your passwords are hashed locally and never leave your browser.
          </p>
        </div>
        {cols.map(([title, items]) => (
          <div key={title}>
            <p className="text-sm font-semibold">{title}</p>
            <ul className="mt-3 space-y-2">
              {items.map(([label, href]) => (
                <li key={label}>
                  {href.startsWith('/') ? (
                    <Link href={href} className="text-sm text-slate-500 hover:text-ink">{label}</Link>
                  ) : (
                    <a href={href} className="text-sm text-slate-500 hover:text-ink">{label}</a>
                  )}
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      <div className="border-t border-slate-200">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-5 py-6 text-xs text-slate-400">
          <span className="flex items-center gap-2"><LogoMark className="h-4 w-4 opacity-60" /> © {new Date().getFullYear()} CredentialGuard</span>
          <span>Made for people who click links in emails.</span>
        </div>
      </div>
    </footer>
  );
}

export default function Page() {
  return (
    <>
      <Nav />
      <main>
        <Hero />
        <SoWhat />
        <Plans />
        <Pricing />
        <NowWhat />
        <FinalCta />
      </main>
      <Footer />
    </>
  );
}
