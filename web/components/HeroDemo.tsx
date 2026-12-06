'use client';

import { useEffect, useRef, useState } from 'react';
import { Check, Lock, MousePointerClick, RotateCcw, ShieldCheck, ShieldX, TriangleAlert } from 'lucide-react';

type Stage = 'idle' | 'typing' | 'blocked' | 'safe';

const PHISH_HOST = 'login-micros0ft-auth.com';
const SIMULATED_LENGTH = 11;

/**
 * A faithful miniature of the real extension: the visitor clicks (or types into) the
 * password field on a look-alike domain, the "final keystroke" triggers the warning,
 * the field is cleared, and "Leave This Site Safely" lands on the safe page.
 */
export function HeroDemo() {
  const [stage, setStage] = useState<Stage>('idle');
  const [typed, setTyped] = useState(0);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);
  const leaveRef = useRef<HTMLButtonElement>(null);

  const stopTimer = () => {
    if (timer.current) clearInterval(timer.current);
    timer.current = null;
  };

  const block = () => {
    stopTimer();
    setTyped(0); // field is cleared, exactly like the extension
    setStage('blocked');
  };

  const startTyping = () => {
    if (stage !== 'idle') return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return block();
    setStage('typing');
    let n = 0;
    timer.current = setInterval(() => {
      n += 1;
      setTyped(n);
      if (n >= SIMULATED_LENGTH - 1) block(); // caught before the last character lands
    }, 85);
  };

  const onType = () => {
    if (stage === 'idle' || stage === 'typing') {
      stopTimer();
      setTyped((t) => t + 1);
      setTimeout(block, 120);
    }
  };

  const reset = () => {
    stopTimer();
    setTyped(0);
    setStage('idle');
  };

  useEffect(() => stopTimer, []);
  useEffect(() => {
    if (stage === 'blocked') leaveRef.current?.focus({ preventScroll: true });
  }, [stage]);

  const url = stage === 'safe' ? 'chrome-extension://credentialguard/safe.html' : `https://${PHISH_HOST}/common/oauth2/signin`;

  return (
    <div className="relative">
      {/* Browser chrome */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-[0_30px_80px_-30px_rgba(15,23,42,0.35)]">
        <div className="flex items-center gap-3 border-b border-slate-200 bg-slate-50 px-4 py-2.5">
          <div className="flex gap-1.5" aria-hidden="true">
            <span className="h-2.5 w-2.5 rounded-full bg-slate-300" />
            <span className="h-2.5 w-2.5 rounded-full bg-slate-300" />
            <span className="h-2.5 w-2.5 rounded-full bg-slate-300" />
          </div>
          <div className="flex min-w-0 flex-1 items-center gap-2 rounded-md border border-slate-200 bg-white px-3 py-1.5 font-mono text-xs text-slate-600">
            {stage === 'safe' ? (
              <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-safe" aria-hidden="true" />
            ) : (
              <Lock className="h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
            )}
            <span className="truncate">{url}</span>
          </div>
          <span className="hidden items-center gap-1 rounded-md bg-ink px-2 py-1 text-[10px] font-semibold text-white sm:flex" title="CredentialGuard extension">
            <ShieldCheck className="h-3 w-3" aria-hidden="true" /> CG
          </span>
        </div>

        {/* Page */}
        <div className="relative h-[480px] bg-gradient-to-b from-slate-50 to-white">
          {stage !== 'safe' ? (
            <FakeLogin typed={typed} onFocus={startTyping} onType={onType} disabled={stage === 'blocked'} />
          ) : (
            <SafePage onReplay={reset} />
          )}

          {stage === 'blocked' && (
            <div className="absolute inset-0 flex items-center justify-center overflow-y-auto bg-slate-950/70 p-3 backdrop-blur-[3px]">
              <div
                role="alertdialog"
                aria-modal="true"
                aria-labelledby="demo-title"
                aria-describedby="demo-desc"
                className="animate-pop w-full max-w-sm overflow-hidden rounded-xl border-t-4 border-alert bg-white shadow-2xl"
              >
                <div className="p-4 sm:p-5">
                  <div className="flex items-center gap-2.5">
                    <ShieldX className="h-7 w-7 shrink-0 text-alert" aria-hidden="true" />
                    <span className="rounded-full bg-alert px-2.5 py-1 text-[11px] font-bold leading-tight text-white">
                      Critical: Corporate Password Reuse Blocked on Unverified Domain
                    </span>
                  </div>
                  <h3 id="demo-title" className="mt-3 text-lg font-bold tracking-tight">
                    Stop — this is your work password
                  </h3>
                  <p id="demo-desc" className="mt-1 text-sm leading-relaxed text-slate-600">
                    You are typing your <strong className="rounded bg-red-50 px-1 text-alert">Acme Corp SSO</strong> password on{' '}
                    <strong className="rounded bg-red-50 px-1 text-alert">{PHISH_HOST}</strong>, which is not an approved company domain.
                  </p>
                  <p className="mt-3 flex items-center gap-2 rounded-lg bg-emerald-50 px-3 py-2 text-xs text-emerald-800">
                    <Check className="h-3.5 w-3.5 shrink-0 text-safe" aria-hidden="true" />
                    What you typed was cleared. Nothing was submitted.
                  </p>
                  <ul className="mt-3 space-y-1.5 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600">
                    <li className="flex gap-2">
                      <TriangleAlert className="mt-px h-3.5 w-3.5 shrink-0 text-amber-500" aria-hidden="true" />
                      <span><b className="text-ink">Look-alike domain:</b> &ldquo;micros<span className="text-alert">0</span>ft&rdquo; uses a zero instead of an &ldquo;o&rdquo;.</span>
                    </li>
                    <li className="flex gap-2">
                      <TriangleAlert className="mt-px h-3.5 w-3.5 shrink-0 text-amber-500" aria-hidden="true" />
                      <span><b className="text-ink">Password reuse:</b> matches your protected company password.</span>
                    </li>
                  </ul>
                  <button
                    ref={leaveRef}
                    type="button"
                    onClick={() => setStage('safe')}
                    className="mt-4 w-full rounded-lg bg-safe px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-emerald-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-600"
                  >
                    Leave This Site Safely
                  </button>
                  <p className="mt-3 text-center text-[11px] text-slate-400">CredentialGuard · Managed by Acme Corp</p>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Hint */}
      {stage === 'idle' && (
        <div className="pointer-events-none absolute -bottom-4 left-1/2 flex -translate-x-1/2 items-center gap-2 rounded-full border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-600 shadow-md">
          <span className="relative flex h-2 w-2">
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-safe opacity-60" />
            <span className="relative inline-flex h-2 w-2 rounded-full bg-safe" />
          </span>
          <MousePointerClick className="h-3.5 w-3.5" aria-hidden="true" />
          Try it: click the password field
        </div>
      )}
    </div>
  );
}

function FakeLogin({ typed, onFocus, onType, disabled }: { typed: number; onFocus: () => void; onType: () => void; disabled: boolean }) {
  return (
    <div className="flex h-full items-center justify-center p-6">
      <div className="w-full max-w-xs rounded-lg border border-slate-200 bg-white p-6 shadow-sm" aria-label="Example phishing sign-in page">
        <div className="mb-4 grid grid-cols-2 gap-0.5 self-start" style={{ width: 18 }} aria-hidden="true">
          <span className="h-2 w-2 bg-slate-400" /><span className="h-2 w-2 bg-slate-300" />
          <span className="h-2 w-2 bg-slate-300" /><span className="h-2 w-2 bg-slate-400" />
        </div>
        <p className="text-lg font-semibold">Sign in</p>
        <p className="mb-4 text-xs text-slate-500">to continue to your work account</p>
        <label className="block text-[11px] font-medium text-slate-500" htmlFor="demo-email">Email</label>
        <input
          id="demo-email"
          readOnly
          value="jane@acme.com"
          className="mb-3 mt-1 w-full border-b border-slate-300 bg-transparent py-1.5 text-sm outline-none"
        />
        <label className="block text-[11px] font-medium text-slate-500" htmlFor="demo-password">Password</label>
        <input
          id="demo-password"
          type="password"
          autoComplete="off"
          disabled={disabled}
          value={'•'.repeat(typed)}
          onFocus={onFocus}
          onChange={onType}
          placeholder="Password"
          className="mt-1 w-full border-b-2 border-sky-600 bg-transparent py-1.5 text-sm tracking-widest outline-none placeholder:tracking-normal placeholder:text-slate-400"
        />
        <button type="button" tabIndex={-1} className="mt-5 w-full rounded bg-sky-700 py-2 text-sm font-semibold text-white" aria-hidden="true">
          Sign in
        </button>
      </div>
    </div>
  );
}

function SafePage({ onReplay }: { onReplay: () => void }) {
  return (
    <div className="animate-pop flex h-full flex-col items-center justify-center gap-3 p-6 text-center">
      <span className="flex h-14 w-14 items-center justify-center rounded-full bg-emerald-50 ring-8 ring-emerald-50/60">
        <ShieldCheck className="h-8 w-8 text-safe" aria-hidden="true" />
      </span>
      <p className="text-lg font-semibold">You left the site safely</p>
      <p className="max-w-xs text-sm text-slate-500">
        Your password was never submitted to <span className="font-mono text-xs">{PHISH_HOST}</span>. That&rsquo;s the whole demo. It took about three seconds.
      </p>
      <button
        type="button"
        onClick={onReplay}
        className="mt-1 inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
      >
        <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Replay demo
      </button>
    </div>
  );
}
