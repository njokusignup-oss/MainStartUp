export function LogoMark({ className = 'h-7 w-7' }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden="true">
      <path d="M16 2.5 5 6.5v8.2c0 7 4.7 12.9 11 14.8 6.3-1.9 11-7.8 11-14.8V6.5L16 2.5Z" className="fill-ink" />
      <circle cx="16" cy="13.5" r="3.4" className="fill-white" />
      <path d="M14.4 14.5h3.2l1 7h-5.2l1-7Z" className="fill-white" />
    </svg>
  );
}

export function Logo() {
  return (
    <span className="flex items-center gap-2.5 font-semibold tracking-tight text-ink">
      <LogoMark />
      CredentialGuard
    </span>
  );
}
