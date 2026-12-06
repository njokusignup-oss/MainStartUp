import type { Metadata } from 'next';
import { GeistSans } from 'geist/font/sans';
import { GeistMono } from 'geist/font/mono';
import './globals.css';

export const metadata: Metadata = {
  title: 'CredentialGuard — Stop phishing before you finish typing your password',
  description:
    'A lightweight Chrome extension that detects fake login pages and blocks password reuse in real time, before anything is submitted. Free for individuals, $1/user/month for teams.',
  openGraph: {
    title: 'CredentialGuard — Stop phishing before you finish typing your password',
    description: 'Real-time phishing and password-reuse protection for Chrome. Zero-knowledge, runs on your device.',
    type: 'website',
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${GeistSans.variable} ${GeistMono.variable}`}>
      <body className="font-sans">{children}</body>
    </html>
  );
}
