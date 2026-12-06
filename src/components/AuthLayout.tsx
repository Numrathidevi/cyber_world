import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle2, Lock, PhoneCall, Shield, ShieldCheck } from 'lucide-react';

interface AuthLayoutProps {
  title: string;
  subtitle: string;
  children: ReactNode;
}

/**
 * Split-screen authentication layout matching AI Scam Shield's purple/blue/pink
 * theme on desktop and collapsing into a compact gradient header on mobile.
 */
export function AuthLayout({ title, subtitle, children }: AuthLayoutProps) {
  return (
    <div className="min-h-screen grid lg:grid-cols-2" style={{ backgroundColor: 'var(--bg-page)' }}>
      {/* Left Brand Panel (compact header on mobile, full panel on desktop) */}
      <aside
        aria-label="AI Scam Shield overview"
        className="relative overflow-hidden text-white px-6 py-8 sm:px-10 lg:px-14 lg:py-12 flex flex-col justify-between"
        style={{
          background: 'linear-gradient(135deg, var(--brand-purple) 0%, var(--brand-blue) 52%, var(--brand-pink) 100%)',
        }}
      >
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-20 -left-16 h-72 w-72 rounded-full bg-pink-400/35 blur-3xl"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -bottom-16 -right-12 h-80 w-80 rounded-full bg-indigo-300/30 blur-3xl"
        />

        <div className="relative z-10 flex items-center justify-between gap-4">
          <Link to="/" className="inline-flex items-center gap-2.5 font-extrabold tracking-tight text-white">
            <span className="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-white/20 border border-white/25 backdrop-blur-sm">
              <Shield className="h-5 w-5" aria-hidden="true" />
            </span>
            <span className="text-lg sm:text-xl">AI Scam Shield</span>
          </Link>

          <Link
            to="/"
            className="lg:hidden inline-flex items-center gap-1 rounded-full border border-white/30 bg-white/15 px-3 py-1.5 text-xs font-bold text-white hover:bg-white/25"
          >
            <span>Continue as guest</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>

        <div className="relative z-10 my-6 lg:my-auto space-y-6 max-w-md">
          {/* Small animated shield illustration (respects prefers-reduced-motion) */}
          <div className="hidden lg:flex items-center gap-4">
            <div className="animate-shield-float inline-flex h-16 w-16 items-center justify-center rounded-2xl border border-white/30 bg-white/15 shadow-lg backdrop-blur-sm">
              <ShieldCheck className="h-9 w-9 text-amber-200" aria-hidden="true" />
            </div>
            <div className="rounded-2xl border border-white/20 bg-white/10 px-4 py-2.5 text-xs font-semibold backdrop-blur-sm">
              Protected session cookies · Zero stored raw messages
            </div>
          </div>

          <div className="space-y-2.5">
            <h1 className="text-2xl sm:text-4xl font-extrabold tracking-tight leading-tight">
              Stay one step ahead of scammers
            </h1>
            <p className="text-sm sm:text-base text-white/90 leading-relaxed">
              Sign in to save your preferred language and safety profile—or use the analyzer anytime without an account.
            </p>
          </div>

          <ul className="hidden sm:grid gap-2.5 text-sm font-semibold">
            <li className="flex items-center gap-2.5">
              <CheckCircle2 className="h-4 w-4 text-emerald-200 shrink-0" aria-hidden="true" />
              <span>Privacy-first checks</span>
            </li>
            <li className="flex items-center gap-2.5">
              <Lock className="h-4 w-4 text-amber-200 shrink-0" aria-hidden="true" />
              <span>No raw messages stored</span>
            </li>
            <li className="flex items-center gap-2.5">
              <PhoneCall className="h-4 w-4 text-pink-200 shrink-0" aria-hidden="true" />
              <span>India helpline 1930 guidance ready</span>
            </li>
          </ul>
        </div>

        <p className="relative z-10 hidden lg:block text-xs text-white/80 font-medium">
          Your scanned SMS, URLs, and emails are never tied to your account history.
        </p>
      </aside>

      {/* Right Form Panel */}
      <main className="flex items-center justify-center px-4 py-8 sm:px-8 lg:px-12">
        <div className="w-full max-w-md space-y-5">
          <div className="shield-main-card p-6 sm:p-8 space-y-6">
            <div className="space-y-1.5">
              <h2 className="text-2xl font-extrabold tracking-tight" style={{ color: 'var(--text-primary)' }}>
                {title}
              </h2>
              <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
                {subtitle}
              </p>
            </div>

            {children}
          </div>

          <div className="text-center">
            <Link
              to="/"
              className="inline-flex items-center gap-1.5 text-sm font-bold underline underline-offset-4 hover:opacity-80"
              style={{ color: 'var(--text-secondary)' }}
            >
              <span>Continue as guest (no account needed to check scams)</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Link>
          </div>
        </div>
      </main>
    </div>
  );
}
