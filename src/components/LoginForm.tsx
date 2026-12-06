import { useEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { AlertCircle, Loader2, Mail } from 'lucide-react';
import { apiUrl } from '../config.ts';
import { useAuth } from '../context/AuthContext.tsx';
import { AuthLayout } from './AuthLayout.tsx';
import { PasswordInput } from './PasswordInput.tsx';

/**
 * Accessible sign-in page (/login) with email, password toggle, remember-me,
 * forgot-password link, optional Google button, and guest continuation.
 */
export function LoginForm() {
  const { login, googleEnabled, sessionExpiredNotice, clearSessionNotice } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams] = useSearchParams();

  const state = location.state as { from?: string; sessionNotice?: string } | null;
  const redirectTarget = state?.from && state.from !== '/login' ? state.from : '/';

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(false);

  const [emailError, setEmailError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const emailRef = useRef<HTMLInputElement | null>(null);
  const passwordRef = useRef<HTMLInputElement | null>(null);

  const queryError = searchParams.get('error');
  const noticeBanner =
    state?.sessionNotice ||
    sessionExpiredNotice ||
    (queryError ? 'Google sign-in could not be completed. Please try again or use your email.' : null);

  useEffect(() => {
    return () => {
      clearSessionNotice();
    };
  }, [clearSessionNotice]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setEmailError(null);
    setPasswordError(null);
    setFormError(null);

    const trimmedEmail = email.trim();
    let hasError = false;
    let firstInvalid: HTMLInputElement | null = null;

    if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setEmailError('Please enter a valid email address.');
      hasError = true;
      firstInvalid = emailRef.current;
    }

    if (!password) {
      setPasswordError('Please enter your password.');
      hasError = true;
      if (!firstInvalid) firstInvalid = passwordRef.current;
    }

    if (hasError) {
      setFormError('Please fix the highlighted fields below.');
      firstInvalid?.focus();
      return;
    }

    setSubmitting(true);
    try {
      await login({ email: trimmedEmail, password, rememberMe });
      navigate(redirectTarget, { replace: true });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to sign in right now.';
      setFormError(msg);
      emailRef.current?.focus();
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthLayout
      title="Welcome back"
      subtitle="Sign in to your AI Scam Shield account or continue as a guest anytime."
    >
      {noticeBanner && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-xl border-2 px-3.5 py-2.5 flex items-center gap-2 text-xs sm:text-sm font-semibold"
          style={{
            backgroundColor: 'var(--risk-medium-bg)',
            borderColor: 'var(--risk-medium-border)',
            color: 'var(--risk-medium-text)',
          }}
        >
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{noticeBanner}</span>
        </div>
      )}

      <div aria-live="assertive">
        {formError && (
          <div
            role="alert"
            className="rounded-xl border-2 px-3.5 py-3 flex items-center gap-2 text-xs sm:text-sm font-semibold"
            style={{
              backgroundColor: 'var(--risk-critical-bg)',
              borderColor: 'var(--risk-critical-border)',
              color: 'var(--risk-critical-text)',
            }}
          >
            <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{formError}</span>
          </div>
        )}
      </div>

      <form onSubmit={handleSubmit} noValidate className="space-y-4">
        <div className="space-y-1.5">
          <label htmlFor="login-email" className="block text-sm font-bold" style={{ color: 'var(--text-primary)' }}>
            Email address
          </label>
          <div className="relative flex items-center">
            <Mail
              className="pointer-events-none absolute left-3.5 h-4 w-4"
              style={{ color: 'var(--text-secondary)' }}
              aria-hidden="true"
            />
            <input
              ref={emailRef}
              id="login-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="email"
              placeholder="you@example.com"
              aria-invalid={Boolean(emailError)}
              aria-describedby={emailError ? 'login-email-error' : undefined}
              className="shield-input-auth w-full pl-10 pr-4 py-3 text-sm sm:text-base placeholder:opacity-55 min-h-[46px]"
            />
          </div>
          {emailError && (
            <p
              id="login-email-error"
              className="flex items-center gap-1.5 text-xs font-semibold pt-0.5"
              style={{ color: 'var(--risk-critical-text)' }}
            >
              <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{emailError}</span>
            </p>
          )}
        </div>

        <PasswordInput
          ref={passwordRef}
          id="login-password"
          label="Password"
          value={password}
          onChange={setPassword}
          autoComplete="current-password"
          placeholder="Enter your password"
          error={passwordError}
        />

        <div className="flex flex-wrap items-center justify-between gap-2 text-xs sm:text-sm">
          <label className="inline-flex items-center gap-2 cursor-pointer font-semibold">
            <input
              type="checkbox"
              checked={rememberMe}
              onChange={(e) => setRememberMe(e.target.checked)}
              className="h-4 w-4 accent-[#6d28d9] rounded"
            />
            <span>Remember me (14 days)</span>
          </label>

          <Link
            to="/forgot-password"
            className="font-bold underline underline-offset-4 hover:opacity-80"
            style={{ color: 'var(--brand-purple)' }}
          >
            Forgot password?
          </Link>
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="shield-btn-primary w-full rounded-full px-6 py-3 text-sm sm:text-base font-extrabold inline-flex items-center justify-center gap-2 disabled:opacity-65 cursor-pointer min-h-[48px]"
        >
          {submitting && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
          <span>{submitting ? 'Signing in...' : 'Sign in'}</span>
        </button>
      </form>

      {googleEnabled && (
        <div className="space-y-3 pt-1">
          <div className="relative flex items-center justify-center text-xs" style={{ color: 'var(--text-secondary)' }}>
            <span className="px-2 font-semibold" style={{ backgroundColor: 'var(--bg-card)' }}>
              or
            </span>
          </div>
          <a
            href={apiUrl('/api/auth/google')}
            className="w-full rounded-full border-2 px-4 py-2.5 text-sm font-bold inline-flex items-center justify-center gap-2 hover:opacity-85 min-h-[46px]"
            style={{
              borderColor: 'var(--border-input)',
              color: 'var(--text-primary)',
              backgroundColor: 'var(--bg-card)',
            }}
          >
            <span>Continue with Google</span>
          </a>
        </div>
      )}

      <p className="text-center text-xs sm:text-sm font-medium" style={{ color: 'var(--text-secondary)' }}>
        Don’t have an account?{' '}
        <Link
          to="/signup"
          className="font-extrabold underline underline-offset-4"
          style={{ color: 'var(--brand-purple)' }}
        >
          Create one
        </Link>
      </p>
    </AuthLayout>
  );
}
