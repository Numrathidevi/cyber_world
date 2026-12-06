import { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, CheckCircle2, Info, Loader2, Mail } from 'lucide-react';
import { useAuth } from '../context/AuthContext.tsx';
import { AuthLayout } from '../components/AuthLayout.tsx';

/**
 * Forgot password page (/forgot-password) backed by POST /api/auth/forgot-password.
 * Clearly indicates when email delivery is running in stub mode without leaking account existence.
 */
export function ForgotPasswordPage() {
  const { authFetch } = useAuth();
  const [email, setEmail] = useState('');
  const [emailError, setEmailError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const emailRef = useRef<HTMLInputElement | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setEmailError(null);
    setFormError(null);
    setSuccessMsg(null);

    const trimmed = email.trim();
    if (!trimmed || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
      setEmailError('Please enter a valid email address.');
      setFormError('Please check your email address before continuing.');
      emailRef.current?.focus();
      return;
    }

    setSubmitting(true);
    try {
      const res = await authFetch('/api/auth/forgot-password', {
        method: 'POST',
        body: JSON.stringify({ email: trimmed }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(data?.message || 'Unable to process your request right now.');
      }
      setSuccessMsg(
        data?.message ||
          'If an account exists for that email address, password reset instructions have been prepared.',
      );
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to send reset request right now.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthLayout
      title="Reset your password"
      subtitle="Enter your account email to start a password reset."
    >
      <div
        role="note"
        className="rounded-xl border px-3.5 py-2.5 flex items-start gap-2 text-xs leading-relaxed"
        style={{
          backgroundColor: 'var(--bg-card-muted)',
          borderColor: 'var(--border-subtle)',
          color: 'var(--text-secondary)',
        }}
      >
        <Info className="h-4 w-4 shrink-0 mt-0.5" style={{ color: 'var(--brand-blue)' }} aria-hidden="true" />
        <span>
          <strong style={{ color: 'var(--text-primary)' }}>Preview email stub:</strong> Outbound email sending is not configured in this environment. Reset requests are safely queued on the server without revealing account emails.
        </span>
      </div>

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

        {successMsg && (
          <div
            role="status"
            className="rounded-xl border-2 px-3.5 py-3 flex items-start gap-2 text-xs sm:text-sm font-semibold"
            style={{
              backgroundColor: 'var(--risk-low-bg)',
              borderColor: 'var(--risk-low-border)',
              color: 'var(--risk-low-text)',
            }}
          >
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-1">
              <p>{successMsg}</p>
              <Link to="/reset-password" className="underline font-extrabold inline-block">
                Already have a reset token? Enter it here →
              </Link>
            </div>
          </div>
        )}
      </div>

      <form onSubmit={handleSubmit} noValidate className="space-y-4">
        <div className="space-y-1.5">
          <label htmlFor="forgot-email" className="block text-sm font-bold" style={{ color: 'var(--text-primary)' }}>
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
              id="forgot-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="email"
              placeholder="you@example.com"
              aria-invalid={Boolean(emailError)}
              aria-describedby={emailError ? 'forgot-email-error' : undefined}
              className="shield-input-auth w-full pl-10 pr-4 py-3 text-sm sm:text-base placeholder:opacity-55 min-h-[46px]"
            />
          </div>
          {emailError && (
            <p
              id="forgot-email-error"
              className="flex items-center gap-1.5 text-xs font-semibold pt-0.5"
              style={{ color: 'var(--risk-critical-text)' }}
            >
              <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{emailError}</span>
            </p>
          )}
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="shield-btn-primary w-full rounded-full px-6 py-3 text-sm sm:text-base font-extrabold inline-flex items-center justify-center gap-2 disabled:opacity-65 cursor-pointer min-h-[48px]"
        >
          {submitting && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
          <span>{submitting ? 'Sending request...' : 'Request reset instructions'}</span>
        </button>
      </form>

      <div className="flex items-center justify-between text-xs sm:text-sm font-semibold">
        <Link to="/login" className="underline underline-offset-4" style={{ color: 'var(--brand-purple)' }}>
          ← Back to Sign in
        </Link>
        <Link to="/reset-password" className="underline underline-offset-4" style={{ color: 'var(--text-secondary)' }}>
          Have a reset token?
        </Link>
      </div>
    </AuthLayout>
  );
}
