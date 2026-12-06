import { useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AlertCircle, CheckCircle2, KeyRound, Loader2 } from 'lucide-react';
import { useAuth } from '../context/AuthContext.tsx';
import { AuthLayout } from '../components/AuthLayout.tsx';
import { PasswordInput } from '../components/PasswordInput.tsx';
import { isPasswordStrong, PasswordStrength } from '../components/PasswordStrength.tsx';

/**
 * Reset password page (/reset-password) accepting a single-use reset token and new password.
 */
export function ResetPasswordPage() {
  const { authFetch } = useAuth();
  const [searchParams] = useSearchParams();

  const [token, setToken] = useState(searchParams.get('token') || '');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [tokenError, setTokenError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [confirmError, setConfirmError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const tokenRef = useRef<HTMLInputElement | null>(null);
  const passwordRef = useRef<HTMLInputElement | null>(null);
  const confirmRef = useRef<HTMLInputElement | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setTokenError(null);
    setPasswordError(null);
    setConfirmError(null);
    setFormError(null);
    setSuccessMsg(null);

    let firstInvalid: HTMLElement | null = null;
    if (token.trim().length < 8) {
      setTokenError('Please enter the reset token from your reset email.');
      firstInvalid = firstInvalid || tokenRef.current;
    }
    if (!isPasswordStrong(newPassword)) {
      setPasswordError('Please meet all 5 password strength requirements.');
      firstInvalid = firstInvalid || passwordRef.current;
    }
    if (!confirmPassword || confirmPassword !== newPassword) {
      setConfirmError('Passwords do not match.');
      firstInvalid = firstInvalid || confirmRef.current;
    }

    if (firstInvalid) {
      setFormError('Please fix the highlighted fields before saving your new password.');
      firstInvalid.focus();
      return;
    }

    setSubmitting(true);
    try {
      const res = await authFetch('/api/auth/reset-password', {
        method: 'POST',
        body: JSON.stringify({
          token: token.trim(),
          newPassword,
          confirmPassword,
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(data?.message || 'Could not reset your password.');
      }
      setSuccessMsg(data?.message || 'Your password has been updated. Please sign in.');
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to reset password right now.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthLayout
      title="Choose a new password"
      subtitle="Enter your reset token and set a strong new password."
    >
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
              <Link to="/login" className="underline font-extrabold inline-block">
                Go to Sign in →
              </Link>
            </div>
          </div>
        )}
      </div>

      <form onSubmit={handleSubmit} noValidate className="space-y-4">
        <div className="space-y-1.5">
          <label htmlFor="reset-token" className="block text-sm font-bold" style={{ color: 'var(--text-primary)' }}>
            Reset token
          </label>
          <div className="relative flex items-center">
            <KeyRound
              className="pointer-events-none absolute left-3.5 h-4 w-4"
              style={{ color: 'var(--text-secondary)' }}
              aria-hidden="true"
            />
            <input
              ref={tokenRef}
              id="reset-token"
              type="text"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Paste your reset token"
              aria-invalid={Boolean(tokenError)}
              aria-describedby={tokenError ? 'reset-token-error' : undefined}
              className="shield-input-auth w-full pl-10 pr-4 py-3 font-mono text-xs sm:text-sm placeholder:opacity-55 min-h-[46px]"
            />
          </div>
          {tokenError && (
            <p
              id="reset-token-error"
              className="flex items-center gap-1.5 text-xs font-semibold pt-0.5"
              style={{ color: 'var(--risk-critical-text)' }}
            >
              <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{tokenError}</span>
            </p>
          )}
        </div>

        <PasswordInput
          ref={passwordRef}
          id="reset-new-password"
          label="New password"
          value={newPassword}
          onChange={setNewPassword}
          autoComplete="new-password"
          placeholder="Create a strong new password"
          error={passwordError}
          describedByExtra="reset-password-strength"
        />

        <PasswordStrength id="reset-password-strength" password={newPassword} />

        <PasswordInput
          ref={confirmRef}
          id="reset-confirm-password"
          label="Confirm new password"
          value={confirmPassword}
          onChange={setConfirmPassword}
          autoComplete="new-password"
          placeholder="Re-enter your new password"
          error={confirmError}
        />

        <button
          type="submit"
          disabled={submitting}
          className="shield-btn-primary w-full rounded-full px-6 py-3 text-sm sm:text-base font-extrabold inline-flex items-center justify-center gap-2 disabled:opacity-65 cursor-pointer min-h-[48px]"
        >
          {submitting && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
          <span>{submitting ? 'Updating password...' : 'Update password'}</span>
        </button>
      </form>

      <p className="text-center text-xs sm:text-sm font-semibold">
        <Link to="/login" className="underline underline-offset-4" style={{ color: 'var(--brand-purple)' }}>
          ← Back to Sign in
        </Link>
      </p>
    </AuthLayout>
  );
}
