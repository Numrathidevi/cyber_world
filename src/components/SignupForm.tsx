import { useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, Loader2, Mail, User } from 'lucide-react';
import { apiUrl } from '../config.ts';
import { useAuth } from '../context/AuthContext.tsx';
import { AuthLayout } from './AuthLayout.tsx';
import { PasswordInput } from './PasswordInput.tsx';
import { isPasswordStrong, PasswordStrength } from './PasswordStrength.tsx';

/**
 * Accessible sign-up page (/signup) with live password-strength meter,
 * terms checkbox, focus-on-first-error validation, and automatic redirect.
 */
export function SignupForm() {
  const { signup, googleEnabled } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [acceptedTerms, setAcceptedTerms] = useState(false);

  const [nameError, setNameError] = useState<string | null>(null);
  const [emailError, setEmailError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [confirmError, setConfirmError] = useState<string | null>(null);
  const [termsError, setTermsError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const nameRef = useRef<HTMLInputElement | null>(null);
  const emailRef = useRef<HTMLInputElement | null>(null);
  const passwordRef = useRef<HTMLInputElement | null>(null);
  const confirmRef = useRef<HTMLInputElement | null>(null);
  const termsRef = useRef<HTMLInputElement | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setNameError(null);
    setEmailError(null);
    setPasswordError(null);
    setConfirmError(null);
    setTermsError(null);
    setFormError(null);

    let firstInvalid: HTMLElement | null = null;

    if (name.trim().length < 2) {
      setNameError('Please enter your name (at least 2 characters).');
      firstInvalid = firstInvalid || nameRef.current;
    }

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setEmailError('Please enter a valid email address.');
      firstInvalid = firstInvalid || emailRef.current;
    }

    if (!isPasswordStrong(password)) {
      setPasswordError('Please meet all 5 password strength requirements below.');
      firstInvalid = firstInvalid || passwordRef.current;
    }

    if (confirmPassword !== password || !confirmPassword) {
      setConfirmError('Passwords do not match.');
      firstInvalid = firstInvalid || confirmRef.current;
    }

    if (!acceptedTerms) {
      setTermsError('Please agree to the privacy-first Terms and Safety Policy.');
      firstInvalid = firstInvalid || termsRef.current;
    }

    if (firstInvalid) {
      setFormError('Please fix the highlighted fields before creating your account.');
      firstInvalid.focus();
      return;
    }

    setSubmitting(true);
    try {
      await signup({
        name: name.trim(),
        email: trimmedEmail,
        password,
        confirmPassword,
        acceptedTerms,
      });
      navigate('/', { replace: true });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to create account right now.';
      setFormError(msg);
      emailRef.current?.focus();
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthLayout
      title="Create your account"
      subtitle="Save your preferred language and safety profile in seconds."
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
      </div>

      <form onSubmit={handleSubmit} noValidate className="space-y-4">
        <div className="space-y-1.5">
          <label htmlFor="signup-name" className="block text-sm font-bold" style={{ color: 'var(--text-primary)' }}>
            Full name
          </label>
          <div className="relative flex items-center">
            <User
              className="pointer-events-none absolute left-3.5 h-4 w-4"
              style={{ color: 'var(--text-secondary)' }}
              aria-hidden="true"
            />
            <input
              ref={nameRef}
              id="signup-name"
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              autoComplete="name"
              placeholder="Asha Sharma"
              aria-invalid={Boolean(nameError)}
              aria-describedby={nameError ? 'signup-name-error' : undefined}
              className="shield-input-auth w-full pl-10 pr-4 py-3 text-sm sm:text-base placeholder:opacity-55 min-h-[46px]"
            />
          </div>
          {nameError && (
            <p
              id="signup-name-error"
              className="flex items-center gap-1.5 text-xs font-semibold pt-0.5"
              style={{ color: 'var(--risk-critical-text)' }}
            >
              <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{nameError}</span>
            </p>
          )}
        </div>

        <div className="space-y-1.5">
          <label htmlFor="signup-email" className="block text-sm font-bold" style={{ color: 'var(--text-primary)' }}>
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
              id="signup-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="email"
              placeholder="you@example.com"
              aria-invalid={Boolean(emailError)}
              aria-describedby={emailError ? 'signup-email-error' : undefined}
              className="shield-input-auth w-full pl-10 pr-4 py-3 text-sm sm:text-base placeholder:opacity-55 min-h-[46px]"
            />
          </div>
          {emailError && (
            <p
              id="signup-email-error"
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
          id="signup-password"
          label="Password"
          value={password}
          onChange={setPassword}
          autoComplete="new-password"
          placeholder="Create a strong password"
          error={passwordError}
          describedByExtra="signup-password-strength"
        />

        <PasswordStrength id="signup-password-strength" password={password} />

        <PasswordInput
          ref={confirmRef}
          id="signup-confirm-password"
          label="Confirm password"
          value={confirmPassword}
          onChange={setConfirmPassword}
          autoComplete="new-password"
          placeholder="Re-enter your password"
          error={confirmError}
        />

        <div className="space-y-1.5">
          <label className="inline-flex items-start gap-2.5 text-xs sm:text-sm font-medium cursor-pointer">
            <input
              ref={termsRef}
              id="signup-terms"
              type="checkbox"
              checked={acceptedTerms}
              onChange={(e) => setAcceptedTerms(e.target.checked)}
              aria-invalid={Boolean(termsError)}
              aria-describedby={termsError ? 'signup-terms-error' : undefined}
              className="mt-0.5 h-4 w-4 accent-[#6d28d9] rounded shrink-0"
            />
            <span>
              I agree to AI Scam Shield’s{' '}
              <Link to="/#safety-guide" className="font-bold underline" style={{ color: 'var(--brand-purple)' }}>
                Privacy Policy &amp; Safety Terms
              </Link>{' '}
              (only my account details are saved—never raw scanned messages).
            </span>
          </label>
          {termsError && (
            <p
              id="signup-terms-error"
              className="flex items-center gap-1.5 text-xs font-semibold"
              style={{ color: 'var(--risk-critical-text)' }}
            >
              <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{termsError}</span>
            </p>
          )}
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="shield-btn-primary w-full rounded-full px-6 py-3 text-sm sm:text-base font-extrabold inline-flex items-center justify-center gap-2 disabled:opacity-65 cursor-pointer min-h-[48px]"
        >
          {submitting && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
          <span>{submitting ? 'Creating account...' : 'Create account'}</span>
        </button>
      </form>

      {googleEnabled && (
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
      )}

      <p className="text-center text-xs sm:text-sm font-medium" style={{ color: 'var(--text-secondary)' }}>
        Already have an account?{' '}
        <Link
          to="/login"
          className="font-extrabold underline underline-offset-4"
          style={{ color: 'var(--brand-purple)' }}
        >
          Sign in
        </Link>
      </p>
    </AuthLayout>
  );
}
