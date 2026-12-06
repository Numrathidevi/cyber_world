import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, CheckCircle2, Loader2, LogOut, ShieldCheck, User } from 'lucide-react';
import { TopBar } from '../components/TopBar.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { UI_TRANSLATIONS } from '../i18n/translations.ts';
import type { LanguageCode } from '../types.ts';

/**
 * Account-only protected page (/profile) where signed-in users can view their
 * privacy status, update display name/preferred language, or sign out.
 */
export function ProfilePage() {
  const { user, updateProfile, logout } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState(user?.name || '');
  const [preferredLanguage, setPreferredLanguage] = useState<LanguageCode>(user?.preferredLanguage || 'en');
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const copy = UI_TRANSLATIONS[preferredLanguage] ?? UI_TRANSLATIONS.en;

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setStatusMsg(null);
    setErrorMsg(null);

    if (name.trim().length < 2) {
      setErrorMsg('Display name must be at least 2 characters.');
      return;
    }

    setSaving(true);
    try {
      await updateProfile({ name: name.trim(), preferredLanguage });
      setStatusMsg('Profile settings saved.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to save profile right now.');
    } finally {
      setSaving(false);
    }
  }

  async function handleLogout() {
    await logout();
    navigate('/login', { replace: true });
  }

  return (
    <div className="min-h-screen flex flex-col" style={{ backgroundColor: 'var(--bg-page)' }}>
      <TopBar
        copy={copy}
        onFocusAnalyzer={() => navigate('/#analyzer')}
        onOpenIncident={() => navigate('/')}
      />

      <main className="flex-1 mx-auto w-full max-w-3xl px-4 sm:px-6 py-10 space-y-6">
        <section className="shield-main-card p-6 sm:p-8 space-y-6" aria-label="Account Profile">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b pb-5" style={{ borderColor: 'var(--border-subtle)' }}>
            <div className="flex items-center gap-3.5">
              <span
                className="inline-flex h-12 w-12 items-center justify-center rounded-2xl text-white shadow-sm"
                style={{
                  background: 'linear-gradient(135deg, var(--brand-purple), var(--brand-blue), var(--brand-pink))',
                }}
                aria-hidden="true"
              >
                <User className="h-6 w-6" />
              </span>
              <div>
                <h1 className="text-2xl font-extrabold tracking-tight" style={{ color: 'var(--text-primary)' }}>
                  Your Account Profile
                </h1>
                <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
                  {user?.email} · Signed in via {user?.authProvider === 'google' ? 'Google' : 'Email & Password'}
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-full border-2 px-4 py-2 text-xs sm:text-sm font-bold hover:opacity-85 cursor-pointer"
              style={{
                borderColor: 'var(--risk-critical-border)',
                color: 'var(--risk-critical-text)',
                backgroundColor: 'var(--risk-critical-bg)',
              }}
            >
              <LogOut className="h-4 w-4" aria-hidden="true" />
              <span>Log out</span>
            </button>
          </div>

          <div
            className="rounded-2xl border p-4 flex items-start gap-3 text-xs sm:text-sm"
            style={{
              backgroundColor: 'var(--risk-low-bg)',
              borderColor: 'var(--risk-low-border)',
              color: 'var(--risk-low-text)',
            }}
          >
            <ShieldCheck className="h-5 w-5 shrink-0 mt-0.5" aria-hidden="true" />
            <p className="font-medium">
              <strong>Privacy guarantee:</strong> Your account only stores your name, email, hashed password, and language preference. Scanned messages, URLs, and emails are never linked to your profile.
            </p>
          </div>

          <div aria-live="polite">
            {errorMsg && (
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
                <span>{errorMsg}</span>
              </div>
            )}

            {statusMsg && (
              <div
                role="status"
                className="rounded-xl border-2 px-3.5 py-3 flex items-center gap-2 text-xs sm:text-sm font-semibold"
                style={{
                  backgroundColor: 'var(--risk-low-bg)',
                  borderColor: 'var(--risk-low-border)',
                  color: 'var(--risk-low-text)',
                }}
              >
                <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{statusMsg}</span>
              </div>
            )}
          </div>

          <form onSubmit={handleSave} className="space-y-5">
            <div className="space-y-1.5">
              <label htmlFor="profile-name" className="block text-sm font-bold">
                Display name
              </label>
              <input
                id="profile-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                autoComplete="name"
                className="shield-input-auth w-full px-4 py-3 text-sm sm:text-base min-h-[46px]"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="profile-language" className="block text-sm font-bold">
                Default analyzer language
              </label>
              <select
                id="profile-language"
                value={preferredLanguage}
                onChange={(e) => setPreferredLanguage(e.target.value as LanguageCode)}
                className="shield-input-auth w-full px-4 py-3 text-sm sm:text-base min-h-[46px]"
              >
                <option value="en">English</option>
                <option value="hi">हिन्दी (Hindi)</option>
                <option value="ta">தமிழ் (Tamil)</option>
              </select>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              <Link
                to="/"
                className="text-sm font-bold underline underline-offset-4"
                style={{ color: 'var(--brand-purple)' }}
              >
                ← Back to Scam Analyzer
              </Link>

              <button
                type="submit"
                disabled={saving}
                className="shield-btn-primary rounded-full px-6 py-2.5 text-sm font-extrabold inline-flex items-center gap-2 disabled:opacity-65 cursor-pointer min-h-[44px]"
              >
                {saving && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                <span>{saving ? 'Saving...' : 'Save changes'}</span>
              </button>
            </div>
          </form>
        </section>
      </main>
    </div>
  );
}
