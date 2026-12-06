import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { useAuth } from '../context/AuthContext.tsx';

/**
 * Guards account-only routes (/profile, etc.) by redirecting unauthenticated
 * visitors to /login with a clear return path and session-expiry notice.
 */
export function ProtectedRoute({ children }: { children: ReactNode }) {
  const { user, loading, sessionExpiredNotice } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="min-h-[60vh] flex flex-col items-center justify-center gap-3 px-4" role="status" aria-live="polite">
        <span
          className="inline-flex h-12 w-12 items-center justify-center rounded-2xl text-white shadow-md animate-pulse"
          style={{
            background: 'linear-gradient(135deg, var(--brand-purple), var(--brand-blue), var(--brand-pink))',
          }}
          aria-hidden="true"
        >
          <Shield className="h-6 w-6" />
        </span>
        <p className="text-sm font-semibold" style={{ color: 'var(--text-secondary)' }}>
          Checking your session...
        </p>
      </div>
    );
  }

  if (!user) {
    return (
      <Navigate
        to="/login"
        replace
        state={{
          from: location.pathname,
          sessionNotice: sessionExpiredNotice || 'Please sign in again to view your account.',
        }}
      />
    );
  }

  return <>{children}</>;
}
