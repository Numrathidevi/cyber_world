import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ChevronDown, LogOut, Shield, User } from 'lucide-react';
import { useAuth } from '../context/AuthContext.tsx';
import type { UiCopy } from '../i18n/translations.ts';

interface TopBarProps {
  copy: UiCopy;
  onFocusAnalyzer: () => void;
  onOpenIncident: () => void;
}

export function TopBar({ copy, onFocusAnalyzer, onOpenIncident }: TopBarProps) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [menuOpen, setMenuOpen] = useState(false);
  const dropdownRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    function handleOutsideClick(e: MouseEvent) {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    }
    function handleEscape(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        setMenuOpen(false);
      }
    }
    document.addEventListener('mousedown', handleOutsideClick);
    document.addEventListener('keydown', handleEscape);
    return () => {
      document.removeEventListener('mousedown', handleOutsideClick);
      document.removeEventListener('keydown', handleEscape);
    };
  }, []);

  async function handleLogout() {
    setMenuOpen(false);
    await logout();
    navigate('/login');
  }

  return (
    <header
      className="sticky top-0 z-40 border-b backdrop-blur-md"
      style={{
        backgroundColor: 'var(--bg-header)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <Link
          to="/"
          className="flex items-center gap-2.5 font-extrabold tracking-tight whitespace-nowrap shrink-0"
          style={{ color: 'var(--text-primary)' }}
        >
          <span
            className="inline-flex h-9 w-9 items-center justify-center rounded-xl text-white shadow-sm"
            style={{
              background: 'linear-gradient(135deg, var(--brand-purple), var(--brand-blue), var(--brand-pink))',
            }}
            aria-hidden="true"
          >
            <Shield className="h-5 w-5" />
          </span>
          <span className="text-base sm:text-lg font-extrabold">{copy.brand}</span>
        </Link>

        <nav
          aria-label="Primary navigation"
          className="hidden md:flex items-center gap-1.5 text-sm font-semibold"
          style={{ color: 'var(--text-secondary)' }}
        >
          <a
            href="/#analyzer"
            className="rounded-full px-3.5 py-2 transition-colors whitespace-nowrap shrink-0 hover:bg-purple-100/80 hover:text-purple-900 dark:hover:bg-purple-900/40 dark:hover:text-purple-100"
          >
            {copy.navAnalyzer}
          </a>
          <a
            href="/#how-it-works"
            className="rounded-full px-3.5 py-2 transition-colors whitespace-nowrap shrink-0 hover:bg-purple-100/80 hover:text-purple-900 dark:hover:bg-purple-900/40 dark:hover:text-purple-100"
          >
            {copy.navHowItWorks}
          </a>
          <a
            href="/#safety-guide"
            className="rounded-full px-3.5 py-2 transition-colors whitespace-nowrap shrink-0 hover:bg-purple-100/80 hover:text-purple-900 dark:hover:bg-purple-900/40 dark:hover:text-purple-100"
          >
            {copy.navSafetyGuide}
          </a>
          <button
            type="button"
            onClick={onOpenIncident}
            className="rounded-full px-3.5 py-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer hover:bg-purple-100/80 hover:text-purple-900 dark:hover:bg-purple-900/40 dark:hover:text-purple-100"
          >
            {copy.navRecovery}
          </button>
        </nav>

        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={onFocusAnalyzer}
            className="shield-btn-primary rounded-full px-4 py-2 text-xs sm:text-sm font-semibold whitespace-nowrap shrink-0 cursor-pointer min-h-[42px]"
          >
            {copy.primaryCta}
          </button>

          {user ? (
            <div ref={dropdownRef} className="relative">
              <button
                type="button"
                aria-haspopup="menu"
                aria-expanded={menuOpen}
                onClick={() => setMenuOpen((prev) => !prev)}
                className="inline-flex items-center gap-1.5 rounded-full border-2 px-3.5 py-2 text-xs sm:text-sm font-bold whitespace-nowrap cursor-pointer min-h-[42px]"
                style={{
                  borderColor: 'var(--border-input)',
                  backgroundColor: 'var(--bg-card)',
                  color: 'var(--text-primary)',
                }}
              >
                <User className="h-4 w-4 text-purple-600 dark:text-purple-300" aria-hidden="true" />
                <span className="max-w-[120px] truncate">{user.name}</span>
                <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
              </button>

              {menuOpen && (
                <div
                  role="menu"
                  aria-label="Account menu"
                  className="shield-card absolute right-0 mt-2 w-48 rounded-2xl p-1.5 shadow-xl z-50"
                >
                  <Link
                    role="menuitem"
                    to="/profile"
                    onClick={() => setMenuOpen(false)}
                    className="flex items-center gap-2 rounded-xl px-3 py-2 text-sm font-semibold hover:bg-purple-100/70 dark:hover:bg-purple-900/40"
                    style={{ color: 'var(--text-primary)' }}
                  >
                    <User className="h-4 w-4" aria-hidden="true" />
                    <span>Profile</span>
                  </Link>
                  <button
                    role="menuitem"
                    type="button"
                    onClick={handleLogout}
                    className="w-full flex items-center gap-2 rounded-xl px-3 py-2 text-sm font-semibold text-left hover:bg-red-50 dark:hover:bg-red-950/50 cursor-pointer"
                    style={{ color: 'var(--risk-critical-text)' }}
                  >
                    <LogOut className="h-4 w-4" aria-hidden="true" />
                    <span>Logout</span>
                  </button>
                </div>
              )}
            </div>
          ) : (
            <Link
              to="/login"
              className="rounded-full border-2 px-4 py-2 text-xs sm:text-sm font-bold whitespace-nowrap shrink-0 hover:opacity-85 inline-flex items-center min-h-[42px]"
              style={{
                borderColor: 'var(--border-input)',
                backgroundColor: 'var(--bg-card)',
                color: 'var(--text-primary)',
              }}
            >
              Sign in
            </Link>
          )}
        </div>
      </div>
    </header>
  );
}
