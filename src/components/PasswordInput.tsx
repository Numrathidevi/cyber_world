import { forwardRef, useState } from 'react';
import { AlertCircle, Eye, EyeOff, Lock } from 'lucide-react';

interface PasswordInputProps {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  autoComplete: 'current-password' | 'new-password';
  placeholder?: string;
  error?: string | null;
  describedByExtra?: string;
}

/**
 * Accessible rounded password field with icon, Show/Hide toggle,
 * inline error indicator, and ref forwarding for error focus management.
 */
export const PasswordInput = forwardRef<HTMLInputElement, PasswordInputProps>(
  function PasswordInput(
    { id, label, value, onChange, autoComplete, placeholder, error, describedByExtra },
    ref,
  ) {
    const [visible, setVisible] = useState(false);
    const errorId = `${id}-error`;
    const describedBy = [error ? errorId : null, describedByExtra || null].filter(Boolean).join(' ') || undefined;

    return (
      <div className="space-y-1.5">
        <label htmlFor={id} className="block text-sm font-bold" style={{ color: 'var(--text-primary)' }}>
          {label}
        </label>
        <div className="relative flex items-center">
          <Lock
            className="pointer-events-none absolute left-3.5 h-4 w-4"
            style={{ color: 'var(--text-secondary)' }}
            aria-hidden="true"
          />
          <input
            ref={ref}
            id={id}
            type={visible ? 'text' : 'password'}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            autoComplete={autoComplete}
            placeholder={placeholder}
            aria-invalid={Boolean(error)}
            aria-describedby={describedBy}
            className="shield-input-auth w-full pl-10 pr-24 py-3 text-sm sm:text-base placeholder:opacity-55 min-h-[46px]"
          />
          <button
            type="button"
            onClick={() => setVisible((prev) => !prev)}
            aria-pressed={visible}
            aria-label={visible ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
            className="absolute right-2 inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-bold hover:opacity-80 cursor-pointer"
            style={{ color: 'var(--brand-purple)' }}
          >
            {visible ? <EyeOff className="h-3.5 w-3.5" aria-hidden="true" /> : <Eye className="h-3.5 w-3.5" aria-hidden="true" />}
            <span>{visible ? 'Hide' : 'Show'}</span>
          </button>
        </div>
        {error && (
          <p
            id={errorId}
            className="flex items-center gap-1.5 text-xs font-semibold pt-0.5"
            style={{ color: 'var(--risk-critical-text)' }}
          >
            <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </p>
        )}
      </div>
    );
  },
);
