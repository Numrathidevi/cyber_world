import { CheckCircle2, Circle } from 'lucide-react';

export interface PasswordRuleCheck {
  id: string;
  label: string;
  passed: boolean;
}

export function evaluatePasswordRules(password: string): PasswordRuleCheck[] {
  return [
    { id: 'len', label: 'At least 8 characters', passed: password.length >= 8 },
    { id: 'upper', label: 'One uppercase letter (A–Z)', passed: /[A-Z]/.test(password) },
    { id: 'lower', label: 'One lowercase letter (a–z)', passed: /[a-z]/.test(password) },
    { id: 'num', label: 'One number (0–9)', passed: /[0-9]/.test(password) },
    { id: 'special', label: 'One special symbol (!@#$...)', passed: /[^A-Za-z0-9]/.test(password) },
  ];
}

export function isPasswordStrong(password: string): boolean {
  return evaluatePasswordRules(password).every((rule) => rule.passed);
}

/**
 * Live password-strength meter pairing progress fill with explicit icon + text rules.
 */
export function PasswordStrength({ password, id }: { password: string; id?: string }) {
  const rules = evaluatePasswordRules(password);
  const passedCount = rules.filter((r) => r.passed).length;

  const strengthLabel =
    password.length === 0
      ? 'Enter a strong password'
      : passedCount <= 2
        ? 'Weak'
        : passedCount <= 4
          ? 'Fair'
          : 'Strong';

  const barColor =
    passedCount <= 2
      ? 'var(--risk-critical-border)'
      : passedCount <= 4
        ? 'var(--risk-medium-border)'
        : 'var(--risk-low-border)';

  return (
    <div
      id={id}
      className="rounded-xl border p-3.5 space-y-2.5"
      style={{
        backgroundColor: 'var(--bg-card-muted)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      <div className="flex items-center justify-between text-xs font-bold">
        <span style={{ color: 'var(--text-secondary)' }}>Password strength</span>
        <span style={{ color: passedCount === 5 ? 'var(--risk-low-text)' : 'var(--text-primary)' }}>
          {strengthLabel} ({passedCount}/5)
        </span>
      </div>

      <div className="h-2 w-full rounded-full overflow-hidden" style={{ backgroundColor: 'var(--border-subtle)' }}>
        <div
          className="h-full rounded-full transition-all duration-200"
          style={{
            width: `${(passedCount / 5) * 100}%`,
            backgroundColor: barColor,
          }}
        />
      </div>

      <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-xs">
        {rules.map((rule) => (
          <li
            key={rule.id}
            className="flex items-center gap-1.5 font-medium"
            style={{ color: rule.passed ? 'var(--risk-low-text)' : 'var(--text-secondary)' }}
          >
            {rule.passed ? (
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            ) : (
              <Circle className="h-3.5 w-3.5 shrink-0 opacity-60" aria-hidden="true" />
            )}
            <span>{rule.label}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
