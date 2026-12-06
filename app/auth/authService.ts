import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import { getAppDb } from '../db/sqlite.ts';
import type { LanguageCode } from '../types.ts';
import { logEvent } from '../utils/resilience.ts';

export interface PublicUser {
  id: string;
  name: string;
  email: string;
  authProvider: 'local' | 'google';
  preferredLanguage: LanguageCode;
  createdAt: string;
}

export interface SessionResult {
  user: PublicUser;
  signedToken: string;
  rememberMe: boolean;
  maxAgeMs: number;
}

export interface SessionLookupResult {
  user: PublicUser | null;
  sessionExpired: boolean;
  refreshed?: {
    signedToken: string;
    rememberMe: boolean;
    maxAgeMs: number;
  };
}

export class AuthError extends Error {
  statusCode: number;
  code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

const BCRYPT_ROUNDS = process.env.VITEST === 'true' ? 10 : 12;
// Precomputed dummy hash used when email does not exist so login timing stays uniform
const DUMMY_PASSWORD_HASH = bcrypt.hashSync('ScamShield!Dummy#99', 10);

const STANDARD_SESSION_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
const REMEMBER_SESSION_TTL_MS = 14 * 24 * 60 * 60 * 1000; // 14 days
const SLIDING_REFRESH_THRESHOLD_MS = 10 * 60 * 1000; // Refresh expiry if idle > 10 mins
const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 15 * 60 * 1000; // 15 minutes
const RESET_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 minutes

let ephemeralSigningSecret: string | null = null;

function getSigningSecret(): string {
  const configured = (process.env.SESSION_SECRET || process.env.JWT_SECRET || '').trim();
  if (configured.length >= 16) {
    return configured;
  }
  if (!ephemeralSigningSecret) {
    ephemeralSigningSecret = crypto.randomBytes(32).toString('hex');
  }
  return ephemeralSigningSecret;
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function validatePasswordStrength(password: string): string[] {
  const errors: string[] = [];
  if (password.length < 8) {
    errors.push('Password must be at least 8 characters long.');
  }
  if (password.length > 128) {
    errors.push('Password must be 128 characters or fewer.');
  }
  if (!/[A-Z]/.test(password)) {
    errors.push('Include at least one uppercase letter.');
  }
  if (!/[a-z]/.test(password)) {
    errors.push('Include at least one lowercase letter.');
  }
  if (!/[0-9]/.test(password)) {
    errors.push('Include at least one number.');
  }
  if (!/[^A-Za-z0-9]/.test(password)) {
    errors.push('Include at least one special character (e.g. !@#$%).');
  }
  return errors;
}

function signSessionId(sessionId: string): string {
  const sig = crypto
    .createHmac('sha256', getSigningSecret())
    .update(sessionId)
    .digest('hex');
  return `${sessionId}.${sig}`;
}

function verifySignedSessionToken(signedToken: string): string | null {
  const parts = signedToken.split('.');
  if (parts.length !== 2) return null;
  const [sessionId, providedSig] = parts;
  if (!/^[a-f0-9]{64}$/i.test(sessionId) || !/^[a-f0-9]{64}$/i.test(providedSig)) {
    return null;
  }
  const expectedSig = crypto
    .createHmac('sha256', getSigningSecret())
    .update(sessionId)
    .digest('hex');

  const a = Buffer.from(providedSig, 'hex');
  const b = Buffer.from(expectedSig, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }
  return sessionId;
}

function mapUserRow(row: {
  id: string;
  name: string;
  email: string;
  auth_provider: string;
  preferred_language: string;
  created_at: string;
}): PublicUser {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    authProvider: row.auth_provider === 'google' ? 'google' : 'local',
    preferredLanguage: (['en', 'hi', 'ta'].includes(row.preferred_language)
      ? row.preferred_language
      : 'en') as LanguageCode,
    createdAt: row.created_at,
  };
}

function createSessionForUser(user: PublicUser, rememberMe: boolean): SessionResult {
  const db = getAppDb();
  const sessionId = crypto.randomBytes(32).toString('hex');
  const tokenHash = sha256Hex(sessionId);
  const now = Date.now();
  const maxAgeMs = rememberMe ? REMEMBER_SESSION_TTL_MS : STANDARD_SESSION_TTL_MS;
  const nowIso = new Date(now).toISOString();
  const expiresAtIso = new Date(now + maxAgeMs).toISOString();

  db.prepare(`
    INSERT INTO sessions (id, user_id, token_hash, remember_me, expires_at, last_seen_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(
    crypto.randomUUID(),
    user.id,
    tokenHash,
    rememberMe ? 1 : 0,
    expiresAtIso,
    nowIso,
    nowIso,
  );

  return {
    user,
    signedToken: signSessionId(sessionId),
    rememberMe,
    maxAgeMs,
  };
}

export async function signupUser(input: {
  name: string;
  email: string;
  password: string;
  acceptedTerms: boolean;
}): Promise<SessionResult> {
  if (!input.acceptedTerms) {
    throw new AuthError(400, 'terms_required', 'Please accept the Terms and Privacy Policy to continue.');
  }

  const strengthErrors = validatePasswordStrength(input.password);
  if (strengthErrors.length > 0) {
    throw new AuthError(400, 'weak_password', strengthErrors[0]);
  }

  const db = getAppDb();
  const normalizedEmail = normalizeEmail(input.email);
  const cleanName = input.name.trim().replace(/\s+/g, ' ');

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail) as
    | { id: string }
    | undefined;
  if (existing) {
    throw new AuthError(409, 'email_in_use', 'An account with this email already exists.');
  }

  const passwordHash = await bcrypt.hash(input.password, BCRYPT_ROUNDS);
  const nowIso = new Date().toISOString();
  const userId = crypto.randomUUID();

  try {
    db.prepare(`
      INSERT INTO users (
        id, name, email, password_hash, auth_provider, preferred_language, terms_accepted_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'local', 'en', ?, ?, ?)
    `).run(userId, cleanName, normalizedEmail, passwordHash, nowIso, nowIso, nowIso);
  } catch (err) {
    if (err instanceof Error && err.message.toLowerCase().includes('unique')) {
      throw new AuthError(409, 'email_in_use', 'An account with this email already exists.');
    }
    throw err;
  }

  const user: PublicUser = {
    id: userId,
    name: cleanName,
    email: normalizedEmail,
    authProvider: 'local',
    preferredLanguage: 'en',
    createdAt: nowIso,
  };

  logEvent('info', 'auth_signup_succeeded', { userId });
  return createSessionForUser(user, false);
}

export async function loginUser(input: {
  email: string;
  password: string;
  rememberMe?: boolean;
}): Promise<SessionResult> {
  const db = getAppDb();
  const normalizedEmail = normalizeEmail(input.email);
  const attemptKey = sha256Hex(normalizedEmail);
  const now = Date.now();
  const nowIso = new Date(now).toISOString();

  // Check lockout before verifying password (keyed by email hash regardless of account existence)
  const attemptRow = db.prepare(
    'SELECT failed_count, locked_until FROM login_attempts WHERE attempt_key = ?',
  ).get(attemptKey) as { failed_count: number; locked_until: string | null } | undefined;

  if (attemptRow?.locked_until && Date.parse(attemptRow.locked_until) > now) {
    throw new AuthError(
      423,
      'account_locked',
      'Too many failed sign-in attempts. Please wait 15 minutes before trying again.',
    );
  }

  const userRow = db.prepare(`
    SELECT id, name, email, password_hash, auth_provider, preferred_language, created_at
    FROM users
    WHERE email = ?
  `).get(normalizedEmail) as
    | {
        id: string;
        name: string;
        email: string;
        password_hash: string | null;
        auth_provider: string;
        preferred_language: string;
        created_at: string;
      }
    | undefined;

  // Constant-time-aligned comparison even when user does not exist or has no local password
  const hashToCheck = userRow?.password_hash || DUMMY_PASSWORD_HASH;
  const passwordMatches = await bcrypt.compare(input.password, hashToCheck);

  if (!userRow || !userRow.password_hash || !passwordMatches) {
    const previousFails =
      attemptRow?.locked_until && Date.parse(attemptRow.locked_until) <= now
        ? 0
        : attemptRow?.failed_count ?? 0;
    const nextFails = previousFails + 1;
    const shouldLock = nextFails >= MAX_FAILED_LOGIN_ATTEMPTS;
    const lockedUntilIso = shouldLock ? new Date(now + LOCKOUT_DURATION_MS).toISOString() : null;

    db.prepare(`
      INSERT INTO login_attempts (attempt_key, failed_count, locked_until, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(attempt_key) DO UPDATE SET
        failed_count = excluded.failed_count,
        locked_until = excluded.locked_until,
        updated_at = excluded.updated_at
    `).run(attemptKey, nextFails, lockedUntilIso, nowIso);

    logEvent('warn', 'auth_login_failed', {
      attemptCount: nextFails,
      locked: shouldLock,
    });

    if (shouldLock) {
      throw new AuthError(
        423,
        'account_locked',
        'Too many failed sign-in attempts. Please wait 15 minutes before trying again.',
      );
    }

    throw new AuthError(401, 'invalid_credentials', 'Invalid email or password.');
  }

  // Clear failed login attempts on success
  db.prepare('DELETE FROM login_attempts WHERE attempt_key = ?').run(attemptKey);

  const user = mapUserRow(userRow);
  logEvent('info', 'auth_login_succeeded', { userId: user.id });
  return createSessionForUser(user, Boolean(input.rememberMe));
}

export function getSessionUser(signedToken: string | undefined): SessionLookupResult {
  if (!signedToken) {
    return { user: null, sessionExpired: false };
  }

  const sessionId = verifySignedSessionToken(signedToken);
  if (!sessionId) {
    return { user: null, sessionExpired: true };
  }

  const db = getAppDb();
  const tokenHash = sha256Hex(sessionId);
  const row = db.prepare(`
    SELECT
      s.id AS session_row_id,
      s.remember_me,
      s.expires_at,
      s.last_seen_at,
      u.id,
      u.name,
      u.email,
      u.auth_provider,
      u.preferred_language,
      u.created_at
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).get(tokenHash) as
    | {
        session_row_id: string;
        remember_me: number;
        expires_at: string;
        last_seen_at: string;
        id: string;
        name: string;
        email: string;
        auth_provider: string;
        preferred_language: string;
        created_at: string;
      }
    | undefined;

  if (!row) {
    return { user: null, sessionExpired: true };
  }

  const now = Date.now();
  if (Date.parse(row.expires_at) <= now) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(row.session_row_id);
    return { user: null, sessionExpired: true };
  }

  const user = mapUserRow(row);
  const rememberMe = Boolean(row.remember_me);
  const maxAgeMs = rememberMe ? REMEMBER_SESSION_TTL_MS : STANDARD_SESSION_TTL_MS;
  const lastSeenMs = Date.parse(row.last_seen_at);

  if (Number.isFinite(lastSeenMs) && now - lastSeenMs > SLIDING_REFRESH_THRESHOLD_MS) {
    const nowIso = new Date(now).toISOString();
    const newExpiresIso = new Date(now + maxAgeMs).toISOString();
    db.prepare('UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE id = ?').run(
      nowIso,
      newExpiresIso,
      row.session_row_id,
    );
    return {
      user,
      sessionExpired: false,
      refreshed: {
        signedToken,
        rememberMe,
        maxAgeMs,
      },
    };
  }

  return { user, sessionExpired: false };
}

export function logoutSession(signedToken: string | undefined): void {
  if (!signedToken) return;
  const sessionId = verifySignedSessionToken(signedToken);
  if (!sessionId) return;
  const db = getAppDb();
  db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256Hex(sessionId));
}

/**
 * Generates a password reset token if the account exists and queues delivery
 * through the configured email stub without leaking whether the email exists.
 */
export function requestPasswordReset(email: string): {
  message: string;
  deliveryMode: 'stub';
} {
  const db = getAppDb();
  const normalizedEmail = normalizeEmail(email);
  const userRow = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail) as
    | { id: string }
    | undefined;

  if (userRow) {
    const rawToken = crypto.randomBytes(24).toString('hex');
    const tokenHash = sha256Hex(rawToken);
    const now = Date.now();
    const nowIso = new Date(now).toISOString();
    const expiresIso = new Date(now + RESET_TOKEN_TTL_MS).toISOString();

    db.prepare('DELETE FROM password_resets WHERE user_id = ? AND used_at IS NULL').run(userRow.id);
    db.prepare(`
      INSERT INTO password_resets (id, user_id, token_hash, expires_at, used_at, created_at)
      VALUES (?, ?, ?, ?, NULL, ?)
    `).run(crypto.randomUUID(), userRow.id, tokenHash, expiresIso, nowIso);

    // Email delivery stub: log audit metadata only (never log token or email)
    logEvent('info', 'password_reset_stub_queued', {
      userId: userRow.id,
      deliveryMode: process.env.PASSWORD_RESET_EMAIL_MODE || 'stub',
      expiresInMinutes: 15,
    });
  }

  return {
    message:
      'If an account exists for that email address, password reset instructions have been prepared.',
    deliveryMode: 'stub',
  };
}

/**
 * Helper for automated backend tests to issue a verifiable reset token directly
 * without exposing tokens on the public forgot-password endpoint.
 */
export function issueResetTokenForTest(email: string): string | null {
  const db = getAppDb();
  const userRow = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizeEmail(email)) as
    | { id: string }
    | undefined;
  if (!userRow) return null;
  const rawToken = crypto.randomBytes(24).toString('hex');
  const now = Date.now();
  db.prepare('DELETE FROM password_resets WHERE user_id = ? AND used_at IS NULL').run(userRow.id);
  db.prepare(`
    INSERT INTO password_resets (id, user_id, token_hash, expires_at, used_at, created_at)
    VALUES (?, ?, ?, ?, NULL, ?)
  `).run(
    crypto.randomUUID(),
    userRow.id,
    sha256Hex(rawToken),
    new Date(now + RESET_TOKEN_TTL_MS).toISOString(),
    new Date(now).toISOString(),
  );
  return rawToken;
}

export async function resetPasswordWithToken(input: {
  token: string;
  newPassword: string;
}): Promise<void> {
  const strengthErrors = validatePasswordStrength(input.newPassword);
  if (strengthErrors.length > 0) {
    throw new AuthError(400, 'weak_password', strengthErrors[0]);
  }

  const db = getAppDb();
  const tokenHash = sha256Hex(input.token.trim());
  const now = Date.now();
  const nowIso = new Date(now).toISOString();

  const row = db.prepare(`
    SELECT id, user_id, expires_at, used_at
    FROM password_resets
    WHERE token_hash = ?
  `).get(tokenHash) as
    | { id: string; user_id: string; expires_at: string; used_at: string | null }
    | undefined;

  if (!row || row.used_at || Date.parse(row.expires_at) <= now) {
    throw new AuthError(400, 'invalid_reset_token', 'This reset token is invalid or has expired.');
  }

  const passwordHash = await bcrypt.hash(input.newPassword, BCRYPT_ROUNDS);
  db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?').run(
    passwordHash,
    nowIso,
    row.user_id,
  );
  db.prepare('UPDATE password_resets SET used_at = ? WHERE id = ?').run(nowIso, row.id);
  // Invalidate active sessions after password reset
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(row.user_id);

  logEvent('info', 'password_reset_completed', { userId: row.user_id });
}

export function updateUserProfile(
  userId: string,
  input: { name: string; preferredLanguage: LanguageCode },
): PublicUser {
  const db = getAppDb();
  const cleanName = input.name.trim().replace(/\s+/g, ' ');
  const nowIso = new Date().toISOString();

  db.prepare(`
    UPDATE users
    SET name = ?, preferred_language = ?, updated_at = ?
    WHERE id = ?
  `).run(cleanName, input.preferredLanguage, nowIso, userId);

  const row = db.prepare(`
    SELECT id, name, email, auth_provider, preferred_language, created_at
    FROM users
    WHERE id = ?
  `).get(userId) as
    | {
        id: string;
        name: string;
        email: string;
        auth_provider: string;
        preferred_language: string;
        created_at: string;
      }
    | undefined;

  if (!row) {
    throw new AuthError(404, 'user_not_found', 'Account not found.');
  }
  return mapUserRow(row);
}

export function isGoogleAuthConfigured(): boolean {
  return (
    process.env.GOOGLE_AUTH_ENABLED === 'true' &&
    Boolean(process.env.GOOGLE_CLIENT_ID?.trim()) &&
    Boolean(process.env.GOOGLE_CLIENT_SECRET?.trim())
  );
}

export function loginOrCreateGoogleUser(input: { name: string; email: string }): SessionResult {
  const db = getAppDb();
  const normalizedEmail = normalizeEmail(input.email);
  const existing = db.prepare(`
    SELECT id, name, email, auth_provider, preferred_language, created_at
    FROM users
    WHERE email = ?
  `).get(normalizedEmail) as
    | {
        id: string;
        name: string;
        email: string;
        auth_provider: string;
        preferred_language: string;
        created_at: string;
      }
    | undefined;

  if (existing) {
    return createSessionForUser(mapUserRow(existing), true);
  }

  const nowIso = new Date().toISOString();
  const userId = crypto.randomUUID();
  const cleanName = input.name.trim().replace(/\s+/g, ' ') || 'Google User';

  db.prepare(`
    INSERT INTO users (
      id, name, email, password_hash, auth_provider, preferred_language, terms_accepted_at, created_at, updated_at
    ) VALUES (?, ?, ?, NULL, 'google', 'en', ?, ?, ?)
  `).run(userId, cleanName, normalizedEmail, nowIso, nowIso, nowIso);

  return createSessionForUser(
    {
      id: userId,
      name: cleanName,
      email: normalizedEmail,
      authProvider: 'google',
      preferredLanguage: 'en',
      createdAt: nowIso,
    },
    true,
  );
}
