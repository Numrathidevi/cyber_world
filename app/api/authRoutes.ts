import crypto from 'node:crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import {
  AuthError,
  getSessionUser,
  isGoogleAuthConfigured,
  loginOrCreateGoogleUser,
  loginUser,
  logoutSession,
  requestPasswordReset,
  resetPasswordWithToken,
  signupUser,
  updateUserProfile,
  type PublicUser,
} from '../auth/authService.ts';
import { LanguageCode } from '../types.ts';
import { logEvent } from '../utils/resilience.ts';

export const SESSION_COOKIE_NAME = 'scamshield_session';
export const CSRF_COOKIE_NAME = 'scamshield_csrf';
const OAUTH_STATE_COOKIE_NAME = 'scamshield_google_state';

interface AuthRateBucket {
  count: number;
  resetAt: number;
}

const authRateBuckets = new Map<string, AuthRateBucket>();
const AUTH_WINDOW_MS = 15 * 60 * 1000;
const AUTH_MAX_REQUESTS = 40;

function authRateLimiter(req: Request, res: Response, next: NextFunction): void {
  const key = req.ip || 'unknown';
  const now = Date.now();
  const bucket = authRateBuckets.get(key);

  if (!bucket || now > bucket.resetAt) {
    authRateBuckets.set(key, { count: 1, resetAt: now + AUTH_WINDOW_MS });
    next();
    return;
  }

  if (bucket.count >= AUTH_MAX_REQUESTS) {
    res.status(429).json({
      error: 'rate_limit_exceeded',
      message: 'Too many authentication attempts. Please wait a few minutes and try again.',
    });
    return;
  }

  bucket.count += 1;
  next();
}

export function resetAuthRateLimiterForTests(): void {
  authRateBuckets.clear();
}

function isHttpsRequest(req: Request): boolean {
  const forwarded = req.headers['x-forwarded-proto'];
  if (typeof forwarded === 'string' && forwarded.split(',')[0].trim() === 'https') {
    return true;
  }
  return Boolean(req.secure);
}

/**
 * Emits cookies directly via Set-Cookie. Uses HttpOnly; Secure; SameSite=None; Partitioned
 * on HTTPS (so preview iframes and top-level browsers both persist sessions) and
 * HttpOnly; SameSite=Lax on local plain HTTP.
 */
function serializeCookie(
  name: string,
  value: string,
  options: {
    httpOnly: boolean;
    maxAgeSeconds?: number;
    isHttps: boolean;
  },
): string {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/'];
  if (typeof options.maxAgeSeconds === 'number') {
    parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAgeSeconds))}`);
  }
  if (options.httpOnly) {
    parts.push('HttpOnly');
  }
  if (options.isHttps) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  return parts.join('; ');
}

function emitSessionCookies(
  req: Request,
  res: Response,
  signedToken: string,
  maxAgeMs: number,
): string {
  const isHttps = isHttpsRequest(req);
  const csrfToken = crypto.randomBytes(24).toString('hex');
  res.append(
    'Set-Cookie',
    serializeCookie(SESSION_COOKIE_NAME, signedToken, {
      httpOnly: true,
      maxAgeSeconds: Math.floor(maxAgeMs / 1000),
      isHttps,
    }),
  );
  res.append(
    'Set-Cookie',
    serializeCookie(CSRF_COOKIE_NAME, csrfToken, {
      httpOnly: false,
      maxAgeSeconds: Math.floor(maxAgeMs / 1000),
      isHttps,
    }),
  );
  return csrfToken;
}

function clearSessionCookies(req: Request, res: Response): void {
  const isHttps = isHttpsRequest(req);
  res.append(
    'Set-Cookie',
    serializeCookie(SESSION_COOKIE_NAME, '', { httpOnly: true, maxAgeSeconds: 0, isHttps }),
  );
}

function ensureCsrfCookie(req: Request, res: Response): string {
  const existing = req.cookies?.[CSRF_COOKIE_NAME];
  if (typeof existing === 'string' && /^[a-f0-9]{48}$/i.test(existing)) {
    return existing;
  }
  const token = crypto.randomBytes(24).toString('hex');
  res.append(
    'Set-Cookie',
    serializeCookie(CSRF_COOKIE_NAME, token, {
      httpOnly: false,
      maxAgeSeconds: 24 * 60 * 60,
      isHttps: isHttpsRequest(req),
    }),
  );
  return token;
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Verifies Origin/Host match (when Origin is provided) and double-submit CSRF
 * header/cookie equality for state-changing requests.
 */
function verifyOriginAndCsrf(requireDoubleSubmit: boolean) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const origin = req.headers.origin;
    if (typeof origin === 'string' && origin.length > 0) {
      try {
        const parsedOrigin = new URL(origin);
        const hostHeader = (req.headers['x-forwarded-host'] || req.headers.host || '').toString();
        const expectedHost = hostHeader.split(',')[0].trim().toLowerCase();
        if (expectedHost && parsedOrigin.host.toLowerCase() !== expectedHost) {
          res.status(403).json({
            error: 'csrf_origin_mismatch',
            message: 'Request origin is not permitted.',
          });
          return;
        }
      } catch {
        res.status(403).json({
          error: 'csrf_origin_invalid',
          message: 'Invalid request origin.',
        });
        return;
      }
    }

    const cookieCsrf = req.cookies?.[CSRF_COOKIE_NAME];
    const headerCsrf = req.headers['x-csrf-token'];

    if (requireDoubleSubmit || typeof cookieCsrf === 'string') {
      if (
        typeof cookieCsrf !== 'string' ||
        typeof headerCsrf !== 'string' ||
        !timingSafeEqualStr(cookieCsrf, headerCsrf)
      ) {
        res.status(403).json({
          error: 'csrf_invalid',
          message: 'Security verification failed (CSRF token missing or expired). Please refresh and try again.',
        });
        return;
      }
    }

    next();
  };
}

interface AuthenticatedRequest extends Request {
  authUser?: PublicUser;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const rawToken = req.cookies?.[SESSION_COOKIE_NAME];
  const lookup = getSessionUser(typeof rawToken === 'string' ? rawToken : undefined);

  if (!lookup.user) {
    if (lookup.sessionExpired) {
      clearSessionCookies(req, res);
    }
    res.status(401).json({
      error: lookup.sessionExpired ? 'session_expired' : 'unauthenticated',
      message: lookup.sessionExpired
        ? 'Your session has expired. Please sign in again.'
        : 'Please sign in to access this page.',
    });
    return;
  }

  if (lookup.refreshed) {
    res.append(
      'Set-Cookie',
      serializeCookie(SESSION_COOKIE_NAME, lookup.refreshed.signedToken, {
        httpOnly: true,
        maxAgeSeconds: Math.floor(lookup.refreshed.maxAgeMs / 1000),
        isHttps: isHttpsRequest(req),
      }),
    );
  }

  req.authUser = lookup.user;
  next();
}

const signupSchema = z
  .object({
    name: z.string().trim().min(2, 'Please enter your full name (at least 2 characters).').max(80),
    email: z.string().trim().email('Please enter a valid email address.').max(254),
    password: z.string().min(8, 'Password must be at least 8 characters long.').max(128),
    confirmPassword: z.string().min(1, 'Please confirm your password.'),
    acceptedTerms: z.boolean().refine((val) => val === true, {
      message: 'Please accept the Terms and Privacy Policy.',
    }),
  })
  .refine((data) => data.password === data.confirmPassword, {
    message: 'Passwords do not match.',
    path: ['confirmPassword'],
  });

const loginSchema = z.object({
  email: z.string().trim().email('Please enter a valid email address.').max(254),
  password: z.string().min(1, 'Please enter your password.').max(128),
  rememberMe: z.boolean().optional(),
});

const forgotPasswordSchema = z.object({
  email: z.string().trim().email('Please enter a valid email address.').max(254),
});

const resetPasswordSchema = z
  .object({
    token: z.string().trim().min(8, 'Please enter the password reset token.').max(256),
    newPassword: z.string().min(8, 'Password must be at least 8 characters long.').max(128),
    confirmPassword: z.string().min(1, 'Please confirm your new password.'),
  })
  .refine((data) => data.newPassword === data.confirmPassword, {
    message: 'Passwords do not match.',
    path: ['confirmPassword'],
  });

const profileUpdateSchema = z.object({
  name: z.string().trim().min(2, 'Name must be at least 2 characters.').max(80),
  preferredLanguage: z.nativeEnum(LanguageCode),
});

function handleValidationOrAuthError(error: unknown, res: Response, fallbackMsg: string): void {
  if (error instanceof z.ZodError) {
    const first = error.issues[0];
    res.status(400).json({
      error: 'validation_error',
      message: first?.message || 'Please check your input and try again.',
      field: first?.path?.[0] ? String(first.path[0]) : undefined,
    });
    return;
  }
  if (error instanceof AuthError) {
    res.status(error.statusCode).json({
      error: error.code,
      message: error.message,
    });
    return;
  }
  logEvent('error', 'auth_route_error', {
    errorType: error instanceof Error ? error.name : 'unknown',
  });
  res.status(500).json({
    error: 'internal_error',
    message: fallbackMsg,
  });
}

export function createAuthRouter(): express.Router {
  const router = express.Router();

  router.get('/csrf', (req: Request, res: Response) => {
    const csrfToken = ensureCsrfCookie(req, res);
    res.json({ csrfToken });
  });

  router.get('/providers', (_req: Request, res: Response) => {
    res.json({ googleEnabled: isGoogleAuthConfigured() });
  });

  router.get('/me', (req: Request, res: Response) => {
    const rawToken = req.cookies?.[SESSION_COOKIE_NAME];
    const lookup = getSessionUser(typeof rawToken === 'string' ? rawToken : undefined);
    const csrfToken = ensureCsrfCookie(req, res);

    if (!lookup.user) {
      if (lookup.sessionExpired) {
        clearSessionCookies(req, res);
      }
      res.json({
        authenticated: false,
        user: null,
        sessionExpired: lookup.sessionExpired,
        csrfToken,
        googleEnabled: isGoogleAuthConfigured(),
      });
      return;
    }

    if (lookup.refreshed) {
      res.append(
        'Set-Cookie',
        serializeCookie(SESSION_COOKIE_NAME, lookup.refreshed.signedToken, {
          httpOnly: true,
          maxAgeSeconds: Math.floor(lookup.refreshed.maxAgeMs / 1000),
          isHttps: isHttpsRequest(req),
        }),
      );
    }

    res.json({
      authenticated: true,
      user: lookup.user,
      sessionExpired: false,
      csrfToken,
      googleEnabled: isGoogleAuthConfigured(),
    });
  });

  router.post(
    '/signup',
    authRateLimiter,
    verifyOriginAndCsrf(false),
    async (req: Request, res: Response) => {
      try {
        const parsed = signupSchema.parse(req.body);
        const session = await signupUser({
          name: parsed.name,
          email: parsed.email,
          password: parsed.password,
          acceptedTerms: parsed.acceptedTerms,
        });
        const csrfToken = emitSessionCookies(req, res, session.signedToken, session.maxAgeMs);
        res.status(201).json({ user: session.user, csrfToken });
      } catch (error) {
        handleValidationOrAuthError(error, res, 'Could not create account right now. Please try again.');
      }
    },
  );

  router.post(
    '/login',
    authRateLimiter,
    verifyOriginAndCsrf(false),
    async (req: Request, res: Response) => {
      try {
        const parsed = loginSchema.parse(req.body);
        const session = await loginUser({
          email: parsed.email,
          password: parsed.password,
          rememberMe: parsed.rememberMe,
        });
        const csrfToken = emitSessionCookies(req, res, session.signedToken, session.maxAgeMs);
        res.json({ user: session.user, csrfToken });
      } catch (error) {
        handleValidationOrAuthError(error, res, 'Unable to sign in right now. Please try again.');
      }
    },
  );

  router.post('/logout', verifyOriginAndCsrf(true), (req: Request, res: Response) => {
    const rawToken = req.cookies?.[SESSION_COOKIE_NAME];
    logoutSession(typeof rawToken === 'string' ? rawToken : undefined);
    clearSessionCookies(req, res);
    res.json({ loggedOut: true });
  });

  router.post(
    '/forgot-password',
    authRateLimiter,
    verifyOriginAndCsrf(false),
    (req: Request, res: Response) => {
      try {
        const parsed = forgotPasswordSchema.parse(req.body);
        const result = requestPasswordReset(parsed.email);
        res.json(result);
      } catch (error) {
        handleValidationOrAuthError(error, res, 'Unable to process reset request right now.');
      }
    },
  );

  router.post(
    '/reset-password',
    authRateLimiter,
    verifyOriginAndCsrf(false),
    async (req: Request, res: Response) => {
      try {
        const parsed = resetPasswordSchema.parse(req.body);
        await resetPasswordWithToken({
          token: parsed.token,
          newPassword: parsed.newPassword,
        });
        clearSessionCookies(req, res);
        res.json({ reset: true, message: 'Your password has been updated. Please sign in.' });
      } catch (error) {
        handleValidationOrAuthError(error, res, 'Unable to reset password right now.');
      }
    },
  );

  // Protected account-only routes
  router.get('/profile', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json({ user: req.authUser });
  });

  router.patch(
    '/profile',
    requireAuth,
    verifyOriginAndCsrf(true),
    (req: AuthenticatedRequest, res: Response) => {
      try {
        const parsed = profileUpdateSchema.parse(req.body);
        const updated = updateUserProfile(req.authUser!.id, {
          name: parsed.name,
          preferredLanguage: parsed.preferredLanguage,
        });
        res.json({ user: updated });
      } catch (error) {
        handleValidationOrAuthError(error, res, 'Unable to update profile right now.');
      }
    },
  );

  // Optional Google OAuth feature-flagged flow
  router.get('/google', (req: Request, res: Response) => {
    if (!isGoogleAuthConfigured()) {
      res.status(501).json({
        error: 'google_not_configured',
        message: 'Google sign-in is not configured on this server.',
      });
      return;
    }

    const state = crypto.randomBytes(24).toString('hex');
    const host = (req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000').toString();
    const proto = isHttpsRequest(req) ? 'https' : 'http';
    const callbackUrl = `${process.env.APP_URL || `${proto}://${host}`}/api/auth/google/callback`;

    res.append(
      'Set-Cookie',
      serializeCookie(OAUTH_STATE_COOKIE_NAME, state, {
        httpOnly: true,
        maxAgeSeconds: 600,
        isHttps: isHttpsRequest(req),
      }),
    );

    const params = new URLSearchParams({
      client_id: process.env.GOOGLE_CLIENT_ID!,
      redirect_uri: callbackUrl,
      response_type: 'code',
      scope: 'openid email profile',
      state,
      prompt: 'select_account',
    });
    res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
  });

  router.get('/google/callback', async (req: Request, res: Response) => {
    if (!isGoogleAuthConfigured()) {
      res.status(501).json({ error: 'google_not_configured', message: 'Google sign-in is disabled.' });
      return;
    }
    const code = typeof req.query.code === 'string' ? req.query.code : '';
    const state = typeof req.query.state === 'string' ? req.query.state : '';
    const expectedState = req.cookies?.[OAUTH_STATE_COOKIE_NAME];

    if (!code || !state || typeof expectedState !== 'string' || !timingSafeEqualStr(state, expectedState)) {
      res.redirect('/login?error=google_state_invalid');
      return;
    }

    try {
      const host = (req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000').toString();
      const proto = isHttpsRequest(req) ? 'https' : 'http';
      const callbackUrl = `${process.env.APP_URL || `${proto}://${host}`}/api/auth/google/callback`;

      const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          code,
          client_id: process.env.GOOGLE_CLIENT_ID!,
          client_secret: process.env.GOOGLE_CLIENT_SECRET!,
          redirect_uri: callbackUrl,
          grant_type: 'authorization_code',
        }),
      });
      if (!tokenRes.ok) {
        res.redirect('/login?error=google_exchange_failed');
        return;
      }
      const tokenData = (await tokenRes.json()) as { access_token?: string };
      if (!tokenData.access_token) {
        res.redirect('/login?error=google_token_missing');
        return;
      }

      const profileRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
      });
      const profile = (await profileRes.json()) as {
        email?: string;
        email_verified?: boolean;
        name?: string;
      };
      if (!profile.email || !profile.email_verified) {
        res.redirect('/login?error=google_email_unverified');
        return;
      }

      const session = loginOrCreateGoogleUser({
        name: profile.name || profile.email.split('@')[0],
        email: profile.email,
      });
      emitSessionCookies(req, res, session.signedToken, session.maxAgeMs);
      res.redirect('/');
    } catch {
      res.redirect('/login?error=google_failed');
    }
  });

  return router;
}
