import request from 'supertest';
import { beforeEach, describe, expect, it } from 'vitest';
import { resetAuthRateLimiterForTests } from '../app/api/authRoutes.ts';
import { issueResetTokenForTest } from '../app/auth/authService.ts';
import { closeAppDb, getAppDb } from '../app/db/sqlite.ts';
import { createApp } from '../server.ts';

const app = createApp();

function extractCookieValue(setCookies: string[] | undefined, name: string): string | null {
  if (!setCookies) return null;
  for (const cookieStr of setCookies) {
    const [pair] = cookieStr.split(';');
    const idx = pair.indexOf('=');
    if (idx > 0 && pair.slice(0, idx).trim() === name) {
      return decodeURIComponent(pair.slice(idx + 1));
    }
  }
  return null;
}

describe('Auth Backend Security, SQLite Storage, Session Cookies & Lockout Tests', () => {
  beforeEach(() => {
    process.env.SQLITE_DB_PATH = ':memory:';
    delete process.env.GOOGLE_AUTH_ENABLED;
    delete process.env.GOOGLE_CLIENT_ID;
    delete process.env.GOOGLE_CLIENT_SECRET;
    closeAppDb();
    getAppDb(':memory:');
    resetAuthRateLimiterForTests();
  });

  it('signs up a user with bcrypt password hashing (never plaintext), sets httpOnly cookie, and blocks duplicate email', async () => {
    const password = 'ShieldUser#2026';
    const signupRes = await request(app).post('/api/auth/signup').send({
      name: 'Priya Nair',
      email: 'Priya.Nair@example.com',
      password,
      confirmPassword: password,
      acceptedTerms: true,
    });

    expect(signupRes.status).toBe(201);
    expect(signupRes.body.user.email).toBe('priya.nair@example.com');
    expect(signupRes.body.user.passwordHash).toBeUndefined();

    const setCookies = signupRes.headers['set-cookie'] as unknown as string[];
    const sessionCookieHeader = setCookies.find((c) => c.startsWith('scamshield_session='));
    expect(sessionCookieHeader).toBeDefined();
    expect(sessionCookieHeader).toContain('HttpOnly');
    expect(sessionCookieHeader).toContain('SameSite=Lax');

    // Verify password is stored as a bcrypt hash in SQLite, never plain text
    const db = getAppDb();
    const row = db
      .prepare('SELECT email, password_hash FROM users WHERE email = ?')
      .get('priya.nair@example.com') as { email: string; password_hash: string };
    expect(row).toBeDefined();
    expect(row.password_hash).toMatch(/^\$2[aby]\$/);
    expect(row.password_hash).not.toContain(password);

    // Duplicate email (case-insensitive) rejected
    const dupRes = await request(app).post('/api/auth/signup').send({
      name: 'Priya Clone',
      email: 'PRIYA.NAIR@example.com',
      password,
      confirmPassword: password,
      acceptedTerms: true,
    });
    expect(dupRes.status).toBe(409);
    expect(dupRes.body.error).toBe('email_in_use');
  });

  it('enforces identical generic error for unknown email vs wrong password, and locks after 5 failures', async () => {
    const password = 'StrongPass!99';
    await request(app).post('/api/auth/signup').send({
      name: 'Ravi Kumar',
      email: 'ravi@example.com',
      password,
      confirmPassword: password,
      acceptedTerms: true,
    });

    const wrongPwdRes = await request(app).post('/api/auth/login').send({
      email: 'ravi@example.com',
      password: 'WrongPassword!1',
    });
    const unknownEmailRes = await request(app).post('/api/auth/login').send({
      email: 'nobody-here@example.com',
      password: 'WrongPassword!1',
    });

    expect(wrongPwdRes.status).toBe(401);
    expect(unknownEmailRes.status).toBe(401);
    // Identical error message prevents user enumeration
    expect(wrongPwdRes.body.message).toBe(unknownEmailRes.body.message);

    // 4 more failed attempts -> total 5 -> locks account
    for (let i = 0; i < 4; i += 1) {
      await request(app).post('/api/auth/login').send({
        email: 'ravi@example.com',
        password: 'WrongPassword!1',
      });
    }

    // 6th attempt even with CORRECT password is blocked during lockout
    const lockedRes = await request(app).post('/api/auth/login').send({
      email: 'ravi@example.com',
      password,
    });
    expect(lockedRes.status).toBe(423);
    expect(lockedRes.body.error).toBe('account_locked');
  });

  it('protects account routes without cookie, enforces CSRF on mutations, and keeps session on refresh until logout', async () => {
    // 1. Unauthenticated protected route returns 401
    const unauthRes = await request(app).get('/api/auth/profile');
    expect(unauthRes.status).toBe(401);
    expect(unauthRes.body.error).toBe('unauthenticated');

    // 2. Guest analyzer still works without login
    const guestAnalyze = await request(app).post('/api/analyze').send({
      mode: 'text',
      text: 'Your parcel arrived safely at desk.',
      useAiExplanation: false,
    });
    expect(guestAnalyze.status).toBe(200);

    // 3. Sign up and use persistent agent cookie jar
    const agent = request.agent(app);
    const password = 'ValidUser!2026';
    const signupRes = await agent.post('/api/auth/signup').send({
      name: 'Meena S',
      email: 'meena@example.com',
      password,
      confirmPassword: password,
      acceptedTerms: true,
    });
    const signupCsrf = extractCookieValue(
      signupRes.headers['set-cookie'] as unknown as string[],
      'scamshield_csrf',
    );

    // Re-login with Remember Me and inspect extended cookie + rotated CSRF token
    const loginRes = await agent
      .post('/api/auth/login')
      .set('X-CSRF-Token', signupCsrf!)
      .send({
        email: 'meena@example.com',
        password,
        rememberMe: true,
      });
    expect(loginRes.status).toBe(200);
    const cookies = loginRes.headers['set-cookie'] as unknown as string[];
    const csrfToken = extractCookieValue(cookies, 'scamshield_csrf');
    expect(csrfToken).toBeTruthy();

    // Refresh /me keeps session
    const meRes = await agent.get('/api/auth/me');
    expect(meRes.status).toBe(200);
    expect(meRes.body.authenticated).toBe(true);
    expect(meRes.body.user.email).toBe('meena@example.com');

    // Protected route succeeds with cookie
    const profileRes = await agent.get('/api/auth/profile');
    expect(profileRes.status).toBe(200);
    expect(profileRes.body.user.name).toBe('Meena S');

    // Mutation without CSRF header fails (403)
    const missingCsrfRes = await agent.patch('/api/auth/profile').send({
      name: 'Meena Updated',
      preferredLanguage: 'ta',
    });
    expect(missingCsrfRes.status).toBe(403);
    expect(missingCsrfRes.body.error).toBe('csrf_invalid');

    // Mutation WITH CSRF header succeeds
    const updatedRes = await agent
      .patch('/api/auth/profile')
      .set('X-CSRF-Token', csrfToken!)
      .send({
        name: 'Meena Updated',
        preferredLanguage: 'ta',
      });
    expect(updatedRes.status).toBe(200);
    expect(updatedRes.body.user.name).toBe('Meena Updated');
    expect(updatedRes.body.user.preferredLanguage).toBe('ta');

    // Logout requires CSRF and revokes server session
    const logoutRes = await agent.post('/api/auth/logout').set('X-CSRF-Token', csrfToken!);
    expect(logoutRes.status).toBe(200);

    const afterLogoutProfile = await agent.get('/api/auth/profile');
    expect(afterLogoutProfile.status).toBe(401);
  });

  it('supports non-enumerating forgot-password stub and single-use reset-password flow', async () => {
    const password = 'OldPassword!123';
    await request(app).post('/api/auth/signup').send({
      name: 'Arun Dev',
      email: 'arun@example.com',
      password,
      confirmPassword: password,
      acceptedTerms: true,
    });

    const knownForgot = await request(app)
      .post('/api/auth/forgot-password')
      .send({ email: 'arun@example.com' });
    const unknownForgot = await request(app)
      .post('/api/auth/forgot-password')
      .send({ email: 'unknown@example.com' });

    expect(knownForgot.status).toBe(200);
    expect(unknownForgot.status).toBe(200);
    expect(knownForgot.body.message).toBe(unknownForgot.body.message);
    expect(knownForgot.body.deliveryMode).toBe('stub');

    const token = issueResetTokenForTest('arun@example.com');
    expect(token).toBeTruthy();

    const newPassword = 'NewPassword!456';
    const resetRes = await request(app).post('/api/auth/reset-password').send({
      token,
      newPassword,
      confirmPassword: newPassword,
    });
    expect(resetRes.status).toBe(200);

    // Reusing the same token fails
    const reuseRes = await request(app).post('/api/auth/reset-password').send({
      token,
      newPassword,
      confirmPassword: newPassword,
    });
    expect(reuseRes.status).toBe(400);

    // Old password fails, new password succeeds
    const oldLogin = await request(app).post('/api/auth/login').send({
      email: 'arun@example.com',
      password,
    });
    expect(oldLogin.status).toBe(401);

    const newLogin = await request(app).post('/api/auth/login').send({
      email: 'arun@example.com',
      password: newPassword,
    });
    expect(newLogin.status).toBe(200);
  });

  it('hides Google provider flag unless configured and emits Partitioned Secure cookies over HTTPS', async () => {
    const prov = await request(app).get('/api/auth/providers');
    expect(prov.status).toBe(200);
    expect(prov.body.googleEnabled).toBe(false);

    const disabledGoogle = await request(app).get('/api/auth/google');
    expect(disabledGoogle.status).toBe(501);

    const httpsSignup = await request(app)
      .post('/api/auth/signup')
      .set('X-Forwarded-Proto', 'https')
      .send({
        name: 'Cloud User',
        email: 'cloud@example.com',
        password: 'CloudPassword!99',
        confirmPassword: 'CloudPassword!99',
        acceptedTerms: true,
      });
    expect(httpsSignup.status).toBe(201);
    const cookies = httpsSignup.headers['set-cookie'] as unknown as string[];
    const sessionCookie = cookies.find((c) => c.startsWith('scamshield_session='));
    expect(sessionCookie).toContain('HttpOnly');
    expect(sessionCookie).toContain('Secure');
    expect(sessionCookie).toContain('SameSite=None');
    expect(sessionCookie).toContain('Partitioned');
  });
});
