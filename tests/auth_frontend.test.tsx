// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createRoot, type Root } from 'react-dom/client';
import { flushSync } from 'react-dom';
import { MemoryRouter } from 'react-router-dom';
import axe from 'axe-core';
import { AppRoutes } from '../src/App.tsx';
import { AuthProvider } from '../src/context/AuthContext.tsx';

let activeRoot: Root | null = null;
let activeContainer: HTMLDivElement | null = null;

function mountTestApp(initialPath: string) {
  activeContainer = document.createElement('div');
  document.body.appendChild(activeContainer);
  activeRoot = createRoot(activeContainer);
  flushSync(() => {
    activeRoot!.render(
      <MemoryRouter initialEntries={[initialPath]}>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );
  });
  return activeContainer;
}

function mockFetchSequence(
  handler: (url: string, init?: RequestInit) => Promise<{ ok: boolean; status: number; json: () => Promise<unknown> }>,
) {
  vi.stubGlobal('fetch', vi.fn(handler));
}

function setInputValue(el: HTMLInputElement, val: string) {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
  setter?.call(el, val);
  el.dispatchEvent(new Event('input', { bubbles: true }));
}

async function waitFor(predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for DOM condition`);
}

afterEach(() => {
  if (activeRoot) {
    activeRoot.unmount();
    activeRoot = null;
  }
  if (activeContainer) {
    activeContainer.remove();
    activeContainer = null;
  }
  vi.restoreAllMocks();
});

describe('Auth Frontend Validation, Redirects, ProtectedRoute & Accessibility Tests', () => {
  it('validates login fields, moves focus to first error, toggles password visibility, shows API errors, and redirects after login', async () => {
    let signedIn = false;
    mockFetchSequence(async (url, init) => {
      if (url.endsWith('/api/auth/me')) {
        return {
          ok: true,
          status: 200,
          json: async () =>
            signedIn
              ? {
                  authenticated: true,
                  user: {
                    id: 'u-1',
                    name: 'Asha',
                    email: 'asha@example.com',
                    authProvider: 'local',
                    preferredLanguage: 'en',
                    createdAt: new Date().toISOString(),
                  },
                  csrfToken: 'csrf-1',
                  googleEnabled: false,
                }
              : { authenticated: false, user: null, csrfToken: 'csrf-1', googleEnabled: false },
        };
      }
      if (url.endsWith('/api/auth/login')) {
        const body = JSON.parse(String(init?.body || '{}'));
        if (body.password === 'Wrong!123') {
          return {
            ok: false,
            status: 401,
            json: async () => ({ message: 'Invalid email or password.' }),
          };
        }
        signedIn = true;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            user: {
              id: 'u-1',
              name: 'Asha',
              email: 'asha@example.com',
              authProvider: 'local',
              preferredLanguage: 'en',
              createdAt: new Date().toISOString(),
            },
            csrfToken: 'csrf-2',
          }),
        };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    });

    const container = mountTestApp('/login');
    await waitFor(() => Boolean(container.querySelector('#login-email')));

    // Google button must stay hidden when googleEnabled=false
    expect(container.textContent).not.toContain('Continue with Google');

    // Submit empty login form -> inline validation + focus moves to email input
    const form = container.querySelector('form')!;
    flushSync(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });

    const emailInput = container.querySelector('#login-email') as HTMLInputElement;
    const passwordInput = container.querySelector('#login-password') as HTMLInputElement;
    expect(emailInput.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(emailInput);
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('highlighted fields');

    // Show password toggle changes type from password to text
    const toggleBtn = container.querySelector('button[aria-label="Show password"]') as HTMLButtonElement;
    expect(passwordInput.type).toBe('password');
    flushSync(() => {
      toggleBtn.click();
    });
    expect(passwordInput.type).toBe('text');

    // Wrong password displays server error alert
    flushSync(() => {
      setInputValue(emailInput, 'asha@example.com');
      setInputValue(passwordInput, 'Wrong!123');
    });
    flushSync(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await waitFor(() => Boolean(container.querySelector('[role="alert"]')?.textContent?.includes('Invalid email or password')));
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('Invalid email or password.');

    // Correct password redirects to Analyzer ("/") and displays user's name in TopBar
    flushSync(() => {
      setInputValue(passwordInput, 'Strong!2026');
    });
    flushSync(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await waitFor(() => Boolean(container.textContent?.includes('Check suspicious messages, links & emails')));

    expect(container.textContent).toContain('Check suspicious messages, links & emails');
    expect(container.textContent).toContain('Asha');
  });

  it('redirects unauthenticated /profile visit to /login and enforces signup strength + axe accessibility', async () => {
    mockFetchSequence(async (url) => {
      if (url.endsWith('/api/auth/me')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ authenticated: false, user: null, csrfToken: 'csrf-1', googleEnabled: true }),
        };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    });

    // 1. Visiting protected /profile without session redirects to /login with notice
    const container = mountTestApp('/profile');
    await waitFor(() => Boolean(container.textContent?.includes('Welcome back')));

    expect(container.textContent).toContain('Welcome back');
    expect(container.textContent).toContain('Please sign in again to view your account');
    // Google button IS shown when googleEnabled=true
    expect(container.textContent).toContain('Continue with Google');

    const loginAxe = await axe.run(container, { rules: { 'color-contrast': { enabled: false } } });
    expect(loginAxe.violations).toEqual([]);

    // Unmount before mounting signup view
    activeRoot!.unmount();
    activeRoot = null;
    activeContainer!.remove();
    activeContainer = null;

    // 2. Signup form updates PasswordStrength live and passes axe-core
    const signupContainer = mountTestApp('/signup');
    await waitFor(() => Boolean(signupContainer.querySelector('#signup-password')));

    const pwd = signupContainer.querySelector('#signup-password') as HTMLInputElement;
    flushSync(() => {
      setInputValue(pwd, 'StrongPass!9');
    });
    expect(signupContainer.textContent).toContain('Strong (5/5)');

    const signupAxe = await axe.run(signupContainer, { rules: { 'color-contrast': { enabled: false } } });
    expect(signupAxe.violations).toEqual([]);
  });
});
