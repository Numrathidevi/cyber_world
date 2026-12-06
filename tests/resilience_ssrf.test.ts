import { describe, expect, it } from 'vitest';
import { CircuitBreaker, LruContentCache, withTimeoutAndRetry, logEvent } from '../app/utils/resilience.ts';
import { isPrivateOrReservedIp, sandboxedHeadFetch, validateOutboundUrlSyntax } from '../app/utils/ssrfGuard.ts';
import { validateImageDataUrl } from '../app/detectors/ocrQrAnalyzer.ts';
import { clearConfigCache } from '../app/utils/configLoader.ts';

describe('Resilience, Circuit Breaker, SSRF IPv4/IPv6 & Image Magic-Byte Tests', () => {
  it('exercises LRU cache eviction and TTL expiration', async () => {
    const cache = new LruContentCache<string>(2, 30);
    cache.set('k1', 'v1');
    cache.set('k2', 'v2');
    expect(cache.get('k1')).toBe('v1'); // refreshes k1
    cache.set('k3', 'v3'); // evicts k2
    expect(cache.get('k2')).toBeNull();
    expect(cache.get('k3')).toBe('v3');
    await new Promise((r) => setTimeout(r, 40));
    expect(cache.get('k1')).toBeNull(); // expired
    cache.clear();
  });

  it('transitions CircuitBreaker CLOSED -> OPEN -> HALF_OPEN -> CLOSED', async () => {
    const cb = new CircuitBreaker(2, 25);
    expect(cb.getState()).toBe('CLOSED');
    expect(cb.canExecute()).toBe(true);
    cb.recordFailure();
    cb.recordFailure();
    expect(cb.getState()).toBe('OPEN');
    expect(cb.canExecute()).toBe(false);
    await new Promise((r) => setTimeout(r, 35));
    expect(cb.canExecute()).toBe(true);
    expect(cb.getState()).toBe('HALF_OPEN');
    cb.recordSuccess();
    expect(cb.getState()).toBe('CLOSED');
  });

  it('retries failed operations with backoff and succeeds on retry', async () => {
    let attempts = 0;
    const out = await withTimeoutAndRetry(
      async () => {
        attempts += 1;
        if (attempts === 1) throw new Error('transient');
        return 'ok';
      },
      { timeoutMs: 500, retries: 1, baseDelayMs: 10 },
    );
    expect(out).toBe('ok');
    expect(attempts).toBe(2);

    await expect(
      withTimeoutAndRetry(
        async () => {
          throw new Error('always fails');
        },
        { timeoutMs: 200, retries: 1, baseDelayMs: 5 },
      ),
    ).rejects.toThrow('always fails');

    logEvent('warn', 'test_warn_event', { ok: true });
    logEvent('error', 'test_error_event', { ok: false });
  });

  it('blocks private IPv4, IPv6, IPv4-mapped IPv6, hex IPs, and keeps sandbox fetch disabled by default', async () => {
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('10.1.2.3')).toBe(true);
    expect(isPrivateOrReservedIp('172.16.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.1.5')).toBe(true);
    expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true);
    expect(isPrivateOrReservedIp('100.64.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('0.0.0.0')).toBe(true);
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('fe80::1')).toBe(true);
    expect(isPrivateOrReservedIp('fc00::1')).toBe(true);
    expect(isPrivateOrReservedIp('::ffff:127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('0x7f000001')).toBe(true);
    expect(isPrivateOrReservedIp('8.8.8.8')).toBe(false);
    expect(isPrivateOrReservedIp('2001:4860:4860::8888')).toBe(false);

    expect(validateOutboundUrlSyntax('').allowed).toBe(false);
    expect(validateOutboundUrlSyntax('not a url').allowed).toBe(false);
    expect(validateOutboundUrlSyntax('http://metadata.google.internal/computeMetadata').allowed).toBe(false);

    const fetchRes = await sandboxedHeadFetch('https://example.com');
    expect(fetchRes.fetched).toBe(false);
    expect(fetchRes.skippedReason).toContain('disabled');
  });

  it('validates JPEG and WebP magic bytes and rejects mismatched headers', () => {
    const jpegBytes = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
    const validJpeg = validateImageDataUrl(`data:image/jpeg;base64,${jpegBytes.toString('base64')}`);
    expect(validJpeg.mimeType).toBe('image/jpeg');

    const webpBytes = Buffer.from('RIFF\x00\x00\x00\x00WEBP', 'binary');
    const validWebp = validateImageDataUrl(`data:image/webp;base64,${webpBytes.toString('base64')}`);
    expect(validWebp.mimeType).toBe('image/webp');

    const badWebp = `data:image/webp;base64,${Buffer.from('not-webp').toString('base64')}`;
    expect(() => validateImageDataUrl(badWebp)).toThrow();

    clearConfigCache();
  });
});
