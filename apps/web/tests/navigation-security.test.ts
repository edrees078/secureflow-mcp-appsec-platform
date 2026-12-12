import { describe, it, expect } from 'vitest';
import {
  buildPostLogoutRedirectUri,
  sanitizeReturnToPath,
  stripTrailingSlashes,
} from '../src/auth/navigation.js';

describe('Navigation URL Normalization & Linear-Time Slash Stripping (CodeQL #2)', () => {
  it('builds post-logout redirect URIs for valid origins with or without trailing slashes', () => {
    expect(buildPostLogoutRedirectUri('http://127.0.0.1:5173')).toBe('http://127.0.0.1:5173/login');
    expect(buildPostLogoutRedirectUri('http://127.0.0.1:5173/')).toBe('http://127.0.0.1:5173/login');
    expect(buildPostLogoutRedirectUri('https://app.secureflow.example///')).toBe(
      'https://app.secureflow.example/login',
    );
    expect(buildPostLogoutRedirectUri('https://app.secureflow.example/café///')).toBe(
      'https://app.secureflow.example/café/login',
    );
  });

  it('handles empty strings and non-slash strings cleanly', () => {
    expect(stripTrailingSlashes('')).toBe('');
    expect(stripTrailingSlashes('///')).toBe('');
    expect(buildPostLogoutRedirectUri('')).toBe('/login');
    expect(stripTrailingSlashes('http://127.0.0.1:5173')).toBe('http://127.0.0.1:5173');
  });

  it('strips 50,000 repeated trailing slashes deterministically without regex backtracking', () => {
    const adversarialOrigin = `http://127.0.0.1:5173${'/'.repeat(50_000)}`;
    const adversarialSlashesOnly = '/'.repeat(50_000);

    const startedAt = performance.now();
    const redirectUri = buildPostLogoutRedirectUri(adversarialOrigin);
    const strippedOnly = stripTrailingSlashes(adversarialSlashesOnly);
    const elapsedMs = performance.now() - startedAt;

    expect(redirectUri).toBe('http://127.0.0.1:5173/login');
    expect(strippedOnly).toBe('');
    expect(elapsedMs).toBeLessThan(1000);
  });

  it('preserves strict same-origin relative returnTo sanitization', () => {
    expect(sanitizeReturnToPath('/projects/123?tab=findings')).toBe('/projects/123?tab=findings');
    expect(sanitizeReturnToPath('https://evil.example/phish')).toBe('/');
    expect(sanitizeReturnToPath('//evil.example/phish')).toBe('/');
    expect(sanitizeReturnToPath('/\\evil.example')).toBe('/');
    expect(sanitizeReturnToPath('/login')).toBe('/');
  });
});
