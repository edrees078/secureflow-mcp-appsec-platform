import { describe, it, expect } from 'vitest';
import viteConfig from '../vite.config.js';

describe('Vite Development Origin, Proxy & Security Header Configuration', () => {
  it('standardizes local dev hostname on 127.0.0.1:5173 and proxies /api same-origin to Express 127.0.0.1:3000', () => {
    expect(viteConfig.server?.host).toBe('127.0.0.1');
    expect(viteConfig.server?.port).toBe(5173);
    expect(viteConfig.server?.strictPort).toBe(true);

    const apiProxy = viteConfig.server?.proxy?.['/api'];
    expect(apiProxy).toBeDefined();
    expect(typeof apiProxy).toBe('object');
    if (apiProxy && typeof apiProxy === 'object' && 'target' in apiProxy) {
      expect(apiProxy.target).toBe('http://127.0.0.1:3000');
      expect(apiProxy.changeOrigin).toBe(false);
    }
  });

  it('configures reusable security headers on both Vite dev and production preview servers', () => {
    const devHeaders = viteConfig.server?.headers as Record<string, string> | undefined;
    expect(devHeaders?.['X-Frame-Options']).toBe('DENY');
    expect(devHeaders?.['X-Content-Type-Options']).toBe('nosniff');
    expect(devHeaders?.['Referrer-Policy']).toBe('same-origin');

    const previewHeaders = viteConfig.preview?.headers as Record<string, string> | undefined;
    expect(previewHeaders?.['Content-Security-Policy']).toContain("script-src 'self'");
    expect(previewHeaders?.['Content-Security-Policy']).toContain("frame-ancestors 'none'");
    expect(previewHeaders?.['Content-Security-Policy']).not.toContain('unsafe-inline');
    expect(previewHeaders?.['X-Frame-Options']).toBe('DENY');
    expect(previewHeaders?.['X-Content-Type-Options']).toBe('nosniff');
    expect(previewHeaders?.['Referrer-Policy']).toBe('same-origin');
  });
});
