import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { buildFrontendSecurityHeaders } from './security/http-headers.mjs';

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    headers: buildFrontendSecurityHeaders({ mode: 'dev-hmr' }),
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:3000',
        changeOrigin: false,
      },
      '/health': {
        target: 'http://127.0.0.1:3000',
        changeOrigin: false,
      },
    },
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
    strictPort: true,
    headers: buildFrontendSecurityHeaders({ mode: 'production-bundle' }),
  },
});
