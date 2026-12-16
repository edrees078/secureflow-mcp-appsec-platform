import { z } from 'zod';

/**
 * Configures Zod global runtime flags (such as `jitless: true` in strict-CSP
 * browser environments that prohibit `'unsafe-eval'`).
 */
export function configureSchemaRuntime(options: { readonly jitless?: boolean }): void {
  z.config(options);
}
