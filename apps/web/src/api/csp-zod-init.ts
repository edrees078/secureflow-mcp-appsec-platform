import { configureSchemaRuntime } from '@secureflow/schemas/runtime';

// Must execute before any `@secureflow/schemas` DTO modules evaluate so Zod
// skips `Function("")` JIT probing under strict `script-src 'self'` CSP.
configureSchemaRuntime({ jitless: true });
