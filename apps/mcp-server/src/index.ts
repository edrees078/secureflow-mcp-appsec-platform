import { FindingService, ActorContext, type FindingEntity } from '@secureflow/domain';
import type { FindingRecord } from '@secureflow/schemas';
import { SecureFlowError } from '@secureflow/shared';

export class McpDaemon {
  private readonly findingService = new FindingService();

  /**
   * Authorized MCP finding query handler.
   * Mandates authenticated ActorContext to enforce object-level authorization and existence hiding.
   */
  public async handleGetFinding(actor: ActorContext, id: string): Promise<FindingEntity> {
    try {
      return await this.findingService.getFinding(actor, id);
    } catch (err: unknown) {
      if (err instanceof SecureFlowError) {
        throw err;
      }
      throw new SecureFlowError('MCP handler failure', 'MCP_HANDLER_ERROR', 500);
    }
  }
}

export type { FindingRecord };

export {
  loadMcpConfig,
  DEV_DEFAULT_DATABASE_URL,
  DEFAULT_MCP_HOST,
  DEFAULT_MCP_PORT,
  DEFAULT_MCP_RESOURCE_PATH,
  DEFAULT_MCP_LOGICAL_AUDIENCE,
  DEFAULT_MCP_ALLOWED_CLIENT_ID,
  DEFAULT_MCP_REQUIRED_SCOPE,
  DEFAULT_MAX_REQUEST_BODY_SIZE,
  MAX_MCP_TRUST_PROXY_HOPS,
  type McpRuntimeConfig,
  type McpOAuthResourceConfig,
} from './config/env.js';

export {
  createMcpLogger,
  mcpLogger,
  MCP_SENSITIVE_REDACTION_PATHS,
  redactSensitiveStringPatterns,
  sanitizeMcpLogValue,
  sanitizeLogToolName,
  sanitizeLogRequestId,
  summarizeAndRedactToolArguments,
} from './logger/logger.js';

export {
  registerReadOnlyMcpTools,
  REGISTERED_READ_ONLY_TOOL_NAMES,
  MAX_MCP_TOOL_INPUT_ELEMENTS,
  projectFindingToListItem,
  projectFindingToDetails,
  projectRemediationSummary,
  deriveRemediationState,
  deriveVerificationState,
  type McpToolInvocationOutcome,
  type McpToolErrorCategory,
  type McpToolInvocationLogEntry,
  type McpToolServices,
  type RegisterReadOnlyMcpToolsContext,
} from './tools/read-only-tools.js';

export {
  McpJwtTokenVerifier,
  createMcpBearerAuthMiddleware,
  stripTrailingSlashes,
  normalizeUrlComparisonKey,
  ALLOWED_MCP_JWS_ALGORITHMS,
  type VerifiedMcpTokenClaims,
  type McpAuthenticatedExtra,
  type McpTokenVerifierOptions,
  type CreateMcpBearerAuthMiddlewareOptions,
} from './auth/token-verifier.js';

export {
  createMcpApp,
  resolveValidatedMcpTrustProxySetting,
  MCP_SERVER_NAME,
  MCP_SERVER_VERSION,
  MCP_MODERN_PROTOCOL_VERSION,
  type CreateMcpAppOptions,
  type McpAppInstance,
  type McpAuthenticatedSessionContext,
} from './app.js';

export {
  BoundedMcpMemoryRateLimitStore,
  createMcpRateLimiters,
  resolveMcpNormalizedNetworkIpKey,
  resolveMcpAuthenticatedPrincipalKey,
  DEFAULT_MCP_RATE_LIMIT_MAX_ENTRIES,
  type BoundedMcpMemoryRateLimitStoreOptions,
  type McpRateLimitPolicyConfig,
  type McpRateLimitOptions,
  type McpRateLimiters,
} from './middleware/rate-limit.js';

export {
  startMcpServer,
  type StartMcpServerOptions,
  type RunningMcpServer,
} from './server.js';
