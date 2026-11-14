import type { FindingRecord } from '@secureflow/schemas';
import { formatDateIso } from '@secureflow/shared';

export {
  ApiClientError,
  apiClient,
  createApiClient,
  createAuditApi,
  createFindingsApi,
  createProjectsApi,
  createTasksApi,
  formatErrorMessage,
  type ApiClient,
  type ApiErrorKind,
  type ApiRequestOptions,
  type AuditApi,
  type AuditEventDto,
  type AuthActorProfile,
  type AuthenticatedRole,
  type FindingDto,
  type FindingsApi,
  type ListAuditEventsParams,
  type ListFindingsParams,
  type ListProjectsParams,
  type LogoutResult,
  type PaginatedResult,
  type PaginationMeta,
  type ProjectDto,
  type ProjectMemberDto,
  type ProjectsApi,
  type RemediationTaskDto,
  type SessionIdentitySnapshot,
  type TasksApi,
} from './api/index.js';
export {
  AuthProvider,
  useAuth,
  type AuthContextValue,
  type AuthNotice,
  type AuthNoticeKind,
  type AuthStatus,
} from './auth/AuthContext.js';
export { ProtectedRoute, type ProtectedRouteProps } from './auth/ProtectedRoute.js';
export {
  buildBffLoginUrl,
  buildPostLogoutRedirectUri,
  sanitizeReturnToPath,
  windowBrowserNavigator,
  type BrowserNavigator,
} from './auth/navigation.js';
export { App, AppRoutes } from './App.js';

export function renderFindingBadge(finding: FindingRecord): string {
  return `[${finding.severity}] ${finding.title} (created: ${formatDateIso(new Date(finding.createdAt))})`;
}