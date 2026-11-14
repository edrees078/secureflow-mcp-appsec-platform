export {
  ApiClientError,
  apiClient,
  createApiClient,
  type ApiClient,
  type ApiErrorKind,
  type ApiRequestOptions,
  type AuthActorProfile,
  type AuthenticatedRole,
  type LogoutResult,
  type PaginatedResult,
  type PaginationMeta,
  type SessionIdentitySnapshot,
} from './client.js';
export {
  createProjectsApi,
  type ListProjectsParams,
  type ProjectsApi,
} from './projects.js';
export {
  createFindingsApi,
  type FindingsApi,
  type ListFindingsParams,
} from './findings.js';
export {
  createTasksApi,
  type TasksApi,
} from './tasks.js';
export {
  createAuditApi,
  type AuditApi,
  type ListAuditEventsParams,
} from './audit.js';
export {
  buildQueryString,
  formatErrorMessage,
  optionalTrimmed,
  validateDto,
} from './validation.js';
export type {
  AuditEventDto,
  FindingDto,
  ProjectDto,
  ProjectMemberDto,
  RemediationTaskDto,
} from './types.js';
