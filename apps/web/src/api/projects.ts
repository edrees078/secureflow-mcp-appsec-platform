import {
  AddProjectMemberInputSchema,
  CreateProjectInputSchema,
  ListProjectsQuerySchema,
  UpdateProjectInputSchema,
  UuidSchema,
  type AddProjectMemberInput,
  type CreateProjectInput,
  type UpdateProjectInput,
} from '@secureflow/schemas';
import type { ApiClient, PaginatedResult } from './client.js';
import type { ProjectDto, ProjectMemberDto } from './types.js';
import { buildQueryString, validateDto } from './validation.js';

export interface ListProjectsParams {
  readonly page?: number | undefined;
  readonly limit?: number | undefined;
  readonly search?: string | undefined;
  readonly includeInactive?: boolean | undefined;
}

export interface ProjectsApi {
  list(params?: ListProjectsParams): Promise<PaginatedResult<ProjectDto>>;
  get(projectId: string): Promise<ProjectDto>;
  create(input: CreateProjectInput): Promise<ProjectDto>;
  update(projectId: string, input: UpdateProjectInput): Promise<ProjectDto>;
  archive(projectId: string): Promise<ProjectDto>;
  listMembers(projectId: string): Promise<readonly ProjectMemberDto[]>;
  addMember(projectId: string, input: AddProjectMemberInput): Promise<ProjectMemberDto>;
  removeMember(projectId: string, userId: string): Promise<void>;
}

export function createProjectsApi(client: ApiClient): ProjectsApi {
  return {
    async list(params?: ListProjectsParams): Promise<PaginatedResult<ProjectDto>> {
      const cleaned = {
        ...(params?.page !== undefined ? { page: params.page } : {}),
        ...(params?.limit !== undefined ? { limit: params.limit } : {}),
        ...(params?.search?.trim() ? { search: params.search.trim() } : {}),
        ...(params?.includeInactive !== undefined
          ? { includeInactive: params.includeInactive }
          : {}),
      };
      const query = validateDto(ListProjectsQuerySchema, cleaned);
      const qs = buildQueryString({
        page: query.page,
        limit: query.limit,
        search: query.search,
        includeInactive: query.includeInactive,
      });
      return await client.getPaginated<ProjectDto>(`/api/v1/projects${qs}`);
    },

    async get(projectId: string): Promise<ProjectDto> {
      const validId = validateDto(UuidSchema, projectId);
      return await client.get<ProjectDto>(`/api/v1/projects/${validId}`);
    },

    async create(input: CreateProjectInput): Promise<ProjectDto> {
      const payload = validateDto(CreateProjectInputSchema, input);
      return await client.post<ProjectDto>('/api/v1/projects', payload);
    },

    async update(projectId: string, input: UpdateProjectInput): Promise<ProjectDto> {
      const validId = validateDto(UuidSchema, projectId);
      const payload = validateDto(UpdateProjectInputSchema, input);
      return await client.patch<ProjectDto>(`/api/v1/projects/${validId}`, payload);
    },

    async archive(projectId: string): Promise<ProjectDto> {
      const validId = validateDto(UuidSchema, projectId);
      return await client.del<ProjectDto>(`/api/v1/projects/${validId}`);
    },

    async listMembers(projectId: string): Promise<readonly ProjectMemberDto[]> {
      const validId = validateDto(UuidSchema, projectId);
      return await client.get<ProjectMemberDto[]>(`/api/v1/projects/${validId}/members`);
    },

    async addMember(projectId: string, input: AddProjectMemberInput): Promise<ProjectMemberDto> {
      const validId = validateDto(UuidSchema, projectId);
      const payload = validateDto(AddProjectMemberInputSchema, input);
      return await client.post<ProjectMemberDto>(`/api/v1/projects/${validId}/members`, payload);
    },

    async removeMember(projectId: string, userId: string): Promise<void> {
      const validProjectId = validateDto(UuidSchema, projectId);
      const validUserId = validateDto(UuidSchema, userId);
      await client.del<void>(`/api/v1/projects/${validProjectId}/members/${validUserId}`);
    },
  };
}
