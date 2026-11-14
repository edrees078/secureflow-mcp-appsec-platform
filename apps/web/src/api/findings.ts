import {
  AssignFindingInputSchema,
  CloseFindingInputSchema,
  CreateFindingInputSchema,
  ForceCloseFindingInputSchema,
  ForceReopenFindingInputSchema,
  ListFindingsQuerySchema,
  SoftDeleteFindingInputSchema,
  SubmitRemediationInputSchema,
  TriageFindingInputSchema,
  UpdateFindingMetadataInputSchema,
  UuidSchema,
  VerifyFindingInputSchema,
  type AssignFindingInput,
  type CloseFindingInput,
  type CreateFindingInput,
  type FindingCategory,
  type FindingSeverity,
  type FindingStatus,
  type ForceCloseFindingInput,
  type ForceReopenFindingInput,
  type SoftDeleteFindingInput,
  type SubmitRemediationInput,
  type TriageFindingInput,
  type UpdateFindingMetadataInput,
  type VerifyFindingInput,
} from '@secureflow/schemas';
import type { ApiClient, PaginatedResult } from './client.js';
import type { FindingDto } from './types.js';
import { buildQueryString, validateDto } from './validation.js';

export interface ListFindingsParams {
  readonly projectId?: string | undefined;
  readonly status?: FindingStatus | undefined;
  readonly severity?: FindingSeverity | undefined;
  readonly category?: FindingCategory | undefined;
  readonly assignedToId?: string | undefined;
  readonly search?: string | undefined;
  readonly page?: number | undefined;
  readonly limit?: number | undefined;
  readonly includeDeleted?: boolean | undefined;
}

export interface FindingsApi {
  list(params?: ListFindingsParams): Promise<PaginatedResult<FindingDto>>;
  get(findingId: string): Promise<FindingDto>;
  create(input: CreateFindingInput): Promise<FindingDto>;
  updateMetadata(findingId: string, input: UpdateFindingMetadataInput): Promise<FindingDto>;
  triage(findingId: string, input: TriageFindingInput): Promise<FindingDto>;
  assign(findingId: string, input: AssignFindingInput): Promise<FindingDto>;
  submitRemediation(findingId: string, input: SubmitRemediationInput): Promise<FindingDto>;
  verify(findingId: string, input: VerifyFindingInput): Promise<FindingDto>;
  close(findingId: string, input: CloseFindingInput): Promise<FindingDto>;
  softDelete(findingId: string, input: SoftDeleteFindingInput): Promise<FindingDto>;
  forceClose(findingId: string, input: ForceCloseFindingInput): Promise<FindingDto>;
  forceReopen(findingId: string, input: ForceReopenFindingInput): Promise<FindingDto>;
}

export function createFindingsApi(client: ApiClient): FindingsApi {
  return {
    async list(params?: ListFindingsParams): Promise<PaginatedResult<FindingDto>> {
      const cleaned = {
        ...(params?.projectId?.trim() ? { projectId: params.projectId.trim() } : {}),
        ...(params?.status ? { status: params.status } : {}),
        ...(params?.severity ? { severity: params.severity } : {}),
        ...(params?.category ? { category: params.category } : {}),
        ...(params?.assignedToId?.trim() ? { assignedToId: params.assignedToId.trim() } : {}),
        ...(params?.search?.trim() ? { search: params.search.trim() } : {}),
        ...(params?.page !== undefined ? { page: params.page } : {}),
        ...(params?.limit !== undefined ? { limit: params.limit } : {}),
        ...(params?.includeDeleted !== undefined ? { includeDeleted: params.includeDeleted } : {}),
      };
      const query = validateDto(ListFindingsQuerySchema, cleaned);
      const qs = buildQueryString({
        projectId: query.projectId,
        status: query.status,
        severity: query.severity,
        category: query.category,
        assignedToId: query.assignedToId,
        search: query.search,
        page: query.page,
        limit: query.limit,
        includeDeleted: query.includeDeleted,
      });
      return await client.getPaginated<FindingDto>(`/api/v1/findings${qs}`);
    },

    async get(findingId: string): Promise<FindingDto> {
      const validId = validateDto(UuidSchema, findingId);
      return await client.get<FindingDto>(`/api/v1/findings/${validId}`);
    },

    async create(input: CreateFindingInput): Promise<FindingDto> {
      const payload = validateDto(CreateFindingInputSchema, input);
      return await client.post<FindingDto>('/api/v1/findings', payload);
    },

    async updateMetadata(findingId: string, input: UpdateFindingMetadataInput): Promise<FindingDto> {
      const validId = validateDto(UuidSchema, findingId);
      const payload = validateDto(UpdateFindingMetadataInputSchema, input);
      return await client.patch<FindingDto>(`/api/v1/findings/${validId}`, payload);
    },

    async triage(findingId: string, input: TriageFindingInput): Promise<FindingDto> {
      const validId = validateDto(UuidSchema, findingId);
      const payload = validateDto(TriageFindingInputSchema, input);
      return await client.post<FindingDto>(`/api/v1/findings/${validId}/triage`, payload);
    },

    async assign(findingId: string, input: AssignFindingInput): Promise<FindingDto> {
      const validId = validateDto(UuidSchema, findingId);
      const payload = validateDto(AssignFindingInputSchema, input);
      return await client.post<FindingDto>(`/api/v1/findings/${validId}/assign`, payload);
    },

    async submitRemediation(findingId: string, input: SubmitRemediationInput): Promise<FindingDto> {
      const validId = validateDto(UuidSchema, findingId);
      const payload = validateDto(SubmitRemediationInputSchema, input);
      return await client.post<FindingDto>(`/api/v1/findings/${validId}/submit-remediation`, payload);
    },

    async verify(findingId: string, input: VerifyFindingInput): Promise<FindingDto> {
      const validId = validateDto(UuidSchema, findingId);
      const payload = validateDto(VerifyFindingInputSchema, input);
      return await client.post<FindingDto>(`/api/v1/findings/${validId}/verify`, payload);
    },

    async close(findingId: string, input: CloseFindingInput): Promise<FindingDto> {
      const validId = validateDto(UuidSchema, findingId);
      const payload = validateDto(CloseFindingInputSchema, input);
      return await client.post<FindingDto>(`/api/v1/findings/${validId}/close`, payload);
    },

    async softDelete(findingId: string, input: SoftDeleteFindingInput): Promise<FindingDto> {
      const validId = validateDto(UuidSchema, findingId);
      const payload = validateDto(SoftDeleteFindingInputSchema, input);
      return await client.del<FindingDto>(`/api/v1/findings/${validId}`, payload);
    },

    async forceClose(findingId: string, input: ForceCloseFindingInput): Promise<FindingDto> {
      const validId = validateDto(UuidSchema, findingId);
      const payload = validateDto(ForceCloseFindingInputSchema, input);
      return await client.post<FindingDto>(`/api/v1/findings/${validId}/force-close`, payload);
    },

    async forceReopen(findingId: string, input: ForceReopenFindingInput): Promise<FindingDto> {
      const validId = validateDto(UuidSchema, findingId);
      const payload = validateDto(ForceReopenFindingInputSchema, input);
      return await client.post<FindingDto>(`/api/v1/findings/${validId}/force-reopen`, payload);
    },
  };
}
