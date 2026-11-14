import {
  QueryAuditEventsQuerySchema,
  type AuditEventCategory,
} from '@secureflow/schemas';
import type { ApiClient, PaginatedResult } from './client.js';
import type { AuditEventDto } from './types.js';
import { buildQueryString, validateDto } from './validation.js';

export interface ListAuditEventsParams {
  readonly eventCategory?: AuditEventCategory | undefined;
  readonly eventType?: string | undefined;
  readonly resourceId?: string | undefined;
  readonly resourceType?: string | undefined;
  readonly actorId?: string | undefined;
  readonly fromTimestamp?: string | undefined;
  readonly toTimestamp?: string | undefined;
  readonly page?: number | undefined;
  readonly limit?: number | undefined;
}

export interface AuditApi {
  list(params?: ListAuditEventsParams): Promise<PaginatedResult<AuditEventDto>>;
}

export function createAuditApi(client: ApiClient): AuditApi {
  return {
    async list(params?: ListAuditEventsParams): Promise<PaginatedResult<AuditEventDto>> {
      const cleaned = {
        ...(params?.eventCategory ? { eventCategory: params.eventCategory } : {}),
        ...(params?.eventType?.trim() ? { eventType: params.eventType.trim() } : {}),
        ...(params?.resourceId?.trim() ? { resourceId: params.resourceId.trim() } : {}),
        ...(params?.resourceType?.trim() ? { resourceType: params.resourceType.trim() } : {}),
        ...(params?.actorId?.trim() ? { actorId: params.actorId.trim() } : {}),
        ...(params?.fromTimestamp?.trim() ? { fromTimestamp: params.fromTimestamp.trim() } : {}),
        ...(params?.toTimestamp?.trim() ? { toTimestamp: params.toTimestamp.trim() } : {}),
        ...(params?.page !== undefined ? { page: params.page } : {}),
        ...(params?.limit !== undefined ? { limit: params.limit } : {}),
      };
      const query = validateDto(QueryAuditEventsQuerySchema, cleaned);
      const qs = buildQueryString({
        eventCategory: query.eventCategory,
        eventType: query.eventType,
        resourceId: query.resourceId,
        resourceType: query.resourceType,
        actorId: query.actorId,
        fromTimestamp: query.fromTimestamp,
        toTimestamp: query.toTimestamp,
        page: query.page,
        limit: query.limit,
      });
      return await client.getPaginated<AuditEventDto>(`/api/v1/audit-events${qs}`);
    },
  };
}
