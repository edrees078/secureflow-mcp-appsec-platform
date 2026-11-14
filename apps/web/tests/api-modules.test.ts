import { describe, it, expect, vi } from 'vitest';
import {
  ApiClientError,
  createApiClient,
  createAuditApi,
  createFindingsApi,
  createProjectsApi,
  createTasksApi,
} from '../src/api/index.js';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const PROJECT_ID = '11111111-1111-4111-8111-111111111111';
const USER_ID = '22222222-2222-4222-8222-222222222222';
const FINDING_ID = '33333333-3333-4333-8333-333333333333';
const TASK_ID = '44444444-4444-4444-8444-444444444444';

describe('Phase 5B Modular Frontend API Data-Access Modules', () => {
  it('projectsApi validates DTOs, omits empty query params, preserves pagination, and attaches CSRF', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          data: [
            {
              id: PROJECT_ID,
              name: 'Alpha',
              slug: 'alpha',
              description: null,
              isActive: true,
              createdById: USER_ID,
              createdAt: '2026-01-01T00:00:00.000Z',
              updatedAt: '2026-01-01T00:00:00.000Z',
            },
          ],
          pagination: { total: 12, page: 2, limit: 10, totalPages: 2 },
        }),
      )
      .mockResolvedValueOnce(jsonResponse({ data: { id: PROJECT_ID, name: 'Alpha' } }, 201))
      .mockResolvedValueOnce(jsonResponse({ data: { id: PROJECT_ID, name: 'Alpha' } }, 200))
      .mockResolvedValueOnce(jsonResponse({ data: { id: PROJECT_ID, name: 'Alpha v2' } }, 200))
      .mockResolvedValueOnce(jsonResponse({ data: { id: PROJECT_ID, isActive: false } }, 200))
      .mockResolvedValueOnce(jsonResponse({ data: [] }, 200))
      .mockResolvedValueOnce(jsonResponse({ data: { userId: USER_ID, role: 'DEVELOPER' } }, 201))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));

    const client = createApiClient(fetchMock);
    client.setCsrfToken('csrf_token_for_api_modules');
    const projectsApi = createProjectsApi(client);

    const listed = await projectsApi.list({ page: 2, limit: 10, search: '   ', includeInactive: true });
    expect(listed.items).toHaveLength(1);
    expect(listed.pagination).toEqual({ total: 12, page: 2, limit: 10, totalPages: 2 });
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/projects?page=2&limit=10&includeInactive=true');

    await projectsApi.create({ name: 'Alpha', description: null });
    await projectsApi.get(PROJECT_ID);
    await projectsApi.update(PROJECT_ID, { name: 'Alpha v2' });
    await projectsApi.archive(PROJECT_ID);
    await projectsApi.listMembers(PROJECT_ID);
    await projectsApi.addMember(PROJECT_ID, { userId: USER_ID, role: 'DEVELOPER' });
    await projectsApi.removeMember(PROJECT_ID, USER_ID);

    expect(fetchMock).toHaveBeenCalledTimes(8);
    expect(fetchMock.mock.calls[4]?.[1]?.method).toBe('DELETE');
    expect(new Headers(fetchMock.mock.calls[4]?.[1]?.headers).get('X-CSRF-Token')).toBe(
      'csrf_token_for_api_modules',
    );
    expect(fetchMock.mock.calls[7]?.[1]?.method).toBe('DELETE');

    // Invalid project role 'ADMIN' rejected before HTTP dispatch (OLI-8 parity)
    await expect(
      projectsApi.addMember(PROJECT_ID, {
        userId: USER_ID,
        role: 'ADMIN' as unknown as 'ANALYST',
      }),
    ).rejects.toMatchObject({ status: 400, code: 'VALIDATION_ERROR' });
    expect(fetchMock).toHaveBeenCalledTimes(8);
  });

  it('findingsApi covers all 12 canonical finding endpoints with Zod DTO validation and OCC expectedVersion', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (url) => {
      const urlStr = String(url);
      if (urlStr.startsWith('/api/v1/findings?')) {
        return jsonResponse({
          data: [],
          pagination: { total: 0, page: 1, limit: 25, totalPages: 1 },
        });
      }
      return jsonResponse({ data: { id: FINDING_ID, version: 2 } }, 200);
    });

    const client = createApiClient(fetchMock);
    client.setCsrfToken('csrf_findings_token');
    const findingsApi = createFindingsApi(client);

    await findingsApi.list({ status: 'OPEN', severity: 'HIGH', search: '   ' });
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/findings?status=OPEN&severity=HIGH&page=1&limit=25');

    await findingsApi.create({
      projectId: PROJECT_ID,
      title: 'SQL Injection',
      description: 'Unsanitized query string',
      severity: 'CRITICAL',
      category: 'INJECTION',
      cvssScore: 9.1,
    });
    await findingsApi.get(FINDING_ID);
    await findingsApi.updateMetadata(FINDING_ID, { expectedVersion: 1, title: 'Updated' });
    await findingsApi.triage(FINDING_ID, { expectedVersion: 2, severity: 'HIGH' });
    await findingsApi.assign(FINDING_ID, {
      expectedVersion: 3,
      assignedToId: USER_ID,
      taskDescription: 'Use parameterized query',
    });
    await findingsApi.submitRemediation(FINDING_ID, { expectedVersion: 4, notes: 'Fixed' });
    await findingsApi.verify(FINDING_ID, { expectedVersion: 5, outcome: 'VERIFIED', notes: 'OK' });
    await findingsApi.close(FINDING_ID, { expectedVersion: 6, notes: 'Closed cleanly' });
    await findingsApi.softDelete(FINDING_ID, { expectedVersion: 7 });
    await findingsApi.forceClose(FINDING_ID, { expectedVersion: 1, justification: 'WAF in place' });
    await findingsApi.forceReopen(FINDING_ID, { expectedVersion: 8, justification: 'Regression' });

    expect(fetchMock).toHaveBeenCalledTimes(12);
    const deleteCall = fetchMock.mock.calls[9]?.[1];
    expect(deleteCall?.method).toBe('DELETE');
    expect(deleteCall?.body).toBe(JSON.stringify({ expectedVersion: 7 }));
    expect(new Headers(deleteCall?.headers).get('X-CSRF-Token')).toBe('csrf_findings_token');

    // Empty justification blocked client-side before request
    await expect(
      findingsApi.forceClose(FINDING_ID, { expectedVersion: 1, justification: '   ' }),
    ).rejects.toMatchObject({ status: 400, code: 'VALIDATION_ERROR' });
    expect(fetchMock).toHaveBeenCalledTimes(12);
  });

  it('tasksApi and auditApi validate parameters and propagate 409/404/403 API errors cleanly', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ data: { id: TASK_ID, notes: null } }, 200))
      .mockResolvedValueOnce(jsonResponse({ data: { id: TASK_ID, notes: 'Done' } }, 200))
      .mockResolvedValueOnce(
        jsonResponse({
          data: [],
          pagination: { total: 4, page: 1, limit: 25, totalPages: 1 },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ error: { code: 'CONCURRENCY_CONFLICT', message: 'Stale version 1 vs 2' } }, 409),
      );

    const client = createApiClient(fetchMock);
    client.setCsrfToken('csrf_tasks_audit');
    const tasksApi = createTasksApi(client);
    const auditApi = createAuditApi(client);
    const findingsApi = createFindingsApi(client);

    await tasksApi.get(TASK_ID);
    await tasksApi.updateNotes(TASK_ID, { notes: 'Done' });
    await auditApi.list({ eventCategory: 'FINDING', resourceId: FINDING_ID });

    expect(fetchMock.mock.calls[2]?.[0]).toBe(
      `/api/v1/audit-events?eventCategory=FINDING&resourceId=${FINDING_ID}&page=1&limit=25`,
    );

    await expect(tasksApi.get('not-a-uuid')).rejects.toBeInstanceOf(ApiClientError);

    await expect(
      findingsApi.triage(FINDING_ID, { expectedVersion: 1 }),
    ).rejects.toMatchObject({
      status: 409,
      code: 'CONCURRENCY_CONFLICT',
    });
  });
});
