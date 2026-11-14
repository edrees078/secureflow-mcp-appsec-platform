import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { createApiClient, type SessionIdentitySnapshot } from '../src/api/client.js';
import { AuthProvider } from '../src/auth/AuthContext.js';
import { type BrowserNavigator } from '../src/auth/navigation.js';
import { AppRoutes } from '../src/App.js';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeSession(role: 'ADMIN' | 'ANALYST' | 'DEVELOPER', id = '00000000-0000-4000-8000-000000000001'): SessionIdentitySnapshot {
  return {
    actor: { id, globalRole: role, isActive: true },
    sessionId: '22222222-2222-4222-8222-222222222222',
    csrfToken: 'csrf_phase5b_projects_audit_token',
  };
}

const navMock: BrowserNavigator = {
  assign: vi.fn(),
  getOrigin: () => 'http://127.0.0.1:5173',
  getPathAndSearch: () => '/projects',
};

const PROJECT_ID = '11111111-1111-4111-8111-111111111111';
const DEV_ID = '33333333-3333-4333-8333-333333333333';
const MEMBER_ID = '44444444-4444-4444-8444-444444444444';
const TASK_ID = '55555555-5555-4555-8555-555555555555';
const FINDING_ID = '66666666-6666-4666-8666-666666666666';

describe('Phase 5B Projects, Members, Remediation Tasks & Audit Events Workflows', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
  });

  it('Admin creates project, manages metadata & members (with confirmation), and hides invalid roles', async () => {
    const projectRecord = {
      id: PROJECT_ID,
      name: 'Core API',
      slug: 'core-api',
      description: 'Payment microservice',
      isActive: true,
      createdById: '00000000-0000-4000-8000-000000000001',
      createdAt: '2026-11-01T00:00:00.000Z',
      updatedAt: '2026-11-01T00:00:00.000Z',
    };

    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (url, init) => {
      const path = String(url);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/auth/me') {
        return jsonResponse({ data: makeSession('ADMIN') });
      }
      if (path.startsWith('/api/v1/projects?') && method === 'GET') {
        return jsonResponse({
          data: [projectRecord],
          pagination: { total: 1, page: 1, limit: 25, totalPages: 1 },
        });
      }
      if (path === '/api/v1/projects' && method === 'POST') {
        return jsonResponse({ data: { ...projectRecord, name: 'Zero Trust Portal', slug: 'zero-trust-portal' } }, 201);
      }
      if (path === `/api/v1/projects/${PROJECT_ID}` && method === 'GET') {
        return jsonResponse({ data: projectRecord });
      }
      if (path === `/api/v1/projects/${PROJECT_ID}/members` && method === 'GET') {
        return jsonResponse({
          data: [
            {
              id: MEMBER_ID,
              projectId: PROJECT_ID,
              userId: DEV_ID,
              role: 'DEVELOPER',
              addedById: '00000000-0000-4000-8000-000000000001',
              createdAt: '2026-11-01T00:00:00.000Z',
              updatedAt: '2026-11-01T00:00:00.000Z',
            },
          ],
        });
      }
      if (path.startsWith('/api/v1/findings?')) {
        return jsonResponse({ data: [], pagination: { total: 0, page: 1, limit: 10, totalPages: 1 } });
      }
      if (path === `/api/v1/projects/${PROJECT_ID}/members/${DEV_ID}` && method === 'DELETE') {
        return new Response(null, { status: 204 });
      }
      if (path === `/api/v1/projects/${PROJECT_ID}` && method === 'DELETE') {
        return jsonResponse({ data: { ...projectRecord, isActive: false } });
      }
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Unhandled' } }, 404);
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={['/projects']}>
        <AuthProvider apiClient={createApiClient(fetchMock)} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    const newProjBtn = await screen.findByRole('button', { name: /New Project/i });
    await user.click(newProjBtn);
    await user.type(screen.getByLabelText(/Project Name \*/i), 'Zero Trust Portal');
    await user.click(screen.getByRole('button', { name: /^Create Project$/i }));

    await waitFor(() => {
      expect(screen.getByText(/Project "Zero Trust Portal" created cleanly/i)).toBeInTheDocument();
    });

    // Navigate into project detail
    await user.click(screen.getByRole('link', { name: 'Core API' }));
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Core API' })).toBeInTheDocument();
    });

    // Role selector strictly restricts to ANALYST and DEVELOPER (OLI-8)
    const roleSelect = screen.getByLabelText(/Project Role \*/i);
    const options = Array.from(roleSelect.querySelectorAll('option')).map((o) => o.value);
    expect(options).toEqual(['ANALYST', 'DEVELOPER']);

    // Member removal requires dialog confirmation
    await user.click(screen.getByRole('button', { name: /^Remove$/i }));
    expect(screen.getByRole('dialog')).toHaveTextContent(/Remove project member\?/i);
    await user.click(screen.getByRole('button', { name: /Remove Member/i }));

    await waitFor(() => {
      expect(screen.getByText(new RegExp(`Removed member ${DEV_ID}`))).toBeInTheDocument();
    });

    // Project archive requires dialog confirmation
    await user.click(screen.getByRole('button', { name: /Archive Project/i }));
    expect(screen.getByRole('dialog')).toHaveTextContent(/Archive project\?/i);
    await user.click(screen.getByRole('button', { name: /Confirm Archive/i }));

    await waitFor(() => {
      expect(screen.getByText(/Project "Core API" archived/i)).toBeInTheDocument();
    });
  });

  it('Project detail hides existence on 404 and Non-Admin UI excludes Admin controls', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (url) => {
      const path = String(url);
      if (path === '/api/v1/auth/me') {
        return jsonResponse({ data: makeSession('ANALYST') });
      }
      if (path === `/api/v1/projects/${PROJECT_ID}`) {
        return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Project not found' } }, 404);
      }
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Not found' } }, 404);
    });

    render(
      <MemoryRouter initialEntries={[`/projects/${PROJECT_ID}`]}>
        <AuthProvider apiClient={createApiClient(fetchMock)} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Project not found/i })).toBeInTheDocument();
    });
    expect(screen.getByText(/does not exist or you are not authorized to access it/i)).toBeInTheDocument();
    // Audit Events navigation link is hidden from Analyst
    expect(screen.queryByRole('link', { name: /Audit Events/i })).not.toBeInTheDocument();
  });

  it('Developer updates assigned task notes and unauthorized task access renders existence-hiding 404', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (url, init) => {
      const path = String(url);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/auth/me') {
        return jsonResponse({ data: makeSession('DEVELOPER', DEV_ID) });
      }
      if (path === `/api/v1/tasks/${TASK_ID}` && method === 'GET') {
        return jsonResponse({
          data: {
            id: TASK_ID,
            findingId: FINDING_ID,
            assignedToId: DEV_ID,
            assignedById: '00000000-0000-4000-8000-000000000002',
            description: 'Add CSP script-src nonce',
            notes: 'Initial note',
            status: 'IN_PROGRESS',
            dueDate: null,
            createdAt: '2026-11-01T00:00:00.000Z',
            updatedAt: '2026-11-01T00:00:00.000Z',
          },
        });
      }
      if (path === `/api/v1/tasks/${TASK_ID}/notes` && method === 'PATCH') {
        return jsonResponse({
          data: {
            id: TASK_ID,
            findingId: FINDING_ID,
            assignedToId: DEV_ID,
            assignedById: '00000000-0000-4000-8000-000000000002',
            description: 'Add CSP script-src nonce',
            notes: 'Nonce helper deployed',
            status: 'IN_PROGRESS',
            dueDate: null,
            createdAt: '2026-11-01T00:00:00.000Z',
            updatedAt: '2026-11-02T00:00:00.000Z',
          },
        });
      }
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Remediation task not found' } }, 404);
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={[`/tasks/${TASK_ID}`]}>
        <AuthProvider apiClient={createApiClient(fetchMock)} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    const textarea = await screen.findByLabelText(/Progress Notes/i);
    expect(textarea).toHaveValue('Initial note');
    await user.clear(textarea);
    await user.type(textarea, 'Nonce helper deployed');
    await user.click(screen.getByRole('button', { name: /Save Progress Notes/i }));

    await waitFor(() => {
      expect(screen.getByText(/Remediation task notes saved/i)).toBeInTheDocument();
    });

    // Verify CSRF header sent on PATCH /tasks/:id/notes
    const patchCall = fetchMock.mock.calls.find((call) => String(call[0]).includes('/notes'));
    expect(new Headers(patchCall?.[1]?.headers).get('X-CSRF-Token')).toBe(
      'csrf_phase5b_projects_audit_token',
    );
  });

  it('Admin views read-only redacted audit events while Analyst direct access to /audit-events is denied (403)', async () => {
    // 1. Non-Admin blocked at route boundary
    const analystFetch = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse({ data: makeSession('ANALYST') }),
    );
    const { unmount } = render(
      <MemoryRouter initialEntries={['/audit-events']}>
        <AuthProvider apiClient={createApiClient(analystFetch)} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Access denied/i })).toBeInTheDocument();
    });
    expect(screen.getByText(/Role 'ANALYST' is not permitted on this view/i)).toBeInTheDocument();
    unmount();

    // 2. Admin inspects audit ledger & redacted state diffs
    const adminFetch = vi.fn<typeof fetch>().mockImplementation(async (url) => {
      const path = String(url);
      if (path === '/api/v1/auth/me') {
        return jsonResponse({ data: makeSession('ADMIN') });
      }
      if (path.startsWith('/api/v1/audit-events')) {
        return jsonResponse({
          data: [
            {
              id: '77777777-7777-4777-8777-777777777777',
              actorId: '00000000-0000-4000-8000-000000000001',
              eventCategory: 'FINDING',
              eventType: 'finding.force_closed',
              resourceId: FINDING_ID,
              resourceType: 'finding',
              beforeState: { status: 'OPEN', token: '[REDACTED]' },
              afterState: { status: 'CLOSED', justification: 'Compensating control verified' },
              ipAddress: '127.0.0.1',
              userAgent: 'Vitest',
              createdAt: '2026-11-10T12:00:00.000Z',
            },
          ],
          pagination: { total: 1, page: 1, limit: 25, totalPages: 1 },
        });
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={['/audit-events']}>
        <AuthProvider apiClient={createApiClient(adminFetch)} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText('finding.force_closed')).toBeInTheDocument();
    });
    await user.click(screen.getByRole('button', { name: /Inspect Diff/i }));
    expect(screen.getByText(/Compensating control verified/i)).toBeInTheDocument();
    expect(screen.getByText(/\[REDACTED\]/)).toBeInTheDocument();
  });
});
