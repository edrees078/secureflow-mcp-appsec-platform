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

function makeSession(role: 'ADMIN' | 'ANALYST' | 'DEVELOPER', id: string): SessionIdentitySnapshot {
  return {
    actor: { id, globalRole: role, isActive: true },
    sessionId: '22222222-2222-4222-8222-222222222222',
    csrfToken: 'csrf_phase5b_findings_token',
  };
}

const navMock: BrowserNavigator = {
  assign: vi.fn(),
  getOrigin: () => 'http://127.0.0.1:5173',
  getPathAndSearch: () => '/findings',
};

const ADMIN_ID = '00000000-0000-4000-8000-000000000001';
const ANALYST_ID = '00000000-0000-4000-8000-000000000002';
const DEV_ID = '00000000-0000-4000-8000-000000000003';
const PROJECT_ID = '11111111-1111-4111-8111-111111111111';
const FINDING_ID = '33333333-3333-4333-8333-333333333333';

function makeFinding(overrides: Record<string, unknown> = {}) {
  return {
    id: FINDING_ID,
    projectId: PROJECT_ID,
    title: 'Reflected XSS in Search',
    description: '<img src=x onerror=alert(1)> Unescaped query reflection',
    severity: 'HIGH',
    category: 'XSS',
    cvssScore: 7.4,
    status: 'OPEN',
    createdById: ANALYST_ID,
    assignedToId: null,
    dueDate: '2026-12-31T00:00:00.000Z',
    isDeleted: false,
    version: 1,
    createdAt: '2026-11-01T00:00:00.000Z',
    updatedAt: '2026-11-01T00:00:00.000Z',
    ...overrides,
  };
}

describe('Phase 5B Findings Lifecycle, F-13 Restrictions, OCC 409 & Safe Rendering', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
  });

  it('Analyst filters findings and creates a new finding while Admin UI respects F-13', async () => {
    let currentFindings = [makeFinding()];

    const analystFetch = vi.fn<typeof fetch>().mockImplementation(async (url, init) => {
      const path = String(url);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/auth/me') {
        return jsonResponse({ data: makeSession('ANALYST', ANALYST_ID) });
      }
      if (path.startsWith('/api/v1/projects?')) {
        return jsonResponse({
          data: [
            {
              id: PROJECT_ID,
              name: 'App Portal',
              slug: 'app-portal',
              description: null,
              isActive: true,
              createdById: ADMIN_ID,
              createdAt: '2026-11-01T00:00:00.000Z',
              updatedAt: '2026-11-01T00:00:00.000Z',
            },
          ],
          pagination: { total: 1, page: 1, limit: 100, totalPages: 1 },
        });
      }
      if (path.startsWith('/api/v1/findings?') && method === 'GET') {
        return jsonResponse({
          data: currentFindings,
          pagination: { total: currentFindings.length, page: 1, limit: 25, totalPages: 1 },
        });
      }
      if (path === '/api/v1/findings' && method === 'POST') {
        const created = makeFinding({
          id: '77777777-7777-4777-8777-777777777777',
          title: 'SSRF in Webhook Tester',
        });
        currentFindings = [created, ...currentFindings];
        return jsonResponse({ data: created }, 201);
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    const { unmount } = render(
      <MemoryRouter initialEntries={['/findings']}>
        <AuthProvider apiClient={createApiClient(analystFetch)} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    const newBtn = await screen.findByRole('button', { name: /New Finding/i });
    await user.click(newBtn);

    await user.selectOptions(screen.getByLabelText(/Project \*/i), PROJECT_ID);
    await user.type(screen.getByLabelText(/Title \*/i), 'SSRF in Webhook Tester');
    await user.type(screen.getByLabelText(/Description \*/i), 'Follows unvalidated internal URLs');
    await user.click(screen.getByRole('button', { name: /Submit Finding/i }));

    await waitFor(() => {
      expect(screen.getByRole('link', { name: 'SSRF in Webhook Tester' })).toBeInTheDocument();
    });
    unmount();

    // Admin view: New Finding button is absent per F-13 separation of duties
    const adminFetch = vi.fn<typeof fetch>().mockImplementation(async (url) => {
      const path = String(url);
      if (path === '/api/v1/auth/me') {
        return jsonResponse({ data: makeSession('ADMIN', ADMIN_ID) });
      }
      if (path.startsWith('/api/v1/projects?')) {
        return jsonResponse({ data: [], pagination: { total: 0, page: 1, limit: 100, totalPages: 1 } });
      }
      if (path.startsWith('/api/v1/findings?')) {
        return jsonResponse({ data: currentFindings, pagination: { total: 2, page: 1, limit: 25, totalPages: 1 } });
      }
      return jsonResponse({}, 404);
    });

    render(
      <MemoryRouter initialEntries={['/findings']}>
        <AuthProvider apiClient={createApiClient(adminFetch)} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText(/F-13 Separation of Duties/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole('button', { name: /New Finding/i })).not.toBeInTheDocument();
  });

  it('Drives Analyst triage -> assign, Developer submit-remediation, Analyst verify -> close, and safely renders untrusted description text', async () => {
    let serverFinding = makeFinding();

    const makeRoleFetch = (role: 'ANALYST' | 'DEVELOPER', actorId: string) =>
      vi.fn<typeof fetch>().mockImplementation(async (url, init) => {
        const path = String(url);
        const method = init?.method ?? 'GET';
        if (path === '/api/v1/auth/me') {
          return jsonResponse({ data: makeSession(role, actorId) });
        }
        if (path === `/api/v1/projects/${PROJECT_ID}`) {
          return jsonResponse({
            data: {
              id: PROJECT_ID,
              name: 'App Portal',
              slug: 'app-portal',
              description: null,
              isActive: true,
              createdById: ADMIN_ID,
              createdAt: '2026-11-01T00:00:00.000Z',
              updatedAt: '2026-11-01T00:00:00.000Z',
            },
          });
        }
        if (path === `/api/v1/projects/${PROJECT_ID}/members`) {
          return jsonResponse({
            data: [
              {
                id: '88888888-8888-4888-8888-888888888888',
                projectId: PROJECT_ID,
                userId: DEV_ID,
                role: 'DEVELOPER',
                addedById: ADMIN_ID,
                createdAt: '2026-11-01T00:00:00.000Z',
                updatedAt: '2026-11-01T00:00:00.000Z',
              },
            ],
          });
        }
        if (path === `/api/v1/findings/${FINDING_ID}` && method === 'GET') {
          return jsonResponse({ data: serverFinding });
        }
        if (path === `/api/v1/findings/${FINDING_ID}/triage` && method === 'POST') {
          serverFinding = makeFinding({ status: 'TRIAGED', version: 2 });
          return jsonResponse({ data: serverFinding });
        }
        if (path === `/api/v1/findings/${FINDING_ID}/assign` && method === 'POST') {
          serverFinding = makeFinding({ status: 'IN_PROGRESS', assignedToId: DEV_ID, version: 3 });
          return jsonResponse({ data: serverFinding });
        }
        if (path === `/api/v1/findings/${FINDING_ID}/submit-remediation` && method === 'POST') {
          serverFinding = makeFinding({ status: 'READY_FOR_REVIEW', assignedToId: DEV_ID, version: 4 });
          return jsonResponse({ data: serverFinding });
        }
        if (path === `/api/v1/findings/${FINDING_ID}/verify` && method === 'POST') {
          serverFinding = makeFinding({ status: 'VERIFIED', assignedToId: DEV_ID, version: 5 });
          return jsonResponse({ data: serverFinding });
        }
        if (path === `/api/v1/findings/${FINDING_ID}/close` && method === 'POST') {
          serverFinding = makeFinding({ status: 'CLOSED', assignedToId: DEV_ID, version: 6 });
          return jsonResponse({ data: serverFinding });
        }
        return jsonResponse({}, 404);
      });

    const user = userEvent.setup();

    // Step A: Analyst triages and assigns finding
    const analystView = render(
      <MemoryRouter initialEntries={[`/findings/${FINDING_ID}`]}>
        <AuthProvider apiClient={createApiClient(makeRoleFetch('ANALYST', ANALYST_ID))} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    const triageBtn = await screen.findByRole('button', { name: /Mark as TRIAGED/i });
    // Ensure XSS payload in description rendered as escaped text, NOT an HTML <img> tag
    expect(document.querySelector('img')).toBeNull();
    expect(screen.getByText(/<img src=x onerror=alert\(1\)>/i)).toBeInTheDocument();

    await user.click(triageBtn);
    await waitFor(() => {
      expect(screen.getByText(/Finding triaged \(OPEN -> TRIAGED\)/i)).toBeInTheDocument();
    });

    await user.selectOptions(screen.getByLabelText(/Developer \*/i), DEV_ID);
    await user.type(screen.getByLabelText(/Remediation Task Instructions \*/i), 'Encode search term');
    await user.click(screen.getByRole('button', { name: /Assign Finding/i }));

    await waitFor(() => {
      expect(screen.getByText(/Finding assigned and remediation initiated/i)).toBeInTheDocument();
    });
    analystView.unmount();

    // Step B: Assigned Developer submits remediation
    const devView = render(
      <MemoryRouter initialEntries={[`/findings/${FINDING_ID}`]}>
        <AuthProvider apiClient={createApiClient(makeRoleFetch('DEVELOPER', DEV_ID))} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    const notesArea = await screen.findByLabelText(/Remediation Summary Notes/i);
    await user.type(notesArea, 'Switched to React safe text interpolation');
    await user.click(screen.getByRole('button', { name: /Submit Remediation/i }));
    await waitFor(() => {
      expect(screen.getByText(/Remediation submitted for analyst verification/i)).toBeInTheDocument();
    });
    devView.unmount();

    // Step C: Analyst verifies and closes finding
    render(
      <MemoryRouter initialEntries={[`/findings/${FINDING_ID}`]}>
        <AuthProvider apiClient={createApiClient(makeRoleFetch('ANALYST', ANALYST_ID))} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    await user.click(await screen.findByRole('button', { name: /Submit Verification/i }));
    await waitFor(() => {
      expect(screen.getByText(/Finding remediation verified \(VERIFIED\)/i)).toBeInTheDocument();
    });

    await user.click(await screen.findByRole('button', { name: /Close Finding/i }));
    await waitFor(() => {
      expect(screen.getByText(/Finding closed \(CLOSED\)/i)).toBeInTheDocument();
    });
  });

  it('Handles 409 OCC version conflict with reload recovery, Admin exceptional force-close confirmation, and 404 existence hiding', async () => {
    let getCalls = 0;
    const analystConflictFetch = vi.fn<typeof fetch>().mockImplementation(async (url, init) => {
      const path = String(url);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/auth/me') {
        return jsonResponse({ data: makeSession('ANALYST', ANALYST_ID) });
      }
      if (path === `/api/v1/findings/${FINDING_ID}` && method === 'GET') {
        getCalls += 1;
        return jsonResponse({
          data: makeFinding({ version: getCalls === 1 ? 1 : 2 }),
        });
      }
      if (path === `/api/v1/findings/${FINDING_ID}/triage` && method === 'POST') {
        return jsonResponse(
          {
            error: {
              code: 'CONCURRENCY_CONFLICT',
              message: 'Expected version 1, found version 2',
            },
          },
          409,
        );
      }
      return jsonResponse({}, 404);
    });

    const user = userEvent.setup();
    const { unmount } = render(
      <MemoryRouter initialEntries={[`/findings/${FINDING_ID}`]}>
        <AuthProvider apiClient={createApiClient(analystConflictFetch)} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    await user.click(await screen.findByRole('button', { name: /Mark as TRIAGED/i }));
    await waitFor(() => {
      expect(screen.getByText(/Version conflict detected \(HTTP 409\)/i)).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: /Reload latest state/i }));
    await waitFor(() => {
      expect(screen.getAllByText('v2').length).toBeGreaterThanOrEqual(1);
    });
    unmount();

    // Admin exceptional force-close requires justification + confirmation dialog
    const adminForceFetch = vi.fn<typeof fetch>().mockImplementation(async (url, init) => {
      const path = String(url);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/auth/me') {
        return jsonResponse({ data: makeSession('ADMIN', ADMIN_ID) });
      }
      if (path === `/api/v1/findings/${FINDING_ID}` && method === 'GET') {
        return jsonResponse({ data: makeFinding({ status: 'OPEN', version: 1 }) });
      }
      if (path === `/api/v1/findings/${FINDING_ID}/force-close` && method === 'POST') {
        return jsonResponse({ data: makeFinding({ status: 'CLOSED', version: 2 }) });
      }
      return jsonResponse({}, 404);
    });

    const { unmount: unmountAdmin } = render(
      <MemoryRouter initialEntries={[`/findings/${FINDING_ID}`]}>
        <AuthProvider apiClient={createApiClient(adminForceFetch)} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    const justificationField = await screen.findByLabelText(/Mandatory Justification \*/i);
    await user.type(justificationField, 'Decommissioned legacy host');
    await user.click(screen.getByRole('button', { name: /Force Close Finding/i }));

    expect(screen.getByRole('dialog')).toHaveTextContent(/Confirm exceptional Admin force-close\?/i);
    await user.click(screen.getByRole('button', { name: /Confirm Force Close/i }));
    await waitFor(() => {
      expect(screen.getByText(/Finding force-closed under exceptional Admin override/i)).toBeInTheDocument();
    });
    unmountAdmin();

    // Unauthorized finding ID renders 404 existence-hiding view
    const notFoundFetch = vi.fn<typeof fetch>().mockImplementation(async (url) => {
      if (String(url) === '/api/v1/auth/me') {
        return jsonResponse({ data: makeSession('DEVELOPER', DEV_ID) });
      }
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Finding not found' } }, 404);
    });

    render(
      <MemoryRouter initialEntries={[`/findings/${FINDING_ID}`]}>
        <AuthProvider apiClient={createApiClient(notFoundFetch)} navigator={navMock}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Finding not found/i })).toBeInTheDocument();
    });
  });
});
