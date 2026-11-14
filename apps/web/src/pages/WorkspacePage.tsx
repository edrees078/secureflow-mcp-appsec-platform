import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ApiClientError } from '../api/client.js';
import { useAuth } from '../auth/AuthContext.js';
import { AppShell } from '../components/AppShell.js';
import { AccessDeniedView } from '../components/AuthViews.js';

interface ProbeStatus {
  readonly state: 'idle' | 'pending' | 'ok' | 'forbidden' | 'error';
  readonly message?: string | undefined;
}

export function WorkspacePage() {
  const {
    user,
    sessionId,
    hasCsrfToken,
    isLoggingOut,
    apiClient,
    refreshSession,
  } = useAuth();
  const [probe, setProbe] = useState<ProbeStatus>({ state: 'idle' });
  const [isRefreshing, setIsRefreshing] = useState(false);

  if (!user) {
    return null;
  }

  const handleRefresh = async (): Promise<void> => {
    setIsRefreshing(true);
    try {
      await refreshSession();
    } finally {
      setIsRefreshing(false);
    }
  };

  const handleProtectedProbe = async (): Promise<void> => {
    setProbe({ state: 'pending' });
    try {
      await apiClient.get<{ readonly items?: unknown[] }>('/api/v1/projects?limit=1');
      setProbe({
        state: 'ok',
        message: 'Protected API request succeeded with active BFF session cookie (HTTP 200).',
      });
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.status === 403) {
          setProbe({
            state: 'forbidden',
            message: err.message || 'Protected endpoint returned HTTP 403 Forbidden.',
          });
          return;
        }
        if (err.status === 401) {
          return;
        }
        setProbe({
          state: 'error',
          message: err.message || 'Protected API request failed.',
        });
        return;
      }
      setProbe({
        state: 'error',
        message: 'Unexpected error invoking protected endpoint.',
      });
    }
  };

  if (probe.state === 'forbidden') {
    return (
      <AccessDeniedView
        message={probe.message ?? 'Access denied by SecureFlow API (HTTP 403).'}
        onRetry={() => setProbe({ state: 'idle' })}
      />
    );
  }

  return (
    <AppShell>
      <div className="sf-stack">
        <section className="sf-card sf-card-wide" aria-labelledby="workspace-heading">
          <header className="sf-topbar">
            <div>
              <span className="sf-badge sf-badge-success">Authenticated Session</span>
              <h1 id="workspace-heading">SecureFlow Authenticated Shell</h1>
            </div>
          </header>

          <dl className="sf-meta-grid">
            <div className="sf-meta-item">
              <dt>Principal ID</dt>
              <dd data-testid="actor-id">{user.id}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Authoritative Role</dt>
              <dd data-testid="actor-role">{user.globalRole}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Account Active</dt>
              <dd>{user.isActive ? 'Yes' : 'No'}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Session ID</dt>
              <dd data-testid="session-id">{sessionId ?? 'unknown'}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>CSRF Token State</dt>
              <dd data-testid="csrf-status">
                {hasCsrfToken ? 'Loaded in memory' : 'Not loaded'}
              </dd>
            </div>
          </dl>

          <p className="sf-muted">
            UI navigation reflects your server-derived role for convenience. Every API request
            and authorization decision is strictly enforced by Express and PostgreSQL.
          </p>

          {probe.state !== 'idle' && probe.message ? (
            <div
              className={
                probe.state === 'ok' ? 'sf-alert sf-alert-success' : 'sf-alert sf-alert-warning'
              }
              role="status"
            >
              {probe.message}
            </div>
          ) : null}

          <div className="sf-actions">
            <button
              type="button"
              className="sf-button sf-button-secondary"
              onClick={() => void handleRefresh()}
              disabled={isRefreshing || isLoggingOut}
            >
              {isRefreshing ? 'Refreshing...' : 'Revalidate Session'}
            </button>
            <button
              type="button"
              className="sf-button sf-button-secondary"
              onClick={() => void handleProtectedProbe()}
              disabled={probe.state === 'pending' || isLoggingOut}
            >
              {probe.state === 'pending' ? 'Checking...' : 'Verify Protected API'}
            </button>
          </div>
        </section>

        <section className="sf-card sf-card-wide" aria-labelledby="workflows-heading">
          <h2 id="workflows-heading" className="sf-section-title">
            Application Workflows
          </h2>
          <div className="sf-workflow-grid">
            <article className="sf-workflow-tile">
              <h3>Projects &amp; Members</h3>
              <p className="sf-muted">
                Browse authorized projects, inspect memberships, and manage project lifecycle
                where permitted.
              </p>
              <Link to="/projects" className="sf-button sf-button-primary sf-link-button">
                Open Projects
              </Link>
            </article>

            <article className="sf-workflow-tile">
              <h3>Security Findings</h3>
              <p className="sf-muted">
                Filter vulnerabilities across statuses and severities, inspect versions, and
                drive remediation workflows.
              </p>
              <Link to="/findings" className="sf-button sf-button-primary sf-link-button">
                Open Findings
              </Link>
            </article>

            <article className="sf-workflow-tile">
              <h3>Remediation Tasks</h3>
              <p className="sf-muted">
                Look up remediation tasks by ID and record assigned-developer progress notes.
              </p>
              <Link to="/tasks" className="sf-button sf-button-secondary sf-link-button">
                Open Task Lookup
              </Link>
            </article>

            {user.globalRole === 'ADMIN' ? (
              <article className="sf-workflow-tile">
                <h3>Audit Event Ledger</h3>
                <p className="sf-muted">
                  Inspect read-only security, finding, project, and membership audit events
                  with redacted state diffs.
                </p>
                <Link to="/audit-events" className="sf-button sf-button-secondary sf-link-button">
                  View Audit Events
                </Link>
              </article>
            ) : null}
          </div>
        </section>
      </div>
    </AppShell>
  );
}