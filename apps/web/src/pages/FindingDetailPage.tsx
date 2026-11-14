import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  ApiClientError,
  createFindingsApi,
  createProjectsApi,
  formatErrorMessage,
  type FindingDto,
  type ProjectDto,
  type ProjectMemberDto,
} from '../api/index.js';
import { useAuth } from '../auth/AuthContext.js';
import { AppShell } from '../components/AppShell.js';
import { FeedbackBanner, ResourceUnavailableState } from '../components/FeedbackBanner.js';
import {
  FindingStatusBadge,
  SeverityBadge,
  formatDateOnly,
  formatIsoDateTime,
} from '../components/StatusBadges.js';
import { FindingActionsPanel } from '../features/findings/FindingActionsPanel.js';

export function FindingDetailPage() {
  const { findingId = '' } = useParams();
  const { user, apiClient } = useAuth();
  const findingsApi = useMemo(() => createFindingsApi(apiClient), [apiClient]);
  const projectsApi = useMemo(() => createProjectsApi(apiClient), [apiClient]);

  const [finding, setFinding] = useState<FindingDto | null>(null);
  const [project, setProject] = useState<ProjectDto | null>(null);
  const [members, setMembers] = useState<readonly ProjectMemberDto[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [pageError, setPageError] = useState<ApiClientError | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const loadDetail = useCallback(async (): Promise<void> => {
    setIsLoading(true);
    setPageError(null);
    try {
      const loadedFinding = await findingsApi.get(findingId);
      setFinding(loadedFinding);

      const [projectResult, membersResult] = await Promise.allSettled([
        projectsApi.get(loadedFinding.projectId),
        projectsApi.listMembers(loadedFinding.projectId),
      ]);

      setProject(projectResult.status === 'fulfilled' ? projectResult.value : null);
      setMembers(membersResult.status === 'fulfilled' ? membersResult.value : []);
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.status !== 401) {
          setPageError(err);
        }
      } else {
        setPageError(
          new ApiClientError({
            status: 500,
            code: 'UNKNOWN_ERROR',
            kind: 'http',
            message: formatErrorMessage(err, 'Failed to load finding details'),
          }),
        );
      }
    } finally {
      setIsLoading(false);
    }
  }, [findingId, findingsApi, projectsApi]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  if (!user) {
    return null;
  }

  if (isLoading) {
    return (
      <AppShell>
        <section className="sf-card sf-card-wide" role="status" aria-live="polite">
          Loading finding details...
        </section>
      </AppShell>
    );
  }

  if (pageError || !finding) {
    return (
      <AppShell>
        <ResourceUnavailableState
          error={
            pageError ??
            new ApiClientError({
              status: 404,
              code: 'NOT_FOUND',
              kind: 'http',
              message: 'Finding not found',
            })
          }
          resourceLabel="Finding"
          backTo="/findings"
          backLabel="Back to Findings"
          onRetry={() => void loadDetail()}
        />
      </AppShell>
    );
  }

  return (
    <AppShell>
      <div className="sf-stack">
        <div className="sf-breadcrumb">
          <Link to="/findings">Findings</Link> /{' '}
          {project ? (
            <>
              <Link to={`/projects/${project.id}`}>{project.name}</Link> /{' '}
            </>
          ) : null}
          <span>{finding.title}</span>
        </div>

        {statusMessage ? (
          <FeedbackBanner
            kind="success"
            message={statusMessage}
            onDismiss={() => setStatusMessage(null)}
          />
        ) : null}

        <section className="sf-card sf-card-wide" aria-labelledby="finding-detail-heading">
          <header className="sf-topbar">
            <div>
              <div className="sf-badge-row">
                <SeverityBadge severity={finding.severity} />
                <FindingStatusBadge status={finding.status} />
                <span className="sf-badge sf-badge-neutral">v{finding.version}</span>
                {finding.isDeleted ? (
                  <span className="sf-badge sf-badge-danger">Soft-Deleted</span>
                ) : null}
              </div>
              <h1 id="finding-detail-heading">{finding.title}</h1>
            </div>

            <div className="sf-actions sf-actions-compact">
              <button
                type="button"
                className="sf-button sf-button-secondary sf-button-sm"
                onClick={() => void loadDetail()}
              >
                Refresh
              </button>
              <Link
                to={`/projects/${finding.projectId}`}
                className="sf-button sf-button-secondary sf-button-sm sf-link-button"
              >
                Open Project
              </Link>
              {user.globalRole === 'ADMIN' ? (
                <Link
                  to={`/audit-events?resourceId=${encodeURIComponent(finding.id)}`}
                  className="sf-button sf-button-secondary sf-button-sm sf-link-button"
                >
                  Inspect Audit Trail
                </Link>
              ) : null}
            </div>
          </header>

          <div className="sf-description-box">
            <h2>Description</h2>
            <p className="sf-preformatted-text">{finding.description}</p>
          </div>

          <dl className="sf-meta-grid">
            <div className="sf-meta-item">
              <dt>Finding ID</dt>
              <dd>{finding.id}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Project ID</dt>
              <dd>{finding.projectId}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Category</dt>
              <dd>{finding.category}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>CVSS v3.1 Score</dt>
              <dd>{finding.cvssScore !== null ? finding.cvssScore.toFixed(1) : 'Unscored'}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Due Date</dt>
              <dd>{formatDateOnly(finding.dueDate)}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Created By</dt>
              <dd>{finding.createdById}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Assigned Developer</dt>
              <dd>{finding.assignedToId ?? 'Unassigned'}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Created / Updated</dt>
              <dd>
                {formatIsoDateTime(finding.createdAt)} / {formatIsoDateTime(finding.updatedAt)}
              </dd>
            </div>
          </dl>
        </section>

        <FindingActionsPanel
          key={`${finding.id}:${finding.version}:${finding.status}`}
          finding={finding}
          role={user.globalRole}
          actorId={user.id}
          members={members}
          onUpdated={(nextFinding, message) => {
            setFinding(nextFinding);
            setStatusMessage(message);
          }}
          onReloadLatest={async () => {
            setStatusMessage('Reloaded latest finding state from server.');
            await loadDetail();
          }}
        />
      </div>
    </AppShell>
  );
}
