import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  FindingCategorySchema,
  FindingSeveritySchema,
  FindingStatusSchema,
  type FindingCategory,
  type FindingSeverity,
  type FindingStatus,
} from '@secureflow/schemas';
import {
  ApiClientError,
  createFindingsApi,
  createProjectsApi,
  formatErrorMessage,
  type FindingDto,
  type ProjectDto,
} from '../api/index.js';
import type { PaginationMeta } from '../api/client.js';
import { useAuth } from '../auth/AuthContext.js';
import { AppShell } from '../components/AppShell.js';
import { ErrorAlert, FeedbackBanner } from '../components/FeedbackBanner.js';
import { PaginationControls } from '../components/PaginationControls.js';
import {
  FindingStatusBadge,
  SeverityBadge,
  formatDateOnly,
  formatIsoDateTime,
} from '../components/StatusBadges.js';
import { CreateFindingPanel } from '../features/findings/CreateFindingPanel.js';

const DEFAULT_PAGINATION: PaginationMeta = {
  total: 0,
  page: 1,
  limit: 25,
  totalPages: 1,
};

export function FindingsPage() {
  const { user, apiClient } = useAuth();
  const [searchParams] = useSearchParams();
  const findingsApi = useMemo(() => createFindingsApi(apiClient), [apiClient]);
  const projectsApi = useMemo(() => createProjectsApi(apiClient), [apiClient]);

  const initialProjectId = searchParams.get('projectId') ?? '';
  const initialStatus = (searchParams.get('status') as FindingStatus | null) ?? '';
  const initialSeverity = (searchParams.get('severity') as FindingSeverity | null) ?? '';
  const initialCreateOpen = searchParams.get('create') === '1';

  const isAnalyst = user?.globalRole === 'ANALYST';
  const isAdmin = user?.globalRole === 'ADMIN';

  const [projects, setProjects] = useState<readonly ProjectDto[]>([]);
  const [findings, setFindings] = useState<readonly FindingDto[]>([]);
  const [pagination, setPagination] = useState<PaginationMeta>(DEFAULT_PAGINATION);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<ApiClientError | null>(null);

  const [showCreateForm, setShowCreateForm] = useState(isAnalyst && initialCreateOpen);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  // Filter form draft states
  const [projectIdInput, setProjectIdInput] = useState(initialProjectId);
  const [statusInput, setStatusInput] = useState<FindingStatus | ''>(initialStatus);
  const [severityInput, setSeverityInput] = useState<FindingSeverity | ''>(initialSeverity);
  const [categoryInput, setCategoryInput] = useState<FindingCategory | ''>('');
  const [assignedToInput, setAssignedToInput] = useState('');
  const [searchInput, setSearchInput] = useState('');
  const [includeDeletedInput, setIncludeDeletedInput] = useState(false);

  // Applied query filter states
  const [appliedFilter, setAppliedFilter] = useState<{
    readonly projectId: string;
    readonly status: FindingStatus | '';
    readonly severity: FindingSeverity | '';
    readonly category: FindingCategory | '';
    readonly assignedToId: string;
    readonly search: string;
    readonly includeDeleted: boolean;
  }>({
    projectId: initialProjectId,
    status: initialStatus,
    severity: initialSeverity,
    category: '',
    assignedToId: '',
    search: '',
    includeDeleted: false,
  });
  const [page, setPage] = useState(1);

  useEffect(() => {
    void projectsApi
      .list({ page: 1, limit: 100 })
      .then((res) => setProjects(res.items))
      .catch(() => undefined);
  }, [projectsApi]);

  const loadFindings = useCallback(async (): Promise<void> => {
    setIsLoading(true);
    setLoadError(null);
    try {
      const result = await findingsApi.list({
        page,
        limit: 25,
        ...(appliedFilter.projectId ? { projectId: appliedFilter.projectId } : {}),
        ...(appliedFilter.status ? { status: appliedFilter.status } : {}),
        ...(appliedFilter.severity ? { severity: appliedFilter.severity } : {}),
        ...(appliedFilter.category ? { category: appliedFilter.category } : {}),
        ...(appliedFilter.assignedToId ? { assignedToId: appliedFilter.assignedToId } : {}),
        ...(appliedFilter.search ? { search: appliedFilter.search } : {}),
        ...(isAdmin && appliedFilter.includeDeleted ? { includeDeleted: true } : {}),
      });
      setFindings(result.items);
      setPagination(result.pagination);
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.status !== 401) {
          setLoadError(err);
        }
      } else {
        setLoadError(
          new ApiClientError({
            status: 500,
            code: 'UNKNOWN_ERROR',
            kind: 'http',
            message: formatErrorMessage(err, 'Failed to load findings'),
          }),
        );
      }
    } finally {
      setIsLoading(false);
    }
  }, [appliedFilter, findingsApi, isAdmin, page]);

  useEffect(() => {
    void loadFindings();
  }, [loadFindings]);

  const handleApplyFilters = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setPage(1);
    setAppliedFilter({
      projectId: projectIdInput.trim(),
      status: statusInput,
      severity: severityInput,
      category: categoryInput,
      assignedToId: assignedToInput.trim(),
      search: searchInput.trim(),
      includeDeleted: includeDeletedInput,
    });
  };

  const handleResetFilters = (): void => {
    setProjectIdInput('');
    setStatusInput('');
    setSeverityInput('');
    setCategoryInput('');
    setAssignedToInput('');
    setSearchInput('');
    setIncludeDeletedInput(false);
    setPage(1);
    setAppliedFilter({
      projectId: '',
      status: '',
      severity: '',
      category: '',
      assignedToId: '',
      search: '',
      includeDeleted: false,
    });
  };

  return (
    <AppShell>
      <div className="sf-stack">
        <section className="sf-card sf-card-wide" aria-labelledby="findings-heading">
          <header className="sf-topbar">
            <div>
              <span className="sf-badge sf-badge-neutral">Vulnerability Lifecycle</span>
              <h1 id="findings-heading">Findings</h1>
            </div>
            {isAnalyst ? (
              <button
                type="button"
                className="sf-button sf-button-primary"
                onClick={() => setShowCreateForm((prev) => !prev)}
              >
                {showCreateForm ? 'Close New Finding Form' : 'New Finding'}
              </button>
            ) : null}
          </header>

          {isAdmin ? (
            <p className="sf-muted">
              F-13 Separation of Duties: Global Admins can review findings across projects and
              perform audited force-close/force-reopen overrides, while Analysts create and triage
              findings.
            </p>
          ) : null}

          {successMessage ? (
            <FeedbackBanner
              kind="success"
              message={successMessage}
              onDismiss={() => setSuccessMessage(null)}
            />
          ) : null}

          {showCreateForm && isAnalyst ? (
            <CreateFindingPanel
              projects={projects}
              defaultProjectId={appliedFilter.projectId || projectIdInput}
              onCreated={(created) => {
                setShowCreateForm(false);
                setSuccessMessage(`Finding "${created.title}" created in OPEN state (v1).`);
                setPage(1);
                void loadFindings();
              }}
              onCancel={() => setShowCreateForm(false)}
            />
          ) : null}

          <form
            className="sf-panel sf-stack"
            onSubmit={handleApplyFilters}
            aria-label="Filter findings"
          >
            <div className="sf-form-grid">
              <div className="sf-field">
                <label htmlFor="filter-project">Project</label>
                <select
                  id="filter-project"
                  className="sf-select"
                  value={projectIdInput}
                  onChange={(e) => setProjectIdInput(e.target.value)}
                >
                  <option value="">All accessible projects</option>
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.slug})
                    </option>
                  ))}
                </select>
              </div>

              <div className="sf-field">
                <label htmlFor="filter-status">Status</label>
                <select
                  id="filter-status"
                  className="sf-select"
                  value={statusInput}
                  onChange={(e) => setStatusInput(e.target.value as FindingStatus | '')}
                >
                  <option value="">All statuses</option>
                  {FindingStatusSchema.options.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              </div>

              <div className="sf-field">
                <label htmlFor="filter-severity">Severity</label>
                <select
                  id="filter-severity"
                  className="sf-select"
                  value={severityInput}
                  onChange={(e) => setSeverityInput(e.target.value as FindingSeverity | '')}
                >
                  <option value="">All severities</option>
                  {FindingSeveritySchema.options.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              </div>

              <div className="sf-field">
                <label htmlFor="filter-category">Category</label>
                <select
                  id="filter-category"
                  className="sf-select"
                  value={categoryInput}
                  onChange={(e) => setCategoryInput(e.target.value as FindingCategory | '')}
                >
                  <option value="">All categories</option>
                  {FindingCategorySchema.options.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              </div>

              <div className="sf-field">
                <label htmlFor="filter-assigned">Assigned Developer UUID</label>
                <input
                  id="filter-assigned"
                  type="text"
                  className="sf-input"
                  value={assignedToInput}
                  onChange={(e) => setAssignedToInput(e.target.value)}
                  placeholder="Optional user UUID"
                />
              </div>

              <div className="sf-field">
                <label htmlFor="filter-search">Search Title / Description</label>
                <input
                  id="filter-search"
                  type="text"
                  className="sf-input"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  maxLength={200}
                  placeholder="Keyword search..."
                />
              </div>
            </div>

            <div className="sf-filter-footer">
              {isAdmin ? (
                <label className="sf-checkbox-label">
                  <input
                    type="checkbox"
                    checked={includeDeletedInput}
                    onChange={(e) => setIncludeDeletedInput(e.target.checked)}
                  />
                  Include soft-deleted findings
                </label>
              ) : (
                <span />
              )}

              <div className="sf-filter-actions">
                <button
                  type="submit"
                  className="sf-button sf-button-primary sf-button-sm"
                  disabled={isLoading}
                >
                  Apply Filters
                </button>
                <button
                  type="button"
                  className="sf-button sf-button-secondary sf-button-sm"
                  disabled={isLoading}
                  onClick={handleResetFilters}
                >
                  Reset
                </button>
              </div>
            </div>
          </form>

          {loadError ? (
            <ErrorAlert error={loadError} onDismiss={() => setLoadError(null)} />
          ) : null}

          {isLoading ? (
            <div className="sf-empty-state" role="status" aria-live="polite">
              Loading findings...
            </div>
          ) : findings.length === 0 ? (
            <div className="sf-empty-state">
              <p className="sf-body">No findings matched your access scope or filters.</p>
            </div>
          ) : (
            <>
              <div className="sf-table-wrap">
                <table className="sf-table">
                  <thead>
                    <tr>
                      <th scope="col">Title</th>
                      <th scope="col">Severity</th>
                      <th scope="col">Status</th>
                      <th scope="col">Category</th>
                      <th scope="col">Due Date</th>
                      <th scope="col">Version</th>
                      <th scope="col">Updated</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((finding) => (
                      <tr key={finding.id}>
                        <td>
                          <Link to={`/findings/${finding.id}`} className="sf-table-link">
                            {finding.title}
                          </Link>
                          {finding.isDeleted ? (
                            <span className="sf-badge sf-badge-danger sf-inline-badge">
                              DELETED
                            </span>
                          ) : null}
                        </td>
                        <td>
                          <SeverityBadge severity={finding.severity} />
                        </td>
                        <td>
                          <FindingStatusBadge status={finding.status} />
                        </td>
                        <td className="sf-mono">{finding.category}</td>
                        <td>{formatDateOnly(finding.dueDate)}</td>
                        <td className="sf-mono">v{finding.version}</td>
                        <td>{formatIsoDateTime(finding.updatedAt)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <PaginationControls
                pagination={pagination}
                isLoading={isLoading}
                onPageChange={setPage}
              />
            </>
          )}
        </section>
      </div>
    </AppShell>
  );
}
