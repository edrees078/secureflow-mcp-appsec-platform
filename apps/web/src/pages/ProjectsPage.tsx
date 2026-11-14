import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { ApiClientError, createProjectsApi, formatErrorMessage, type ProjectDto } from '../api/index.js';
import type { PaginationMeta } from '../api/client.js';
import { useAuth } from '../auth/AuthContext.js';
import { AppShell } from '../components/AppShell.js';
import { ErrorAlert, FeedbackBanner } from '../components/FeedbackBanner.js';
import { PaginationControls } from '../components/PaginationControls.js';
import { formatIsoDateTime } from '../components/StatusBadges.js';

const DEFAULT_PAGINATION: PaginationMeta = {
  total: 0,
  page: 1,
  limit: 25,
  totalPages: 1,
};

export function ProjectsPage() {
  const { user, apiClient } = useAuth();
  const projectsApi = useMemo(() => createProjectsApi(apiClient), [apiClient]);

  const [projects, setProjects] = useState<readonly ProjectDto[]>([]);
  const [pagination, setPagination] = useState<PaginationMeta>(DEFAULT_PAGINATION);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<ApiClientError | null>(null);

  const [searchInput, setSearchInput] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');
  const [includeInactive, setIncludeInactive] = useState(false);
  const [page, setPage] = useState(1);

  const [showCreateForm, setShowCreateForm] = useState(false);
  const [createName, setCreateName] = useState('');
  const [createDescription, setCreateDescription] = useState('');
  const [isCreating, setIsCreating] = useState(false);
  const [createError, setCreateError] = useState<ApiClientError | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  const isAdmin = user?.globalRole === 'ADMIN';

  const loadProjects = useCallback(async (): Promise<void> => {
    setIsLoading(true);
    setLoadError(null);
    try {
      const result = await projectsApi.list({
        page,
        limit: 25,
        ...(appliedSearch ? { search: appliedSearch } : {}),
        ...(isAdmin && includeInactive ? { includeInactive: true } : {}),
      });
      setProjects(result.items);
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
            message: formatErrorMessage(err, 'Failed to load projects'),
          }),
        );
      }
    } finally {
      setIsLoading(false);
    }
  }, [appliedSearch, includeInactive, isAdmin, page, projectsApi]);

  useEffect(() => {
    void loadProjects();
  }, [loadProjects]);

  const handleFilterSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setPage(1);
    setAppliedSearch(searchInput.trim());
  };

  const handleCreateSubmit = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    setIsCreating(true);
    setCreateError(null);
    setSuccessMessage(null);

    try {
      const created = await projectsApi.create({
        name: createName.trim(),
        description: createDescription.trim() ? createDescription.trim() : null,
      });
      setCreateName('');
      setCreateDescription('');
      setShowCreateForm(false);
      setSuccessMessage(`Project "${created.name}" created cleanly.`);
      setPage(1);
      await loadProjects();
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.status !== 401) {
          setCreateError(err);
        }
      } else {
        setCreateError(
          new ApiClientError({
            status: 500,
            code: 'UNKNOWN_ERROR',
            kind: 'http',
            message: formatErrorMessage(err, 'Failed to create project'),
          }),
        );
      }
    } finally {
      setIsCreating(false);
    }
  };

  return (
    <AppShell>
      <div className="sf-stack">
        <section className="sf-card sf-card-wide" aria-labelledby="projects-heading">
          <header className="sf-topbar">
            <div>
              <span className="sf-badge sf-badge-neutral">Project Scope</span>
              <h1 id="projects-heading">Projects</h1>
            </div>
            {isAdmin ? (
              <button
                type="button"
                className="sf-button sf-button-primary"
                onClick={() => {
                  setShowCreateForm((prev) => !prev);
                  setCreateError(null);
                }}
              >
                {showCreateForm ? 'Close New Project Form' : 'New Project'}
              </button>
            ) : null}
          </header>

          {successMessage ? (
            <FeedbackBanner
              kind="success"
              message={successMessage}
              onDismiss={() => setSuccessMessage(null)}
            />
          ) : null}

          {showCreateForm && isAdmin ? (
            <form
              className="sf-panel sf-form"
              onSubmit={(event) => void handleCreateSubmit(event)}
              aria-label="Create project form"
            >
              <h2 className="sf-section-title">Create Project</h2>
              {createError ? (
                <ErrorAlert error={createError} onDismiss={() => setCreateError(null)} />
              ) : null}
              <div className="sf-field">
                <label htmlFor="project-create-name">Project Name *</label>
                <input
                  id="project-create-name"
                  type="text"
                  className="sf-input"
                  value={createName}
                  onChange={(e) => setCreateName(e.target.value)}
                  maxLength={255}
                  required
                  placeholder="e.g. Payment Gateway API"
                />
              </div>
              <div className="sf-field">
                <label htmlFor="project-create-description">Description</label>
                <textarea
                  id="project-create-description"
                  className="sf-textarea"
                  value={createDescription}
                  onChange={(e) => setCreateDescription(e.target.value)}
                  maxLength={5000}
                  rows={3}
                  placeholder="Optional scope or service notes..."
                />
              </div>
              <div className="sf-actions">
                <button type="submit" className="sf-button sf-button-primary" disabled={isCreating}>
                  {isCreating ? 'Creating...' : 'Create Project'}
                </button>
                <button
                  type="button"
                  className="sf-button sf-button-secondary"
                  onClick={() => setShowCreateForm(false)}
                  disabled={isCreating}
                >
                  Cancel
                </button>
              </div>
            </form>
          ) : null}

          <form
            className="sf-filter-bar"
            onSubmit={handleFilterSubmit}
            aria-label="Filter projects"
          >
            <div className="sf-field sf-field-grow">
              <label htmlFor="projects-search">Search Name or Slug</label>
              <input
                id="projects-search"
                type="text"
                className="sf-input"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                maxLength={200}
                placeholder="Filter by project name or slug..."
              />
            </div>

            {isAdmin ? (
              <label className="sf-checkbox-label">
                <input
                  type="checkbox"
                  checked={includeInactive}
                  onChange={(e) => {
                    setIncludeInactive(e.target.checked);
                    setPage(1);
                  }}
                />
                Include archived projects
              </label>
            ) : null}

            <div className="sf-filter-actions">
              <button type="submit" className="sf-button sf-button-secondary" disabled={isLoading}>
                Apply Filters
              </button>
              <button
                type="button"
                className="sf-button sf-button-secondary"
                disabled={isLoading}
                onClick={() => {
                  setSearchInput('');
                  setAppliedSearch('');
                  setIncludeInactive(false);
                  setPage(1);
                }}
              >
                Reset
              </button>
            </div>
          </form>

          {loadError ? (
            <ErrorAlert error={loadError} onDismiss={() => setLoadError(null)} />
          ) : null}

          {isLoading ? (
            <div className="sf-empty-state" role="status" aria-live="polite">
              Loading projects...
            </div>
          ) : projects.length === 0 ? (
            <div className="sf-empty-state">
              <p className="sf-body">No projects matched your access scope or filters.</p>
            </div>
          ) : (
            <>
              <div className="sf-table-wrap">
                <table className="sf-table">
                  <thead>
                    <tr>
                      <th scope="col">Project</th>
                      <th scope="col">Slug</th>
                      <th scope="col">Status</th>
                      <th scope="col">Updated</th>
                      <th scope="col">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {projects.map((project) => (
                      <tr key={project.id}>
                        <td>
                          <Link to={`/projects/${project.id}`} className="sf-table-link">
                            {project.name}
                          </Link>
                          {project.description ? (
                            <div className="sf-table-subtext">{project.description}</div>
                          ) : null}
                        </td>
                        <td className="sf-mono">{project.slug}</td>
                        <td>
                          <span
                            className={`sf-badge ${
                              project.isActive ? 'sf-badge-success' : 'sf-badge-warning'
                            }`}
                          >
                            {project.isActive ? 'Active' : 'Archived'}
                          </span>
                        </td>
                        <td>{formatIsoDateTime(project.updatedAt)}</td>
                        <td>
                          <Link
                            to={`/projects/${project.id}`}
                            className="sf-button sf-button-secondary sf-button-sm sf-link-button"
                          >
                            Inspect
                          </Link>
                        </td>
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
