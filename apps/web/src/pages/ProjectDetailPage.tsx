import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ProjectRoleSchema, type ProjectRole } from '@secureflow/schemas';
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
import { ConfirmDialog } from '../components/ConfirmDialog.js';
import {
  ErrorAlert,
  FeedbackBanner,
  ResourceUnavailableState,
} from '../components/FeedbackBanner.js';
import {
  FindingStatusBadge,
  RoleBadge,
  SeverityBadge,
  formatIsoDateTime,
} from '../components/StatusBadges.js';

export function ProjectDetailPage() {
  const { projectId = '' } = useParams();
  const { user, apiClient } = useAuth();
  const projectsApi = useMemo(() => createProjectsApi(apiClient), [apiClient]);
  const findingsApi = useMemo(() => createFindingsApi(apiClient), [apiClient]);

  const [project, setProject] = useState<ProjectDto | null>(null);
  const [members, setMembers] = useState<readonly ProjectMemberDto[]>([]);
  const [findings, setFindings] = useState<readonly FindingDto[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [pageError, setPageError] = useState<ApiClientError | null>(null);
  const [actionError, setActionError] = useState<ApiClientError | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  const [editName, setEditName] = useState('');
  const [editDescription, setEditDescription] = useState('');
  const [editIsActive, setEditIsActive] = useState(true);
  const [isSavingMeta, setIsSavingMeta] = useState(false);

  const [memberUserId, setMemberUserId] = useState('');
  const [memberRole, setMemberRole] = useState<ProjectRole>('DEVELOPER');
  const [isAddingMember, setIsAddingMember] = useState(false);

  const [confirmArchiveOpen, setConfirmArchiveOpen] = useState(false);
  const [isArchiving, setIsArchiving] = useState(false);
  const [memberToRemove, setMemberToRemove] = useState<ProjectMemberDto | null>(null);
  const [isRemovingMember, setIsRemovingMember] = useState(false);

  const isAdmin = user?.globalRole === 'ADMIN';
  const isAnalyst = user?.globalRole === 'ANALYST';

  const loadDetail = useCallback(async (): Promise<void> => {
    setIsLoading(true);
    setPageError(null);

    try {
      const loadedProject = await projectsApi.get(projectId);
      setProject(loadedProject);
      setEditName(loadedProject.name);
      setEditDescription(loadedProject.description ?? '');
      setEditIsActive(loadedProject.isActive);

      const [membersResult, findingsResult] = await Promise.allSettled([
        projectsApi.listMembers(projectId),
        findingsApi.list({ projectId, limit: 10, page: 1 }),
      ]);

      if (membersResult.status === 'fulfilled') {
        setMembers(membersResult.value);
      } else {
        setMembers([]);
      }

      if (findingsResult.status === 'fulfilled') {
        setFindings(findingsResult.value.items);
      } else {
        setFindings([]);
      }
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
            message: formatErrorMessage(err, 'Unable to load project details'),
          }),
        );
      }
    } finally {
      setIsLoading(false);
    }
  }, [findingsApi, projectId, projectsApi]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  const handleUpdateProject = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    if (!project) {
      return;
    }
    setIsSavingMeta(true);
    setActionError(null);
    setSuccessMessage(null);
    try {
      const updated = await projectsApi.update(project.id, {
        name: editName.trim(),
        description: editDescription.trim() ? editDescription.trim() : null,
        isActive: editIsActive,
      });
      setProject(updated);
      setSuccessMessage('Project metadata updated.');
    } catch (err) {
      if (err instanceof ApiClientError && err.status !== 401) {
        setActionError(err);
      }
    } finally {
      setIsSavingMeta(false);
    }
  };

  const handleConfirmArchive = async (): Promise<void> => {
    if (!project) {
      return;
    }
    setIsArchiving(true);
    setActionError(null);
    setSuccessMessage(null);
    try {
      const archived = await projectsApi.archive(project.id);
      setProject(archived);
      setEditIsActive(archived.isActive);
      setConfirmArchiveOpen(false);
      setSuccessMessage(`Project "${archived.name}" archived.`);
    } catch (err) {
      setConfirmArchiveOpen(false);
      if (err instanceof ApiClientError && err.status !== 401) {
        setActionError(err);
      }
    } finally {
      setIsArchiving(false);
    }
  };

  const handleAddMember = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    if (!project) {
      return;
    }
    setIsAddingMember(true);
    setActionError(null);
    setSuccessMessage(null);
    try {
      await projectsApi.addMember(project.id, {
        userId: memberUserId.trim(),
        role: memberRole,
      });
      setMemberUserId('');
      setSuccessMessage('Project member added cleanly.');
      const refreshedMembers = await projectsApi.listMembers(project.id);
      setMembers(refreshedMembers);
    } catch (err) {
      if (err instanceof ApiClientError && err.status !== 401) {
        setActionError(err);
      }
    } finally {
      setIsAddingMember(false);
    }
  };

  const handleConfirmRemoveMember = async (): Promise<void> => {
    if (!project || !memberToRemove) {
      return;
    }
    setIsRemovingMember(true);
    setActionError(null);
    setSuccessMessage(null);
    try {
      await projectsApi.removeMember(project.id, memberToRemove.userId);
      setMembers((prev) => prev.filter((item) => item.userId !== memberToRemove.userId));
      setSuccessMessage(`Removed member ${memberToRemove.userId} from project.`);
      setMemberToRemove(null);
    } catch (err) {
      setMemberToRemove(null);
      if (err instanceof ApiClientError && err.status !== 401) {
        setActionError(err);
      }
    } finally {
      setIsRemovingMember(false);
    }
  };

  if (isLoading) {
    return (
      <AppShell>
        <section className="sf-card sf-card-wide" role="status" aria-live="polite">
          Loading project details...
        </section>
      </AppShell>
    );
  }

  if (pageError || !project) {
    return (
      <AppShell>
        <ResourceUnavailableState
          error={
            pageError ??
            new ApiClientError({
              status: 404,
              code: 'NOT_FOUND',
              kind: 'http',
              message: 'Project not found',
            })
          }
          resourceLabel="Project"
          backTo="/projects"
          backLabel="Back to Projects"
          onRetry={() => void loadDetail()}
        />
      </AppShell>
    );
  }

  return (
    <AppShell>
      <div className="sf-stack">
        <div className="sf-breadcrumb">
          <Link to="/projects">Projects</Link> / <span>{project.name}</span>
        </div>

        {successMessage ? (
          <FeedbackBanner
            kind="success"
            message={successMessage}
            onDismiss={() => setSuccessMessage(null)}
          />
        ) : null}

        {actionError ? (
          <ErrorAlert error={actionError} onDismiss={() => setActionError(null)} />
        ) : null}

        <section className="sf-card sf-card-wide" aria-labelledby="project-detail-heading">
          <header className="sf-topbar">
            <div>
              <span
                className={`sf-badge ${project.isActive ? 'sf-badge-success' : 'sf-badge-warning'}`}
              >
                {project.isActive ? 'Active Project' : 'Archived Project'}
              </span>
              <h1 id="project-detail-heading">{project.name}</h1>
              <p className="sf-muted">{project.description ?? 'No project description recorded.'}</p>
            </div>
            <div className="sf-actions sf-actions-compact">
              <Link
                to={`/findings?projectId=${encodeURIComponent(project.id)}`}
                className="sf-button sf-button-secondary sf-link-button"
              >
                View Findings
              </Link>
              {isAnalyst && project.isActive ? (
                <Link
                  to={`/findings?projectId=${encodeURIComponent(project.id)}&create=1`}
                  className="sf-button sf-button-primary sf-link-button"
                >
                  Create Finding
                </Link>
              ) : null}
              {isAdmin && project.isActive ? (
                <button
                  type="button"
                  className="sf-button sf-button-danger"
                  onClick={() => setConfirmArchiveOpen(true)}
                >
                  Archive Project
                </button>
              ) : null}
            </div>
          </header>

          <dl className="sf-meta-grid">
            <div className="sf-meta-item">
              <dt>Project ID</dt>
              <dd>{project.id}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Slug</dt>
              <dd>{project.slug}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Created By</dt>
              <dd>{project.createdById}</dd>
            </div>
            <div className="sf-meta-item">
              <dt>Last Updated</dt>
              <dd>{formatIsoDateTime(project.updatedAt)}</dd>
            </div>
          </dl>

          {isAdmin ? (
            <form
              className="sf-panel sf-form"
              onSubmit={(event) => void handleUpdateProject(event)}
              aria-label="Update project metadata"
            >
              <h2 className="sf-section-title">Admin: Update Project Metadata</h2>
              <div className="sf-form-grid">
                <div className="sf-field">
                  <label htmlFor="project-edit-name">Project Name</label>
                  <input
                    id="project-edit-name"
                    type="text"
                    className="sf-input"
                    value={editName}
                    onChange={(e) => setEditName(e.target.value)}
                    maxLength={255}
                    required
                  />
                </div>
                <div className="sf-field">
                  <label htmlFor="project-edit-status">Status</label>
                  <select
                    id="project-edit-status"
                    className="sf-select"
                    value={editIsActive ? 'active' : 'archived'}
                    onChange={(e) => setEditIsActive(e.target.value === 'active')}
                  >
                    <option value="active">Active</option>
                    <option value="archived">Archived (Inactive)</option>
                  </select>
                </div>
              </div>
              <div className="sf-field">
                <label htmlFor="project-edit-description">Description</label>
                <textarea
                  id="project-edit-description"
                  className="sf-textarea"
                  value={editDescription}
                  onChange={(e) => setEditDescription(e.target.value)}
                  maxLength={5000}
                  rows={2}
                />
              </div>
              <div className="sf-actions">
                <button
                  type="submit"
                  className="sf-button sf-button-primary"
                  disabled={isSavingMeta}
                >
                  {isSavingMeta ? 'Saving...' : 'Save Metadata'}
                </button>
              </div>
            </form>
          ) : null}
        </section>

        <section className="sf-card sf-card-wide" aria-labelledby="members-heading">
          <h2 id="members-heading" className="sf-section-title">
            Project Members ({members.length})
          </h2>

          {isAdmin ? (
            <form
              className="sf-panel sf-filter-bar"
              onSubmit={(event) => void handleAddMember(event)}
              aria-label="Add project member"
            >
              <div className="sf-field sf-field-grow">
                <label htmlFor="member-user-id">User UUID *</label>
                <input
                  id="member-user-id"
                  type="text"
                  className="sf-input"
                  value={memberUserId}
                  onChange={(e) => setMemberUserId(e.target.value)}
                  placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                  required
                />
              </div>
              <div className="sf-field">
                <label htmlFor="member-role">Project Role *</label>
                <select
                  id="member-role"
                  className="sf-select"
                  value={memberRole}
                  onChange={(e) => setMemberRole(e.target.value as ProjectRole)}
                >
                  {ProjectRoleSchema.options.map((role) => (
                    <option key={role} value={role}>
                      {role}
                    </option>
                  ))}
                </select>
              </div>
              <div className="sf-filter-actions">
                <button
                  type="submit"
                  className="sf-button sf-button-primary"
                  disabled={isAddingMember}
                >
                  {isAddingMember ? 'Adding...' : 'Add Member'}
                </button>
              </div>
            </form>
          ) : null}

          {members.length === 0 ? (
            <p className="sf-muted">No project members assigned.</p>
          ) : (
            <div className="sf-table-wrap">
              <table className="sf-table">
                <thead>
                  <tr>
                    <th scope="col">User ID</th>
                    <th scope="col">Project Role</th>
                    <th scope="col">Added By</th>
                    <th scope="col">Added At</th>
                    {isAdmin ? <th scope="col">Actions</th> : null}
                  </tr>
                </thead>
                <tbody>
                  {members.map((member) => (
                    <tr key={member.id}>
                      <td className="sf-mono">{member.userId}</td>
                      <td>
                        <RoleBadge role={member.role} />
                      </td>
                      <td className="sf-mono">{member.addedById}</td>
                      <td>{formatIsoDateTime(member.createdAt)}</td>
                      {isAdmin ? (
                        <td>
                          <button
                            type="button"
                            className="sf-button sf-button-danger sf-button-sm"
                            onClick={() => setMemberToRemove(member)}
                          >
                            Remove
                          </button>
                        </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="sf-card sf-card-wide" aria-labelledby="project-findings-heading">
          <div className="sf-topbar">
            <h2 id="project-findings-heading" className="sf-section-title">
              Recent Findings in Project ({findings.length})
            </h2>
            <Link
              to={`/findings?projectId=${encodeURIComponent(project.id)}`}
              className="sf-button sf-button-secondary sf-button-sm sf-link-button"
            >
              Open Full Findings List
            </Link>
          </div>

          {findings.length === 0 ? (
            <p className="sf-muted">No visible findings in this project.</p>
          ) : (
            <div className="sf-table-wrap">
              <table className="sf-table">
                <thead>
                  <tr>
                    <th scope="col">Title</th>
                    <th scope="col">Severity</th>
                    <th scope="col">Status</th>
                    <th scope="col">Version</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((finding) => (
                    <tr key={finding.id}>
                      <td>
                        <Link to={`/findings/${finding.id}`} className="sf-table-link">
                          {finding.title}
                        </Link>
                      </td>
                      <td>
                        <SeverityBadge severity={finding.severity} />
                      </td>
                      <td>
                        <FindingStatusBadge status={finding.status} />
                      </td>
                      <td className="sf-mono">v{finding.version}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      <ConfirmDialog
        isOpen={confirmArchiveOpen}
        title="Archive project?"
        description={`Archiving "${project.name}" marks the project inactive and blocks operational finding modifications. This action is audited.`}
        confirmLabel="Confirm Archive"
        isBusy={isArchiving}
        onConfirm={() => void handleConfirmArchive()}
        onCancel={() => setConfirmArchiveOpen(false)}
      />

      <ConfirmDialog
        isOpen={memberToRemove !== null}
        title="Remove project member?"
        description={
          memberToRemove
            ? `Removing user ${memberToRemove.userId} (${memberToRemove.role}) immediately revokes project-scoped access.`
            : ''
        }
        confirmLabel="Remove Member"
        isBusy={isRemovingMember}
        onConfirm={() => void handleConfirmRemoveMember()}
        onCancel={() => setMemberToRemove(null)}
      />
    </AppShell>
  );
}
