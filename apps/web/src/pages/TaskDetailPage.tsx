import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ApiClientError,
  createTasksApi,
  formatErrorMessage,
  type RemediationTaskDto,
} from '../api/index.js';
import { useAuth } from '../auth/AuthContext.js';
import { AppShell } from '../components/AppShell.js';
import {
  ErrorAlert,
  FeedbackBanner,
  ResourceUnavailableState,
} from '../components/FeedbackBanner.js';
import {
  TaskStatusBadge,
  formatDateOnly,
  formatIsoDateTime,
} from '../components/StatusBadges.js';

export function TaskDetailPage() {
  const { taskId = '' } = useParams();
  const navigate = useNavigate();
  const { user, apiClient } = useAuth();
  const tasksApi = useMemo(() => createTasksApi(apiClient), [apiClient]);

  const [lookupId, setLookupId] = useState(taskId);
  const [task, setTask] = useState<RemediationTaskDto | null>(null);
  const [isLoading, setIsLoading] = useState(Boolean(taskId));
  const [loadError, setLoadError] = useState<ApiClientError | null>(null);

  const [notesInput, setNotesInput] = useState('');
  const [isSavingNotes, setIsSavingNotes] = useState(false);
  const [notesError, setNotesError] = useState<ApiClientError | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  useEffect(() => {
    setLookupId(taskId);
  }, [taskId]);

  const loadTask = useCallback(
    async (idToLoad: string): Promise<void> => {
      if (!idToLoad.trim()) {
        setTask(null);
        setLoadError(null);
        setIsLoading(false);
        return;
      }

      setIsLoading(true);
      setLoadError(null);
      setNotesError(null);
      try {
        const loaded = await tasksApi.get(idToLoad.trim());
        setTask(loaded);
        setNotesInput(loaded.notes ?? '');
      } catch (err) {
        setTask(null);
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
              message: formatErrorMessage(err, 'Failed to load remediation task'),
            }),
          );
        }
      } finally {
        setIsLoading(false);
      }
    },
    [tasksApi],
  );

  useEffect(() => {
    void loadTask(taskId);
  }, [loadTask, taskId]);

  const handleLookupSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    const targetId = lookupId.trim();
    if (!targetId) {
      return;
    }
    if (targetId === taskId) {
      void loadTask(targetId);
      return;
    }
    void navigate(`/tasks/${encodeURIComponent(targetId)}`);
  };

  const handleSaveNotes = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    if (!task) {
      return;
    }
    setIsSavingNotes(true);
    setNotesError(null);
    setSuccessMessage(null);
    try {
      const updated = await tasksApi.updateNotes(task.id, { notes: notesInput.trim() });
      setTask(updated);
      setNotesInput(updated.notes ?? '');
      setSuccessMessage('Remediation task notes saved.');
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.status !== 401) {
          setNotesError(err);
        }
      } else {
        setNotesError(
          new ApiClientError({
            status: 500,
            code: 'UNKNOWN_ERROR',
            kind: 'http',
            message: formatErrorMessage(err, 'Failed to update task notes'),
          }),
        );
      }
    } finally {
      setIsSavingNotes(false);
    }
  };

  if (!user) {
    return null;
  }

  return (
    <AppShell>
      <div className="sf-stack">
        <section className="sf-card sf-card-wide" aria-labelledby="tasks-heading">
          <header className="sf-topbar">
            <div>
              <span className="sf-badge sf-badge-neutral">Remediation Execution</span>
              <h1 id="tasks-heading">Remediation Task Detail</h1>
            </div>
          </header>

          <form
            className="sf-filter-bar"
            onSubmit={handleLookupSubmit}
            aria-label="Lookup remediation task by UUID"
          >
            <div className="sf-field sf-field-grow">
              <label htmlFor="task-lookup-id">Task UUID</label>
              <input
                id="task-lookup-id"
                type="text"
                className="sf-input"
                value={lookupId}
                onChange={(e) => setLookupId(e.target.value)}
                placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                required
              />
            </div>
            <div className="sf-filter-actions">
              <button type="submit" className="sf-button sf-button-primary" disabled={isLoading}>
                {isLoading ? 'Loading...' : 'Load Task'}
              </button>
            </div>
          </form>

          {!taskId ? (
            <p className="sf-muted">
              Enter a remediation task UUID to inspect its specification and update assigned
              developer progress notes.
            </p>
          ) : null}
        </section>

        {isLoading ? (
          <section className="sf-card sf-card-wide" role="status" aria-live="polite">
            Loading remediation task...
          </section>
        ) : loadError ? (
          <ResourceUnavailableState
            error={loadError}
            resourceLabel="Remediation task"
            backTo="/findings"
            backLabel="Go to Findings"
            onRetry={() => void loadTask(taskId)}
          />
        ) : task ? (
          <section className="sf-card sf-card-wide sf-stack" aria-labelledby="task-record-heading">
            <header className="sf-topbar">
              <div>
                <TaskStatusBadge status={task.status} />
                <h2 id="task-record-heading" className="sf-section-title">
                  Task {task.id}
                </h2>
              </div>
              <Link
                to={`/findings/${task.findingId}`}
                className="sf-button sf-button-secondary sf-button-sm sf-link-button"
              >
                Open Parent Finding
              </Link>
            </header>

            {successMessage ? (
              <FeedbackBanner
                kind="success"
                message={successMessage}
                onDismiss={() => setSuccessMessage(null)}
              />
            ) : null}

            <div className="sf-description-box">
              <h3>Task Instructions</h3>
              <p className="sf-preformatted-text">{task.description}</p>
            </div>

            <dl className="sf-meta-grid">
              <div className="sf-meta-item">
                <dt>Parent Finding ID</dt>
                <dd>{task.findingId}</dd>
              </div>
              <div className="sf-meta-item">
                <dt>Assigned Developer ID</dt>
                <dd>{task.assignedToId}</dd>
              </div>
              <div className="sf-meta-item">
                <dt>Assigned By (Analyst ID)</dt>
                <dd>{task.assignedById}</dd>
              </div>
              <div className="sf-meta-item">
                <dt>Due Date</dt>
                <dd>{formatDateOnly(task.dueDate)}</dd>
              </div>
              <div className="sf-meta-item">
                <dt>Updated At</dt>
                <dd>{formatIsoDateTime(task.updatedAt)}</dd>
              </div>
              <div className="sf-meta-item">
                <dt>Current Saved Notes</dt>
                <dd>{task.notes && task.notes.length > 0 ? task.notes : 'No notes yet'}</dd>
              </div>
            </dl>

            {user.globalRole === 'DEVELOPER' ? (
              <form
                className="sf-panel sf-form"
                onSubmit={(event) => void handleSaveNotes(event)}
                aria-label="Update developer task notes"
              >
                <h3>Developer: Update Remediation Notes</h3>
                {task.assignedToId !== user.id ? (
                  <p className="sf-muted">
                    Only the assigned developer may update notes on this task (enforced
                    server-side).
                  </p>
                ) : null}
                {notesError ? (
                  <ErrorAlert error={notesError} onDismiss={() => setNotesError(null)} />
                ) : null}
                <div className="sf-field">
                  <label htmlFor="task-notes-input">Progress Notes (max 5000 chars)</label>
                  <textarea
                    id="task-notes-input"
                    className="sf-textarea"
                    value={notesInput}
                    onChange={(e) => setNotesInput(e.target.value)}
                    maxLength={5000}
                    rows={4}
                    placeholder="Document fix status, branch/commit verification, or blockers..."
                  />
                </div>
                <div className="sf-actions">
                  <button
                    type="submit"
                    className="sf-button sf-button-primary"
                    disabled={isSavingNotes}
                  >
                    {isSavingNotes ? 'Saving Notes...' : 'Save Progress Notes'}
                  </button>
                </div>
              </form>
            ) : null}
          </section>
        ) : null}
      </div>
    </AppShell>
  );
}
