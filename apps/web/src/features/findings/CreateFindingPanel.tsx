import { useMemo, useState, type FormEvent } from 'react';
import {
  FindingCategorySchema,
  FindingSeveritySchema,
  type FindingCategory,
  type FindingSeverity,
} from '@secureflow/schemas';
import {
  ApiClientError,
  createFindingsApi,
  formatErrorMessage,
  type FindingDto,
  type ProjectDto,
} from '../../api/index.js';
import { useAuth } from '../../auth/AuthContext.js';
import { ErrorAlert } from '../../components/FeedbackBanner.js';

export interface CreateFindingPanelProps {
  readonly projects: readonly ProjectDto[];
  readonly defaultProjectId?: string | undefined;
  readonly onCreated: (finding: FindingDto) => void;
  readonly onCancel: () => void;
}

export function parseCvssScoreInput(raw: string): number | null | undefined {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  const numeric = Number(trimmed);
  if (Number.isNaN(numeric)) {
    return NaN;
  }
  return numeric;
}

export function CreateFindingPanel({
  projects,
  defaultProjectId = '',
  onCreated,
  onCancel,
}: CreateFindingPanelProps) {
  const { apiClient } = useAuth();
  const findingsApi = useMemo(() => createFindingsApi(apiClient), [apiClient]);

  const activeProjects = projects.filter((project) => project.isActive);
  const initialProjectId =
    defaultProjectId && activeProjects.some((p) => p.id === defaultProjectId)
      ? defaultProjectId
      : (activeProjects[0]?.id ?? defaultProjectId);

  const [projectId, setProjectId] = useState(initialProjectId);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState<FindingSeverity>('HIGH');
  const [category, setCategory] = useState<FindingCategory>('INJECTION');
  const [cvssInput, setCvssInput] = useState('');
  const [dueDate, setDueDate] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<ApiClientError | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    setIsSubmitting(true);
    setSubmitError(null);

    try {
      const parsedCvss = parseCvssScoreInput(cvssInput);
      const created = await findingsApi.create({
        projectId: projectId.trim(),
        title: title.trim(),
        description: description.trim(),
        severity,
        category,
        ...(parsedCvss !== undefined ? { cvssScore: parsedCvss } : {}),
        ...(dueDate.trim() ? { dueDate: dueDate.trim() } : {}),
      });
      onCreated(created);
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.status !== 401) {
          setSubmitError(err);
        }
      } else {
        setSubmitError(
          new ApiClientError({
            status: 500,
            code: 'UNKNOWN_ERROR',
            kind: 'http',
            message: formatErrorMessage(err, 'Failed to create finding'),
          }),
        );
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <form
      className="sf-panel sf-form"
      onSubmit={(event) => void handleSubmit(event)}
      aria-label="Create security finding"
    >
      <h2 className="sf-section-title">Analyst: Create New Finding</h2>

      {submitError ? (
        <ErrorAlert error={submitError} onDismiss={() => setSubmitError(null)} />
      ) : null}

      <div className="sf-form-grid">
        <div className="sf-field">
          <label htmlFor="create-finding-project">Project *</label>
          {activeProjects.length > 0 ? (
            <select
              id="create-finding-project"
              className="sf-select"
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
              required
            >
              <option value="">Select project...</option>
              {activeProjects.map((project) => (
                <option key={project.id} value={project.id}>
                  {project.name} ({project.slug})
                </option>
              ))}
            </select>
          ) : (
            <input
              id="create-finding-project"
              type="text"
              className="sf-input"
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
              placeholder="Project UUID"
              required
            />
          )}
        </div>

        <div className="sf-field">
          <label htmlFor="create-finding-title">Title *</label>
          <input
            id="create-finding-title"
            type="text"
            className="sf-input"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            maxLength={500}
            required
            placeholder="Concise vulnerability summary"
          />
        </div>
      </div>

      <div className="sf-field">
        <label htmlFor="create-finding-description">Description *</label>
        <textarea
          id="create-finding-description"
          className="sf-textarea"
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={10000}
          rows={4}
          required
          placeholder="Affected endpoint, root cause, reproduction evidence, and impact..."
        />
      </div>

      <div className="sf-form-grid">
        <div className="sf-field">
          <label htmlFor="create-finding-severity">Severity *</label>
          <select
            id="create-finding-severity"
            className="sf-select"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as FindingSeverity)}
          >
            {FindingSeveritySchema.options.map((opt) => (
              <option key={opt} value={opt}>
                {opt}
              </option>
            ))}
          </select>
        </div>

        <div className="sf-field">
          <label htmlFor="create-finding-category">Category *</label>
          <select
            id="create-finding-category"
            className="sf-select"
            value={category}
            onChange={(e) => setCategory(e.target.value as FindingCategory)}
          >
            {FindingCategorySchema.options.map((opt) => (
              <option key={opt} value={opt}>
                {opt}
              </option>
            ))}
          </select>
        </div>

        <div className="sf-field">
          <label htmlFor="create-finding-cvss">CVSS v3.1 Score (0.0 – 10.0)</label>
          <input
            id="create-finding-cvss"
            type="number"
            step="0.1"
            min="0"
            max="10"
            className="sf-input"
            value={cvssInput}
            onChange={(e) => setCvssInput(e.target.value)}
            placeholder="e.g. 7.5"
          />
        </div>

        <div className="sf-field">
          <label htmlFor="create-finding-due">Due Date (YYYY-MM-DD)</label>
          <input
            id="create-finding-due"
            type="date"
            className="sf-input"
            value={dueDate}
            onChange={(e) => setDueDate(e.target.value)}
          />
        </div>
      </div>

      <div className="sf-actions">
        <button type="submit" className="sf-button sf-button-primary" disabled={isSubmitting}>
          {isSubmitting ? 'Creating...' : 'Submit Finding'}
        </button>
        <button
          type="button"
          className="sf-button sf-button-secondary"
          onClick={onCancel}
          disabled={isSubmitting}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}
