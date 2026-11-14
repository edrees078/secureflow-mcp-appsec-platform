import { Fragment, useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AuditEventCategorySchema, type AuditEventCategory } from '@secureflow/schemas';
import {
  ApiClientError,
  createAuditApi,
  formatErrorMessage,
  type AuditEventDto,
} from '../api/index.js';
import type { PaginationMeta } from '../api/client.js';
import { useAuth } from '../auth/AuthContext.js';
import { AppShell } from '../components/AppShell.js';
import { ErrorAlert } from '../components/FeedbackBanner.js';
import { PaginationControls } from '../components/PaginationControls.js';
import { CategoryBadge, formatIsoDateTime } from '../components/StatusBadges.js';

const DEFAULT_PAGINATION: PaginationMeta = {
  total: 0,
  page: 1,
  limit: 25,
  totalPages: 1,
};

function toIsoDateTimeOrUndefined(localValue: string): string | undefined {
  const trimmed = localValue.trim();
  if (!trimmed) {
    return undefined;
  }
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    return trimmed;
  }
  return parsed.toISOString();
}

export function AuditEventsPage() {
  const { apiClient } = useAuth();
  const [searchParams] = useSearchParams();
  const auditApi = useMemo(() => createAuditApi(apiClient), [apiClient]);

  const initialResourceId = searchParams.get('resourceId') ?? '';

  const [events, setEvents] = useState<readonly AuditEventDto[]>([]);
  const [pagination, setPagination] = useState<PaginationMeta>(DEFAULT_PAGINATION);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<ApiClientError | null>(null);
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);

  const [categoryInput, setCategoryInput] = useState<AuditEventCategory | ''>('');
  const [eventTypeInput, setEventTypeInput] = useState('');
  const [resourceTypeInput, setResourceTypeInput] = useState('');
  const [resourceIdInput, setResourceIdInput] = useState(initialResourceId);
  const [actorIdInput, setActorIdInput] = useState('');
  const [fromLocalInput, setFromLocalInput] = useState('');
  const [toLocalInput, setToLocalInput] = useState('');

  const [appliedFilter, setAppliedFilter] = useState({
    eventCategory: '' as AuditEventCategory | '',
    eventType: '',
    resourceType: '',
    resourceId: initialResourceId,
    actorId: '',
    fromLocal: '',
    toLocal: '',
  });
  const [page, setPage] = useState(1);

  const loadEvents = useCallback(async (): Promise<void> => {
    setIsLoading(true);
    setLoadError(null);
    try {
      const fromTimestamp = toIsoDateTimeOrUndefined(appliedFilter.fromLocal);
      const toTimestamp = toIsoDateTimeOrUndefined(appliedFilter.toLocal);

      const result = await auditApi.list({
        page,
        limit: 25,
        ...(appliedFilter.eventCategory ? { eventCategory: appliedFilter.eventCategory } : {}),
        ...(appliedFilter.eventType ? { eventType: appliedFilter.eventType } : {}),
        ...(appliedFilter.resourceType ? { resourceType: appliedFilter.resourceType } : {}),
        ...(appliedFilter.resourceId ? { resourceId: appliedFilter.resourceId } : {}),
        ...(appliedFilter.actorId ? { actorId: appliedFilter.actorId } : {}),
        ...(fromTimestamp ? { fromTimestamp } : {}),
        ...(toTimestamp ? { toTimestamp } : {}),
      });
      setEvents(result.items);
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
            message: formatErrorMessage(err, 'Failed to query audit events'),
          }),
        );
      }
    } finally {
      setIsLoading(false);
    }
  }, [appliedFilter, auditApi, page]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  const handleApplyFilters = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setPage(1);
    setAppliedFilter({
      eventCategory: categoryInput,
      eventType: eventTypeInput.trim(),
      resourceType: resourceTypeInput.trim(),
      resourceId: resourceIdInput.trim(),
      actorId: actorIdInput.trim(),
      fromLocal: fromLocalInput,
      toLocal: toLocalInput,
    });
  };

  const handleResetFilters = (): void => {
    setCategoryInput('');
    setEventTypeInput('');
    setResourceTypeInput('');
    setResourceIdInput('');
    setActorIdInput('');
    setFromLocalInput('');
    setToLocalInput('');
    setPage(1);
    setAppliedFilter({
      eventCategory: '',
      eventType: '',
      resourceType: '',
      resourceId: '',
      actorId: '',
      fromLocal: '',
      toLocal: '',
    });
  };

  return (
    <AppShell>
      <div className="sf-stack">
        <section className="sf-card sf-card-wide" aria-labelledby="audit-heading">
          <header className="sf-topbar">
            <div>
              <span className="sf-badge sf-badge-danger">Admin Read-Only Ledger</span>
              <h1 id="audit-heading">Audit Events</h1>
            </div>
          </header>

          <form
            className="sf-panel sf-stack"
            onSubmit={handleApplyFilters}
            aria-label="Filter audit events"
          >
            <div className="sf-form-grid">
              <div className="sf-field">
                <label htmlFor="audit-category">Category</label>
                <select
                  id="audit-category"
                  className="sf-select"
                  value={categoryInput}
                  onChange={(e) => setCategoryInput(e.target.value as AuditEventCategory | '')}
                >
                  <option value="">All categories</option>
                  {AuditEventCategorySchema.options.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
              </div>

              <div className="sf-field">
                <label htmlFor="audit-event-type">Event Type</label>
                <input
                  id="audit-event-type"
                  type="text"
                  className="sf-input"
                  value={eventTypeInput}
                  onChange={(e) => setEventTypeInput(e.target.value)}
                  maxLength={100}
                  placeholder="e.g. finding.created"
                />
              </div>

              <div className="sf-field">
                <label htmlFor="audit-resource-type">Resource Type</label>
                <input
                  id="audit-resource-type"
                  type="text"
                  className="sf-input"
                  value={resourceTypeInput}
                  onChange={(e) => setResourceTypeInput(e.target.value)}
                  maxLength={100}
                  placeholder="e.g. finding, project"
                />
              </div>

              <div className="sf-field">
                <label htmlFor="audit-resource-id">Resource UUID</label>
                <input
                  id="audit-resource-id"
                  type="text"
                  className="sf-input"
                  value={resourceIdInput}
                  onChange={(e) => setResourceIdInput(e.target.value)}
                  placeholder="Optional UUID"
                />
              </div>

              <div className="sf-field">
                <label htmlFor="audit-actor-id">Actor UUID</label>
                <input
                  id="audit-actor-id"
                  type="text"
                  className="sf-input"
                  value={actorIdInput}
                  onChange={(e) => setActorIdInput(e.target.value)}
                  placeholder="Optional actor UUID"
                />
              </div>

              <div className="sf-field">
                <label htmlFor="audit-from">From Timestamp</label>
                <input
                  id="audit-from"
                  type="datetime-local"
                  className="sf-input"
                  value={fromLocalInput}
                  onChange={(e) => setFromLocalInput(e.target.value)}
                />
              </div>

              <div className="sf-field">
                <label htmlFor="audit-to">To Timestamp</label>
                <input
                  id="audit-to"
                  type="datetime-local"
                  className="sf-input"
                  value={toLocalInput}
                  onChange={(e) => setToLocalInput(e.target.value)}
                />
              </div>
            </div>

            <div className="sf-filter-footer">
              <span className="sf-muted">
                Sensitive keys in state snapshots are redacted server-side before delivery.
              </span>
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
              Loading audit events...
            </div>
          ) : events.length === 0 ? (
            <div className="sf-empty-state">
              <p className="sf-body">No audit events matched the selected filters.</p>
            </div>
          ) : (
            <>
              <div className="sf-table-wrap">
                <table className="sf-table">
                  <thead>
                    <tr>
                      <th scope="col">Timestamp</th>
                      <th scope="col">Category</th>
                      <th scope="col">Event Type</th>
                      <th scope="col">Actor ID</th>
                      <th scope="col">Resource</th>
                      <th scope="col">State Diff</th>
                    </tr>
                  </thead>
                  <tbody>
                    {events.map((evt) => {
                      const isExpanded = expandedEventId === evt.id;
                      const resourceLink =
                        evt.resourceId && evt.resourceType === 'finding'
                          ? `/findings/${evt.resourceId}`
                          : evt.resourceId && evt.resourceType === 'project'
                            ? `/projects/${evt.resourceId}`
                            : evt.resourceId && evt.resourceType === 'remediation_task'
                              ? `/tasks/${evt.resourceId}`
                              : null;

                      return (
                        <Fragment key={evt.id}>
                          <tr>
                            <td>{formatIsoDateTime(evt.createdAt)}</td>
                            <td>
                              <CategoryBadge category={evt.eventCategory} />
                            </td>
                            <td className="sf-mono">{evt.eventType}</td>
                            <td className="sf-mono">{evt.actorId ?? 'system'}</td>
                            <td className="sf-mono">
                              {evt.resourceType ?? '—'}{' '}
                              {resourceLink ? (
                                <Link to={resourceLink} className="sf-table-link">
                                  {evt.resourceId}
                                </Link>
                              ) : (
                                (evt.resourceId ?? '')
                              )}
                            </td>
                            <td>
                              <button
                                type="button"
                                className="sf-button sf-button-secondary sf-button-sm"
                                aria-expanded={isExpanded}
                                onClick={() =>
                                  setExpandedEventId(isExpanded ? null : evt.id)
                                }
                              >
                                {isExpanded ? 'Hide Diff' : 'Inspect Diff'}
                              </button>
                            </td>
                          </tr>
                          {isExpanded ? (
                            <tr>
                              <td colSpan={6} className="sf-diff-cell">
                                <div className="sf-diff-grid">
                                  <div>
                                    <strong>Before State</strong>
                                    <pre className="sf-code-block">
                                      {JSON.stringify(evt.beforeState, null, 2)}
                                    </pre>
                                  </div>
                                  <div>
                                    <strong>After State</strong>
                                    <pre className="sf-code-block">
                                      {JSON.stringify(evt.afterState, null, 2)}
                                    </pre>
                                  </div>
                                </div>
                              </td>
                            </tr>
                          ) : null}
                        </Fragment>
                      );
                    })}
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
