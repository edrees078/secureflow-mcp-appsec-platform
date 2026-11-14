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
  type AuthenticatedRole,
  type FindingDto,
  type ProjectMemberDto,
} from '../../api/index.js';
import { useAuth } from '../../auth/AuthContext.js';
import { ConfirmDialog } from '../../components/ConfirmDialog.js';
import { ErrorAlert } from '../../components/FeedbackBanner.js';
import { formatDateOnly } from '../../components/StatusBadges.js';
import { parseCvssScoreInput } from './CreateFindingPanel.js';

export interface FindingActionsPanelProps {
  readonly finding: FindingDto;
  readonly role: AuthenticatedRole;
  readonly actorId: string;
  readonly members: readonly ProjectMemberDto[];
  readonly onUpdated: (nextFinding: FindingDto, message: string) => void;
  readonly onReloadLatest: () => Promise<void>;
}

type PendingDialogKind = 'soft_delete' | 'force_close' | 'force_reopen' | null;

export function FindingActionsPanel({
  finding,
  role,
  actorId,
  members,
  onUpdated,
  onReloadLatest,
}: FindingActionsPanelProps) {
  const { apiClient } = useAuth();
  const findingsApi = useMemo(() => createFindingsApi(apiClient), [apiClient]);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [actionError, setActionError] = useState<ApiClientError | null>(null);

  // Analyst edit metadata state
  const [showEditMeta, setShowEditMeta] = useState(false);
  const [metaTitle, setMetaTitle] = useState(finding.title);
  const [metaDescription, setMetaDescription] = useState(finding.description);
  const [metaSeverity, setMetaSeverity] = useState<FindingSeverity>(finding.severity);
  const [metaCategory, setMetaCategory] = useState<FindingCategory>(finding.category);
  const [metaCvss, setMetaCvss] = useState(
    finding.cvssScore !== null ? String(finding.cvssScore) : '',
  );
  const [metaDueDate, setMetaDueDate] = useState(
    finding.dueDate ? formatDateOnly(finding.dueDate) : '',
  );

  // Analyst triage state
  const [triageSeverity, setTriageSeverity] = useState<FindingSeverity>(finding.severity);
  const [triageCategory, setTriageCategory] = useState<FindingCategory>(finding.category);
  const [triageCvss, setTriageCvss] = useState(
    finding.cvssScore !== null ? String(finding.cvssScore) : '',
  );
  const [triageDueDate, setTriageDueDate] = useState(
    finding.dueDate ? formatDateOnly(finding.dueDate) : '',
  );

  // Analyst assign state
  const developerMembers = members.filter((m) => m.role === 'DEVELOPER');
  const [assignDeveloperId, setAssignDeveloperId] = useState(
    developerMembers[0]?.userId ?? '',
  );
  const [assignTaskDesc, setAssignTaskDesc] = useState('');
  const [assignDueDate, setAssignDueDate] = useState('');

  // Developer submit remediation state
  const [submitNotes, setSubmitNotes] = useState('');

  // Analyst verify / close state
  const [verifyOutcome, setVerifyOutcome] = useState<'VERIFIED' | 'REOPENED'>('VERIFIED');
  const [verifyNotes, setVerifyNotes] = useState('');
  const [closeNotes, setCloseNotes] = useState('');

  // Admin exceptional actions state
  const [adminJustification, setAdminJustification] = useState('');
  const [pendingDialog, setPendingDialog] = useState<PendingDialogKind>(null);

  const runMutation = async (
    actionName: string,
    operation: () => Promise<FindingDto>,
    successMessage: string,
  ): Promise<boolean> => {
    setBusyAction(actionName);
    setActionError(null);
    try {
      const next = await operation();
      onUpdated(next, successMessage);
      return true;
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.status !== 401) {
          setActionError(err);
        }
      } else {
        setActionError(
          new ApiClientError({
            status: 500,
            code: 'UNKNOWN_ERROR',
            kind: 'http',
            message: formatErrorMessage(err, 'Workflow action failed'),
          }),
        );
      }
      return false;
    } finally {
      setBusyAction(null);
    }
  };

  if (finding.isDeleted) {
    return (
      <section className="sf-card sf-card-wide" aria-label="Workflow actions">
        <h2 className="sf-section-title">Workflow Actions</h2>
        <p className="sf-muted">
          This finding is soft-deleted. Lifecycle transitions and edits are locked.
        </p>
      </section>
    );
  }

  const handleEditMetadata = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    const parsedCvss = metaCvss.trim() === '' ? null : parseCvssScoreInput(metaCvss);
    const updated = await runMutation(
      'metadata',
      () =>
        findingsApi.updateMetadata(finding.id, {
          expectedVersion: finding.version,
          title: metaTitle.trim(),
          description: metaDescription.trim(),
          severity: metaSeverity,
          category: metaCategory,
          cvssScore: parsedCvss,
          dueDate: metaDueDate.trim() ? metaDueDate.trim() : null,
        }),
      'Finding metadata updated cleanly.',
    );
    if (updated) {
      setShowEditMeta(false);
    }
  };

  const handleTriage = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    const parsedCvss = triageCvss.trim() === '' ? null : parseCvssScoreInput(triageCvss);
    await runMutation(
      'triage',
      () =>
        findingsApi.triage(finding.id, {
          expectedVersion: finding.version,
          severity: triageSeverity,
          category: triageCategory,
          cvssScore: parsedCvss,
          dueDate: triageDueDate.trim() ? triageDueDate.trim() : null,
        }),
      'Finding triaged (OPEN -> TRIAGED).',
    );
  };

  const handleAssign = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    await runMutation(
      'assign',
      () =>
        findingsApi.assign(finding.id, {
          expectedVersion: finding.version,
          assignedToId: assignDeveloperId.trim(),
          taskDescription: assignTaskDesc.trim(),
          ...(assignDueDate.trim() ? { dueDate: assignDueDate.trim() } : {}),
        }),
      'Finding assigned and remediation initiated (IN_PROGRESS).',
    );
  };

  const handleSubmitRemediation = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    await runMutation(
      'submit',
      () =>
        findingsApi.submitRemediation(finding.id, {
          expectedVersion: finding.version,
          notes: submitNotes.trim() ? submitNotes.trim() : null,
        }),
      'Remediation submitted for analyst verification (READY_FOR_REVIEW).',
    );
  };

  const handleVerify = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    await runMutation(
      'verify',
      () =>
        findingsApi.verify(finding.id, {
          expectedVersion: finding.version,
          outcome: verifyOutcome,
          notes: verifyNotes.trim() ? verifyNotes.trim() : null,
        }),
      verifyOutcome === 'VERIFIED'
        ? 'Finding remediation verified (VERIFIED).'
        : 'Finding verification rejected and reopened (REOPENED).',
    );
  };

  const handleClose = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    await runMutation(
      'close',
      () =>
        findingsApi.close(finding.id, {
          expectedVersion: finding.version,
          notes: closeNotes.trim() ? closeNotes.trim() : null,
        }),
      'Finding closed (CLOSED).',
    );
  };

  const handleDialogConfirm = async (): Promise<void> => {
    const kind = pendingDialog;
    if (!kind) {
      return;
    }

    let ok = false;
    if (kind === 'soft_delete') {
      ok = await runMutation(
        'soft_delete',
        () => findingsApi.softDelete(finding.id, { expectedVersion: finding.version }),
        'Finding soft-deleted.',
      );
    } else if (kind === 'force_close') {
      ok = await runMutation(
        'force_close',
        () =>
          findingsApi.forceClose(finding.id, {
            expectedVersion: finding.version,
            justification: adminJustification.trim(),
          }),
        'Finding force-closed under exceptional Admin override (OPEN -> CLOSED).',
      );
    } else if (kind === 'force_reopen') {
      ok = await runMutation(
        'force_reopen',
        () =>
          findingsApi.forceReopen(finding.id, {
            expectedVersion: finding.version,
            justification: adminJustification.trim(),
          }),
        'Finding force-reopened under exceptional Admin override (CLOSED -> REOPENED).',
      );
    }
    if (ok || kind !== 'soft_delete') {
      setPendingDialog(null);
    }
  };

  return (
    <section className="sf-card sf-card-wide sf-stack" aria-labelledby="workflow-actions-heading">
      <header className="sf-topbar">
        <div>
          <h2 id="workflow-actions-heading" className="sf-section-title">
            Workflow &amp; Lifecycle Actions
          </h2>
          <p className="sf-muted">
            Expected OCC Version: <span className="sf-mono">v{finding.version}</span>
          </p>
        </div>

        {role === 'ANALYST' ? (
          <div className="sf-actions sf-actions-compact">
            <button
              type="button"
              className="sf-button sf-button-secondary sf-button-sm"
              onClick={() => {
                setMetaTitle(finding.title);
                setMetaDescription(finding.description);
                setMetaSeverity(finding.severity);
                setMetaCategory(finding.category);
                setMetaCvss(finding.cvssScore !== null ? String(finding.cvssScore) : '');
                setMetaDueDate(finding.dueDate ? formatDateOnly(finding.dueDate) : '');
                setShowEditMeta((prev) => !prev);
              }}
            >
              {showEditMeta ? 'Close Metadata Editor' : 'Edit Metadata'}
            </button>
            <button
              type="button"
              className="sf-button sf-button-danger sf-button-sm"
              onClick={() => setPendingDialog('soft_delete')}
              disabled={busyAction !== null}
            >
              Soft Delete Finding
            </button>
          </div>
        ) : null}
      </header>

      {actionError ? (
        <ErrorAlert
          error={actionError}
          onReloadLatest={() => void onReloadLatest()}
          onDismiss={() => setActionError(null)}
        />
      ) : null}

      {role === 'ANALYST' && showEditMeta ? (
        <form
          className="sf-panel sf-form"
          onSubmit={(event) => void handleEditMetadata(event)}
          aria-label="Update finding metadata"
        >
          <h3>Analyst: Update Finding Metadata</h3>
          <div className="sf-field">
            <label htmlFor="meta-title">Title *</label>
            <input
              id="meta-title"
              type="text"
              className="sf-input"
              value={metaTitle}
              onChange={(e) => setMetaTitle(e.target.value)}
              maxLength={500}
              required
            />
          </div>
          <div className="sf-field">
            <label htmlFor="meta-description">Description *</label>
            <textarea
              id="meta-description"
              className="sf-textarea"
              value={metaDescription}
              onChange={(e) => setMetaDescription(e.target.value)}
              maxLength={10000}
              rows={3}
              required
            />
          </div>
          <div className="sf-form-grid">
            <div className="sf-field">
              <label htmlFor="meta-severity">Severity</label>
              <select
                id="meta-severity"
                className="sf-select"
                value={metaSeverity}
                onChange={(e) => setMetaSeverity(e.target.value as FindingSeverity)}
              >
                {FindingSeveritySchema.options.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt}
                  </option>
                ))}
              </select>
            </div>
            <div className="sf-field">
              <label htmlFor="meta-category">Category</label>
              <select
                id="meta-category"
                className="sf-select"
                value={metaCategory}
                onChange={(e) => setMetaCategory(e.target.value as FindingCategory)}
              >
                {FindingCategorySchema.options.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt}
                  </option>
                ))}
              </select>
            </div>
            <div className="sf-field">
              <label htmlFor="meta-cvss">CVSS Score</label>
              <input
                id="meta-cvss"
                type="number"
                step="0.1"
                min="0"
                max="10"
                className="sf-input"
                value={metaCvss}
                onChange={(e) => setMetaCvss(e.target.value)}
              />
            </div>
            <div className="sf-field">
              <label htmlFor="meta-due">Due Date</label>
              <input
                id="meta-due"
                type="date"
                className="sf-input"
                value={metaDueDate}
                onChange={(e) => setMetaDueDate(e.target.value)}
              />
            </div>
          </div>
          <div className="sf-actions">
            <button
              type="submit"
              className="sf-button sf-button-primary"
              disabled={busyAction !== null}
            >
              {busyAction === 'metadata' ? 'Saving...' : 'Save Metadata Changes'}
            </button>
          </div>
        </form>
      ) : null}

      {role === 'ANALYST' && finding.status === 'OPEN' ? (
        <form
          className="sf-panel sf-form"
          onSubmit={(event) => void handleTriage(event)}
          aria-label="Triage finding"
        >
          <h3>Triage Finding (OPEN -&gt; TRIAGED)</h3>
          <div className="sf-form-grid">
            <div className="sf-field">
              <label htmlFor="triage-severity">Confirmed Severity</label>
              <select
                id="triage-severity"
                className="sf-select"
                value={triageSeverity}
                onChange={(e) => setTriageSeverity(e.target.value as FindingSeverity)}
              >
                {FindingSeveritySchema.options.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt}
                  </option>
                ))}
              </select>
            </div>
            <div className="sf-field">
              <label htmlFor="triage-category">Confirmed Category</label>
              <select
                id="triage-category"
                className="sf-select"
                value={triageCategory}
                onChange={(e) => setTriageCategory(e.target.value as FindingCategory)}
              >
                {FindingCategorySchema.options.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt}
                  </option>
                ))}
              </select>
            </div>
            <div className="sf-field">
              <label htmlFor="triage-cvss">CVSS Score</label>
              <input
                id="triage-cvss"
                type="number"
                step="0.1"
                min="0"
                max="10"
                className="sf-input"
                value={triageCvss}
                onChange={(e) => setTriageCvss(e.target.value)}
              />
            </div>
            <div className="sf-field">
              <label htmlFor="triage-due">Due Date</label>
              <input
                id="triage-due"
                type="date"
                className="sf-input"
                value={triageDueDate}
                onChange={(e) => setTriageDueDate(e.target.value)}
              />
            </div>
          </div>
          <div className="sf-actions">
            <button
              type="submit"
              className="sf-button sf-button-primary"
              disabled={busyAction !== null}
            >
              {busyAction === 'triage' ? 'Triaging...' : 'Mark as TRIAGED'}
            </button>
          </div>
        </form>
      ) : null}

      {role === 'ANALYST' && (finding.status === 'TRIAGED' || finding.status === 'REOPENED') ? (
        <form
          className="sf-panel sf-form"
          onSubmit={(event) => void handleAssign(event)}
          aria-label="Assign finding to developer"
        >
          <h3>Assign Developer &amp; Create Remediation Task ({finding.status} -&gt; IN_PROGRESS)</h3>
          <div className="sf-form-grid">
            <div className="sf-field">
              <label htmlFor="assign-developer-id">Developer *</label>
              {developerMembers.length > 0 ? (
                <select
                  id="assign-developer-id"
                  className="sf-select"
                  value={assignDeveloperId}
                  onChange={(e) => setAssignDeveloperId(e.target.value)}
                  required
                >
                  <option value="">Select project developer...</option>
                  {developerMembers.map((member) => (
                    <option key={member.id} value={member.userId}>
                      {member.userId} (DEVELOPER)
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  id="assign-developer-id"
                  type="text"
                  className="sf-input"
                  value={assignDeveloperId}
                  onChange={(e) => setAssignDeveloperId(e.target.value)}
                  placeholder="Developer UUID"
                  required
                />
              )}
            </div>
            <div className="sf-field">
              <label htmlFor="assign-due-date">Task Due Date</label>
              <input
                id="assign-due-date"
                type="date"
                className="sf-input"
                value={assignDueDate}
                onChange={(e) => setAssignDueDate(e.target.value)}
              />
            </div>
          </div>
          <div className="sf-field">
            <label htmlFor="assign-task-desc">Remediation Task Instructions *</label>
            <textarea
              id="assign-task-desc"
              className="sf-textarea"
              value={assignTaskDesc}
              onChange={(e) => setAssignTaskDesc(e.target.value)}
              maxLength={5000}
              rows={3}
              required
              placeholder="Specify exact fix requirements and verification criteria..."
            />
          </div>
          <div className="sf-actions">
            <button
              type="submit"
              className="sf-button sf-button-primary"
              disabled={busyAction !== null}
            >
              {busyAction === 'assign' ? 'Assigning...' : 'Assign Finding'}
            </button>
          </div>
        </form>
      ) : null}

      {role === 'DEVELOPER' && finding.status === 'IN_PROGRESS' ? (
        <form
          className="sf-panel sf-form"
          onSubmit={(event) => void handleSubmitRemediation(event)}
          aria-label="Submit remediation"
        >
          <h3>Submit Remediation (IN_PROGRESS -&gt; READY_FOR_REVIEW)</h3>
          {finding.assignedToId !== actorId ? (
            <p className="sf-muted">
              Note: Remediation submission is restricted server-side to the assigned developer.
            </p>
          ) : null}
          <div className="sf-field">
            <label htmlFor="submit-remediation-notes">Remediation Summary Notes</label>
            <textarea
              id="submit-remediation-notes"
              className="sf-textarea"
              value={submitNotes}
              onChange={(e) => setSubmitNotes(e.target.value)}
              maxLength={5000}
              rows={3}
              placeholder="Describe the implemented patch, PR/commit reference, or validation tests..."
            />
          </div>
          <div className="sf-actions">
            <button
              type="submit"
              className="sf-button sf-button-primary"
              disabled={busyAction !== null}
            >
              {busyAction === 'submit' ? 'Submitting...' : 'Submit Remediation'}
            </button>
          </div>
        </form>
      ) : null}

      {role === 'ANALYST' && finding.status === 'READY_FOR_REVIEW' ? (
        <form
          className="sf-panel sf-form"
          onSubmit={(event) => void handleVerify(event)}
          aria-label="Verify finding remediation"
        >
          <h3>Verify Remediation (READY_FOR_REVIEW -&gt; VERIFIED / REOPENED)</h3>
          <div className="sf-field">
            <label htmlFor="verify-outcome">Verification Decision *</label>
            <select
              id="verify-outcome"
              className="sf-select"
              value={verifyOutcome}
              onChange={(e) => setVerifyOutcome(e.target.value as 'VERIFIED' | 'REOPENED')}
            >
              <option value="VERIFIED">VERIFIED (Approve fix)</option>
              <option value="REOPENED">REOPENED (Reject &amp; reopen)</option>
            </select>
          </div>
          <div className="sf-field">
            <label htmlFor="verify-notes">Verification Notes</label>
            <textarea
              id="verify-notes"
              className="sf-textarea"
              value={verifyNotes}
              onChange={(e) => setVerifyNotes(e.target.value)}
              maxLength={5000}
              rows={3}
              placeholder="Retest details or reason for reopening..."
            />
          </div>
          <div className="sf-actions">
            <button
              type="submit"
              className="sf-button sf-button-primary"
              disabled={busyAction !== null}
            >
              {busyAction === 'verify' ? 'Recording...' : 'Submit Verification'}
            </button>
          </div>
        </form>
      ) : null}

      {role === 'ANALYST' && finding.status === 'VERIFIED' ? (
        <form
          className="sf-panel sf-form"
          onSubmit={(event) => void handleClose(event)}
          aria-label="Close finding"
        >
          <h3>Close Verified Finding (VERIFIED -&gt; CLOSED)</h3>
          <div className="sf-field">
            <label htmlFor="close-notes">Closure Notes</label>
            <textarea
              id="close-notes"
              className="sf-textarea"
              value={closeNotes}
              onChange={(e) => setCloseNotes(e.target.value)}
              maxLength={5000}
              rows={2}
              placeholder="Optional final closure remarks..."
            />
          </div>
          <div className="sf-actions">
            <button
              type="submit"
              className="sf-button sf-button-primary"
              disabled={busyAction !== null}
            >
              {busyAction === 'close' ? 'Closing...' : 'Close Finding'}
            </button>
          </div>
        </form>
      ) : null}

      {role === 'ADMIN' ? (
        <div className="sf-panel sf-stack">
          <p className="sf-muted">
            <strong>F-13 Separation of Duties:</strong> Global Admins cannot author, triage,
            assign, verify, edit metadata, or soft-delete operational findings. Only audited
            exceptional overrides are permitted below.
          </p>

          {finding.status === 'OPEN' ? (
            <form
              className="sf-form"
              onSubmit={(event) => {
                event.preventDefault();
                if (!adminJustification.trim()) {
                  setActionError(
                    new ApiClientError({
                      status: 400,
                      code: 'VALIDATION_ERROR',
                      kind: 'http',
                      message: 'Business justification is required for exceptional force-close',
                    }),
                  );
                  return;
                }
                setActionError(null);
                setPendingDialog('force_close');
              }}
              aria-label="Exceptional admin force-close"
            >
              <h3>Admin: Exceptional Force-Close (OPEN -&gt; CLOSED)</h3>
              <div className="sf-field">
                <label htmlFor="admin-justification">Mandatory Justification *</label>
                <textarea
                  id="admin-justification"
                  className="sf-textarea"
                  value={adminJustification}
                  onChange={(e) => setAdminJustification(e.target.value)}
                  maxLength={5000}
                  rows={2}
                  required
                  placeholder="Document business justification for bypassing remediation lifecycle..."
                />
              </div>
              <div className="sf-actions">
                <button
                  type="submit"
                  className="sf-button sf-button-danger"
                  disabled={busyAction !== null}
                >
                  Force Close Finding
                </button>
              </div>
            </form>
          ) : null}

          {finding.status === 'CLOSED' ? (
            <form
              className="sf-form"
              onSubmit={(event) => {
                event.preventDefault();
                if (!adminJustification.trim()) {
                  setActionError(
                    new ApiClientError({
                      status: 400,
                      code: 'VALIDATION_ERROR',
                      kind: 'http',
                      message: 'Business justification is required for exceptional force-reopen',
                    }),
                  );
                  return;
                }
                setActionError(null);
                setPendingDialog('force_reopen');
              }}
              aria-label="Exceptional admin force-reopen"
            >
              <h3>Admin: Exceptional Force-Reopen (CLOSED -&gt; REOPENED)</h3>
              <div className="sf-field">
                <label htmlFor="admin-justification">Mandatory Justification *</label>
                <textarea
                  id="admin-justification"
                  className="sf-textarea"
                  value={adminJustification}
                  onChange={(e) => setAdminJustification(e.target.value)}
                  maxLength={5000}
                  rows={2}
                  required
                  placeholder="Document audit finding or regression reason requiring reopen..."
                />
              </div>
              <div className="sf-actions">
                <button
                  type="submit"
                  className="sf-button sf-button-danger"
                  disabled={busyAction !== null}
                >
                  Force Reopen Finding
                </button>
              </div>
            </form>
          ) : null}
        </div>
      ) : null}

      <ConfirmDialog
        isOpen={pendingDialog !== null}
        title={
          pendingDialog === 'soft_delete'
            ? 'Soft-delete this finding?'
            : pendingDialog === 'force_close'
              ? 'Confirm exceptional Admin force-close?'
              : 'Confirm exceptional Admin force-reopen?'
        }
        description={
          pendingDialog === 'soft_delete'
            ? `Finding "${finding.title}" (v${finding.version}) will be marked deleted and excluded from standard queries.`
            : `This exceptional Admin action on "${finding.title}" (v${finding.version}) will be permanently recorded in the audit ledger with justification: "${adminJustification.trim()}".`
        }
        confirmLabel={
          pendingDialog === 'soft_delete'
            ? 'Confirm Soft Delete'
            : pendingDialog === 'force_close'
              ? 'Confirm Force Close'
              : 'Confirm Force Reopen'
        }
        isBusy={busyAction !== null}
        onConfirm={() => void handleDialogConfirm()}
        onCancel={() => setPendingDialog(null)}
      />
    </section>
  );
}
