import { Link } from 'react-router-dom';
import { ApiClientError } from '../api/client.js';

export interface FeedbackBannerProps {
  readonly kind: 'success' | 'info' | 'warning' | 'danger';
  readonly message: string;
  readonly onDismiss?: (() => void) | undefined;
}

export function FeedbackBanner({ kind, message, onDismiss }: FeedbackBannerProps) {
  const role = kind === 'danger' || kind === 'warning' ? 'alert' : 'status';
  return (
    <div className={`sf-alert sf-alert-${kind} sf-alert-row`} role={role}>
      <span>{message}</span>
      {onDismiss ? (
        <button
          type="button"
          className="sf-button sf-button-secondary sf-button-sm"
          onClick={onDismiss}
        >
          Dismiss
        </button>
      ) : null}
    </div>
  );
}

export interface ErrorAlertProps {
  readonly error: ApiClientError | string;
  readonly onReloadLatest?: (() => void) | undefined;
  readonly onDismiss?: (() => void) | undefined;
}

export function ErrorAlert({ error, onReloadLatest, onDismiss }: ErrorAlertProps) {
  if (typeof error === 'string') {
    return <FeedbackBanner kind="danger" message={error} onDismiss={onDismiss} />;
  }

  const isConflict = error.status === 409;
  const heading = isConflict
    ? 'Version conflict detected (HTTP 409)'
    : error.status === 403
      ? 'Permission denied (HTTP 403)'
      : error.status === 404
        ? 'Resource not found (HTTP 404)'
        : error.status === 400 || error.status === 422
          ? `Validation error (HTTP ${error.status})`
          : `Request failed (HTTP ${error.status || 'Network'})`;

  return (
    <div className="sf-alert sf-alert-danger" role="alert">
      <div className="sf-alert-title">{heading}</div>
      <p className="sf-alert-message">{error.message}</p>
      <div className="sf-actions">
        {isConflict && onReloadLatest ? (
          <button
            type="button"
            className="sf-button sf-button-primary sf-button-sm"
            onClick={onReloadLatest}
          >
            Reload latest state
          </button>
        ) : null}
        {onDismiss ? (
          <button
            type="button"
            className="sf-button sf-button-secondary sf-button-sm"
            onClick={onDismiss}
          >
            Dismiss
          </button>
        ) : null}
      </div>
    </div>
  );
}

export interface ResourceUnavailableStateProps {
  readonly error: ApiClientError;
  readonly resourceLabel: string;
  readonly backTo: string;
  readonly backLabel: string;
  readonly onRetry?: (() => void) | undefined;
}

export function ResourceUnavailableState({
  error,
  resourceLabel,
  backTo,
  backLabel,
  onRetry,
}: ResourceUnavailableStateProps) {
  const isNotFound = error.status === 404;
  const isForbidden = error.status === 403;

  return (
    <section className="sf-card sf-card-danger" role="alert">
      <div className="sf-header">
        <span className="sf-badge sf-badge-danger">
          {isNotFound ? 'HTTP 404' : isForbidden ? 'HTTP 403' : `HTTP ${error.status || 'Error'}`}
        </span>
        <h1>
          {isNotFound
            ? `${resourceLabel} not found`
            : isForbidden
              ? `Access denied to ${resourceLabel.toLowerCase()}`
              : `Unable to load ${resourceLabel.toLowerCase()}`}
        </h1>
      </div>
      <p className="sf-body">
        {isNotFound
          ? `This ${resourceLabel.toLowerCase()} does not exist or you are not authorized to access it.`
          : error.message}
      </p>
      <div className="sf-actions">
        <Link to={backTo} className="sf-button sf-button-primary sf-link-button">
          {backLabel}
        </Link>
        {onRetry && !isNotFound ? (
          <button type="button" className="sf-button sf-button-secondary" onClick={onRetry}>
            Retry
          </button>
        ) : null}
      </div>
    </section>
  );
}
