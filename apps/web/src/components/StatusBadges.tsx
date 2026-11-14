import type {
  AuditEventCategory,
  FindingSeverity,
  FindingStatus,
  ProjectRole,
  RemediationTaskStatus,
} from '@secureflow/schemas';
import type { AuthenticatedRole } from '../api/client.js';

export function SeverityBadge({ severity }: { readonly severity: FindingSeverity }) {
  const variant =
    severity === 'CRITICAL' || severity === 'HIGH'
      ? 'sf-badge-danger'
      : severity === 'MEDIUM'
        ? 'sf-badge-warning'
        : 'sf-badge-neutral';
  return <span className={`sf-badge ${variant}`}>{severity}</span>;
}

export function FindingStatusBadge({ status }: { readonly status: FindingStatus }) {
  const variant =
    status === 'VERIFIED' || status === 'CLOSED'
      ? 'sf-badge-success'
      : status === 'OPEN' || status === 'REOPENED'
        ? 'sf-badge-danger'
        : status === 'READY_FOR_REVIEW'
          ? 'sf-badge-warning'
          : 'sf-badge-info';
  return <span className={`sf-badge ${variant}`}>{status}</span>;
}

export function TaskStatusBadge({ status }: { readonly status: RemediationTaskStatus }) {
  const variant =
    status === 'VERIFIED'
      ? 'sf-badge-success'
      : status === 'REJECTED'
        ? 'sf-badge-danger'
        : status === 'SUBMITTED'
          ? 'sf-badge-warning'
          : 'sf-badge-info';
  return <span className={`sf-badge ${variant}`}>{status}</span>;
}

export function RoleBadge({ role }: { readonly role: AuthenticatedRole | ProjectRole }) {
  const variant =
    role === 'ADMIN'
      ? 'sf-badge-danger'
      : role === 'ANALYST'
        ? 'sf-badge-info'
        : 'sf-badge-neutral';
  return <span className={`sf-badge ${variant}`}>{role}</span>;
}

export function CategoryBadge({ category }: { readonly category: AuditEventCategory }) {
  return <span className="sf-badge sf-badge-neutral">{category}</span>;
}

export function formatIsoDateTime(value: string | null | undefined): string {
  if (!value) {
    return '—';
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return parsed.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function formatDateOnly(value: string | null | undefined): string {
  if (!value) {
    return '—';
  }
  const match = /^(\d{4}-\d{2}-\d{2})/.exec(value);
  return match?.[1] ?? value;
}
