import type {
  AuditEventCategory,
  FindingCategory,
  FindingSeverity,
  FindingStatus,
  ProjectRole,
  RemediationTaskStatus,
} from '@secureflow/schemas';

export interface ProjectDto {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly description: string | null;
  readonly isActive: boolean;
  readonly createdById: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface ProjectMemberDto {
  readonly id: string;
  readonly projectId: string;
  readonly userId: string;
  readonly role: ProjectRole;
  readonly addedById: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface FindingDto {
  readonly id: string;
  readonly projectId: string;
  readonly title: string;
  readonly description: string;
  readonly severity: FindingSeverity;
  readonly category: FindingCategory;
  readonly cvssScore: number | null;
  readonly status: FindingStatus;
  readonly createdById: string;
  readonly assignedToId: string | null;
  readonly dueDate: string | null;
  readonly isDeleted: boolean;
  readonly version: number;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface RemediationTaskDto {
  readonly id: string;
  readonly findingId: string;
  readonly assignedToId: string;
  readonly assignedById: string;
  readonly description: string;
  readonly notes: string | null;
  readonly status: RemediationTaskStatus;
  readonly dueDate: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface AuditEventDto {
  readonly id: string;
  readonly actorId: string | null;
  readonly eventCategory: AuditEventCategory;
  readonly eventType: string;
  readonly resourceId: string | null;
  readonly resourceType: string | null;
  readonly beforeState: Record<string, unknown> | null;
  readonly afterState: Record<string, unknown> | null;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
  readonly createdAt: string;
}
