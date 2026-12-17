import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { createTestApp } from '../helpers/test-app.js';
import { createMockDomainServices } from '../helpers/mock-services.js';
import { createTestActor } from '../helpers/test-actor.js';
import {
  createTestFindingService,
  createTestProjectService,
  createTestTaskService,
} from '@secureflow/domain/testing';
import type { DomainServices, FindingEntity, RemediationTaskEntity } from '@secureflow/domain';

describe('7C.2 Security Remediation — REST API HTTP Semantics (SF-7C1-01 to SF-7C1-03)', () => {
  const projectId = '11111111-1111-4111-8111-111111111111';
  const findingId = '22222222-2222-4222-8222-222222222222';
  const taskId = '33333333-3333-4333-8333-333333333333';
  const adminId = '00000000-0000-4000-8000-000000000001';
  const analystId = '00000000-0000-4000-8000-000000000002';
  const dev1Id = '00000000-0000-4000-8000-000000000003';
  const dev2Id = '00000000-0000-4000-8000-000000000004';
  const unknownUserId = '99999999-9999-4999-8999-999999999999';

  it('SF-7C1-01: PATCH /api/v1/tasks/:id/notes returns 422 INVALID_STATE_TRANSITION on SUBMITTED/VERIFIED task', async () => {
    const dev1 = createTestActor({
      id: dev1Id,
      globalRole: 'DEVELOPER',
      memberships: [{ projectId, role: 'DEVELOPER' }],
    });

    const mockFinding: FindingEntity = {
      id: findingId,
      projectId,
      title: 'XSS',
      description: 'Stored XSS',
      severity: 'HIGH',
      category: 'XSS',
      cvssScore: 7.5,
      status: 'CLOSED',
      createdById: analystId,
      assignedToId: dev1Id,
      dueDate: null,
      isDeleted: false,
      version: 5,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    const mockTask: RemediationTaskEntity = {
      id: taskId,
      findingId,
      assignedToId: dev1Id,
      assignedById: analystId,
      description: 'Fix XSS',
      notes: 'verified evidence',
      status: 'VERIFIED',
      dueDate: null,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const taskService = createTestTaskService({
      userRepo: {
        lockUsers: async () => new Map([[dev1Id, { id: dev1Id, globalRole: 'DEVELOPER', isActive: true }]]),
      },
      projectRepo: {
        lockProject: async () => ({ id: projectId, isActive: true }),
        lockMember: async () => ({ id: 'pm-1', projectId, userId: dev1Id, role: 'DEVELOPER' }),
      },
      findingRepo: {
        findById: async () => mockFinding,
        lockFinding: async () => mockFinding,
      },
      taskRepo: {
        findById: async () => mockTask,
        lockTask: async () => mockTask,
        updateNotes: async () => {
          throw new Error('updateNotes must not be called for terminal task');
        },
      },
      auditRepo: { append: async () => ({}) },
    } as never);

    const services: DomainServices = {
      ...createMockDomainServices(),
      taskService,
    };
    const app = createTestApp({ services, actor: dev1 });

    const res = await request(app)
      .patch(`/api/v1/tasks/${taskId}/notes`)
      .send({ notes: 'tampered after closure' });

    expect(res.status).toBe(422);
    expect(res.body.error.code).toBe('INVALID_STATE_TRANSITION');
  });

  it('SF-7C1-02: POST /api/v1/findings/:id/verify by unassigned project Developer returns 403 without leaking version', async () => {
    const dev2 = createTestActor({
      id: dev2Id,
      globalRole: 'DEVELOPER',
      memberships: [{ projectId, role: 'DEVELOPER' }],
    });

    const mockFinding: FindingEntity = {
      id: findingId,
      projectId,
      title: 'SQLi',
      description: 'SQLi',
      severity: 'CRITICAL',
      category: 'INJECTION',
      cvssScore: 9.8,
      status: 'IN_PROGRESS',
      createdById: analystId,
      assignedToId: dev1Id,
      dueDate: null,
      isDeleted: false,
      version: 7,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const findingService = createTestFindingService({
      userRepo: {
        lockUsers: async () => new Map([[dev2Id, { id: dev2Id, globalRole: 'DEVELOPER', isActive: true }]]),
      },
      projectRepo: {
        lockProject: async () => ({ id: projectId, isActive: true }),
        lockMember: async () => ({ id: 'pm-2', projectId, userId: dev2Id, role: 'DEVELOPER' }),
      },
      findingRepo: {
        findById: async () => mockFinding,
        lockFinding: async () => mockFinding,
      },
      taskRepo: {
        lockActiveTaskByFindingId: async () => {
          throw new Error('lockActiveTaskByFindingId must not be called before caller authorization');
        },
      },
      auditRepo: { append: async () => ({}) },
    } as never);

    const services: DomainServices = {
      ...createMockDomainServices(),
      findingService,
    };
    const app = createTestApp({ services, actor: dev2 });

    const res = await request(app)
      .post(`/api/v1/findings/${findingId}/verify`)
      .send({ outcome: 'VERIFIED', expectedVersion: 1 });

    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('FORBIDDEN');
    expect(JSON.stringify(res.body)).not.toContain('version 7');
  });

  it('SF-7C1-02: POST /api/v1/findings/:id/assign by project Developer returns 403 without leaking assignee existence', async () => {
    const dev2 = createTestActor({
      id: dev2Id,
      globalRole: 'DEVELOPER',
      memberships: [{ projectId, role: 'DEVELOPER' }],
    });

    const mockFinding: FindingEntity = {
      id: findingId,
      projectId,
      title: 'SQLi',
      description: 'SQLi',
      severity: 'CRITICAL',
      category: 'INJECTION',
      cvssScore: 9.8,
      status: 'TRIAGED',
      createdById: analystId,
      assignedToId: null,
      dueDate: null,
      isDeleted: false,
      version: 2,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const findingService = createTestFindingService({
      userRepo: {
        lockUsers: async () => new Map([[dev2Id, { id: dev2Id, globalRole: 'DEVELOPER', isActive: true }]]),
      },
      projectRepo: {
        lockProject: async () => ({ id: projectId, isActive: true }),
        lockMember: async () => ({ id: 'pm-2', projectId, userId: dev2Id, role: 'DEVELOPER' }),
      },
      findingRepo: { findById: async () => mockFinding },
      taskRepo: {},
      auditRepo: { append: async () => ({}) },
    } as never);

    const services: DomainServices = {
      ...createMockDomainServices(),
      findingService,
    };
    const app = createTestApp({ services, actor: dev2 });

    const res = await request(app)
      .post(`/api/v1/findings/${findingId}/assign`)
      .send({ assignedToId: unknownUserId, taskDescription: 'Probe', expectedVersion: 2 });

    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('FORBIDDEN');
    expect(res.body.error.message).not.toMatch(/Assignee account/i);
  });

  it('SF-7C1-03: POST /api/v1/projects/:id/members returns 400 VALIDATION_ERROR on global/project role mismatch', async () => {
    const admin = createTestActor({
      id: adminId,
      globalRole: 'ADMIN',
      memberships: [],
    });

    const projectService = createTestProjectService({
      userRepo: {
        lockUsers: async () =>
          new Map([
            [adminId, { id: adminId, globalRole: 'ADMIN', isActive: true }],
            [dev1Id, { id: dev1Id, globalRole: 'DEVELOPER', isActive: true }],
          ]),
      },
      projectRepo: {
        lockProject: async () => ({ id: projectId, isActive: true }),
        addMember: async () => {
          throw new Error('addMember must not be called on role mismatch');
        },
      },
      auditRepo: { append: async () => ({}) },
    } as never);

    const services: DomainServices = {
      ...createMockDomainServices(),
      projectService,
    };
    const app = createTestApp({ services, actor: admin });

    const res = await request(app)
      .post(`/api/v1/projects/${projectId}/members`)
      .send({ userId: dev1Id, role: 'ANALYST' });

    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });
});
