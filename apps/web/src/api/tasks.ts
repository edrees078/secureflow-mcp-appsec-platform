import {
  UpdateTaskNotesInputSchema,
  UuidSchema,
  type UpdateTaskNotesInput,
} from '@secureflow/schemas';
import type { ApiClient } from './client.js';
import type { RemediationTaskDto } from './types.js';
import { validateDto } from './validation.js';

export interface TasksApi {
  get(taskId: string): Promise<RemediationTaskDto>;
  updateNotes(taskId: string, input: UpdateTaskNotesInput): Promise<RemediationTaskDto>;
}

export function createTasksApi(client: ApiClient): TasksApi {
  return {
    async get(taskId: string): Promise<RemediationTaskDto> {
      const validId = validateDto(UuidSchema, taskId);
      return await client.get<RemediationTaskDto>(`/api/v1/tasks/${validId}`);
    },

    async updateNotes(taskId: string, input: UpdateTaskNotesInput): Promise<RemediationTaskDto> {
      const validId = validateDto(UuidSchema, taskId);
      const payload = validateDto(UpdateTaskNotesInputSchema, input);
      return await client.patch<RemediationTaskDto>(`/api/v1/tasks/${validId}/notes`, payload);
    },
  };
}
