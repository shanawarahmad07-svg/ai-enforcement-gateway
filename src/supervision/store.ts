import type { Database, Row } from '../db/database.ts';
import { withTenant } from '../db/tenant.ts';
import type {
  CreateSupervisedTaskInput,
  SupervisedTask,
  SupervisedTaskStatus,
  SupervisionGate,
} from './types.ts';

const TASK_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const AGENT_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const MAX_OBJECTIVE = 2_000;

export class SupervisionStore {
  private readonly db: Database;

  constructor(db: Database) {
    this.db = db;
  }

  async upsertTask(input: CreateSupervisedTaskInput): Promise<SupervisedTask> {
    validateTaskInput(input);
    return withTenant(this.db, input.org_id, async (query) => {
      const rows = await query(
        `INSERT INTO supervised_tasks (
           org_id, task_id, agent_id, objective, status,
           max_tool_calls, max_duration_seconds, approval_actions, repetition_threshold
         ) VALUES ($1,$2,$3,$4,'active',$5,$6,$7::jsonb,$8)
         ON CONFLICT (org_id, task_id) DO UPDATE SET
           agent_id = EXCLUDED.agent_id,
           objective = EXCLUDED.objective,
           status = 'active',
           max_tool_calls = EXCLUDED.max_tool_calls,
           max_duration_seconds = EXCLUDED.max_duration_seconds,
           approval_actions = EXCLUDED.approval_actions,
           repetition_threshold = EXCLUDED.repetition_threshold,
           completed_at = NULL,
           updated_at = now()
         RETURNING *`,
        [
          input.org_id,
          input.task_id,
          input.agent_id,
          input.objective,
          input.max_tool_calls ?? null,
          input.max_duration_seconds ?? null,
          JSON.stringify(input.approval_actions ?? []),
          input.repetition_threshold ?? 3,
        ],
      );
      const row = rows[0];
      if (!row) throw new Error('SUPERVISED_TASK_UPSERT_FAILED');
      return rowToTask(row);
    });
  }

  async getTask(orgId: string, taskId: string): Promise<SupervisedTask | null> {
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(`SELECT * FROM supervised_tasks WHERE org_id = $1 AND task_id = $2`, [
        orgId,
        taskId,
      ]);
      return rows[0] ? rowToTask(rows[0]) : null;
    });
  }

  async listTasks(
    orgId: string,
    status: SupervisedTaskStatus | null,
    limit: number,
  ): Promise<SupervisedTask[]> {
    const safeLimit = clampLimit(limit);
    return withTenant(this.db, orgId, async (query) => {
      const rows = status
        ? await query(
            `SELECT * FROM supervised_tasks
              WHERE org_id = $1 AND status = $2
              ORDER BY created_at DESC LIMIT $3`,
            [orgId, status, safeLimit],
          )
        : await query(
            `SELECT * FROM supervised_tasks
              WHERE org_id = $1
              ORDER BY created_at DESC LIMIT $2`,
            [orgId, safeLimit],
          );
      return rows.map(rowToTask);
    });
  }

  async setStatus(
    orgId: string,
    taskId: string,
    status: Exclude<SupervisedTaskStatus, 'active'>,
  ): Promise<SupervisedTask | null> {
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(
        `UPDATE supervised_tasks
            SET status = $3,
                completed_at = CASE WHEN $3 = 'completed' THEN now() ELSE NULL END,
                updated_at = now()
          WHERE org_id = $1 AND task_id = $2 AND status = 'active'
          RETURNING *`,
        [orgId, taskId, status],
      );
      return rows[0] ? rowToTask(rows[0]) : null;
    });
  }

  /**
   * Applies the user's limits and repetition rule. `request_hash` identifies the
   * exact proposed action (tool + task + permission + arguments), so retries of
   * the same call are counted together while different calls are not.
   */
  async evaluate(input: {
    org_id: string;
    agent_id: string;
    task_id: string;
    tool_name: string;
    request_hash: string;
    now: Date;
  }): Promise<SupervisionGate> {
    return withTenant(this.db, input.org_id, async (query) => {
      const taskRows = await query(
        `SELECT * FROM supervised_tasks WHERE org_id = $1 AND task_id = $2`,
        [input.org_id, input.task_id],
      );
      const row = taskRows[0];
      if (!row) return { kind: 'unsupervised' } as SupervisionGate;
      const task = rowToTask(row);

      if (task.agent_id !== input.agent_id) {
        return blocked(task, 'TASK_AGENT_MISMATCH', 'This supervised task belongs to a different agent.', {
          expected_agent_id: task.agent_id,
        });
      }
      if (task.status !== 'active') {
        return blocked(task, 'TASK_NOT_ACTIVE', `This task is ${task.status} and accepts no further actions.`, {
          status: task.status,
        });
      }

      if (task.max_duration_seconds !== null) {
        const elapsedMs = input.now.getTime() - Date.parse(task.created_at);
        if (Number.isFinite(elapsedMs) && elapsedMs > task.max_duration_seconds * 1000) {
          return blocked(task, 'TASK_DURATION_LIMIT', 'This task has exceeded its maximum duration.', {
            max_duration_seconds: task.max_duration_seconds,
            elapsed_seconds: Math.floor(elapsedMs / 1000),
          });
        }
      }

      const counts = await query(
        `SELECT
           COUNT(*)::int AS total,
           COUNT(*) FILTER (WHERE request_hash = $3)::int AS identical
         FROM operations
         WHERE org_id = $1 AND task_id = $2`,
        [input.org_id, input.task_id, input.request_hash],
      );
      const toolCallCount = Number(counts[0]?.total ?? 0);
      const identicalCount = Number(counts[0]?.identical ?? 0);

      if (task.max_tool_calls !== null && toolCallCount >= task.max_tool_calls) {
        return blocked(task, 'TASK_TOOL_CALL_LIMIT', 'This task has reached its maximum number of tool calls.', {
          max_tool_calls: task.max_tool_calls,
          tool_call_count: toolCallCount,
        });
      }
      if (identicalCount >= task.repetition_threshold) {
        return blocked(
          task,
          'REPETITION_LIMIT',
          'This exact action has already been requested repeatedly for this task. It is blocked to stop a loop.',
          { repetition_threshold: task.repetition_threshold, identical_count: identicalCount },
        );
      }

      return {
        kind: 'supervised',
        task,
        tool_call_count: toolCallCount,
        identical_count: identicalCount,
        approval_required: task.approval_actions.includes(input.tool_name),
      } as SupervisionGate;
    });
  }

  async listActivity(
    orgId: string,
    taskId: string,
    limit: number,
  ): Promise<{ task: SupervisedTask | null; operations: Row[] }> {
    const safeLimit = clampLimit(limit);
    return withTenant(this.db, orgId, async (query) => {
      const taskRows = await query(
        `SELECT * FROM supervised_tasks WHERE org_id = $1 AND task_id = $2`,
        [orgId, taskId],
      );
      const operationRows: Row[] = await query(
        `SELECT operation_id, agent_id, permission_id, tool_name, status, response_status,
                provider_message_id, created_at, updated_at
           FROM operations
          WHERE org_id = $1 AND task_id = $2
          ORDER BY created_at DESC LIMIT $3`,
        [orgId, taskId, safeLimit],
      );
      return {
        task: taskRows[0] ? rowToTask(taskRows[0]) : null,
        operations: operationRows,
      };
    });
  }
}

function blocked(
  task: SupervisedTask | null,
  code: string,
  message: string,
  details: Record<string, unknown>,
): SupervisionGate {
  return { kind: 'blocked', task, code, message, details };
}

function clampLimit(value: number): number {
  return Math.min(Math.max(Math.trunc(value) || 50, 1), 500);
}

function validateTaskInput(input: CreateSupervisedTaskInput): void {
  if (!TASK_ID_RE.test(input.task_id)) throw new Error('INVALID_TASK_ID');
  if (!AGENT_ID_RE.test(input.agent_id)) throw new Error('INVALID_AGENT_ID');
  if (typeof input.objective !== 'string' || input.objective.trim() === '') {
    throw new Error('INVALID_OBJECTIVE');
  }
  if (input.objective.length > MAX_OBJECTIVE) throw new Error('OBJECTIVE_TOO_LONG');
  if (input.max_tool_calls !== undefined && input.max_tool_calls !== null) {
    if (!Number.isInteger(input.max_tool_calls) || input.max_tool_calls < 1) {
      throw new Error('INVALID_MAX_TOOL_CALLS');
    }
  }
  if (input.max_duration_seconds !== undefined && input.max_duration_seconds !== null) {
    if (!Number.isInteger(input.max_duration_seconds) || input.max_duration_seconds < 1) {
      throw new Error('INVALID_MAX_DURATION_SECONDS');
    }
  }
  const approvalActions = input.approval_actions ?? [];
  if (!Array.isArray(approvalActions) || approvalActions.some((action) => typeof action !== 'string')) {
    throw new Error('INVALID_APPROVAL_ACTIONS');
  }
  if (input.repetition_threshold !== undefined) {
    if (
      !Number.isInteger(input.repetition_threshold) ||
      input.repetition_threshold < 2 ||
      input.repetition_threshold > 100
    ) {
      throw new Error('INVALID_REPETITION_THRESHOLD');
    }
  }
}

function rowToTask(row: Row): SupervisedTask {
  return {
    org_id: String(row.org_id),
    task_id: String(row.task_id),
    agent_id: String(row.agent_id),
    objective: String(row.objective),
    status: row.status as SupervisedTaskStatus,
    max_tool_calls: row.max_tool_calls === null ? null : Number(row.max_tool_calls),
    max_duration_seconds: row.max_duration_seconds === null ? null : Number(row.max_duration_seconds),
    approval_actions: stringArray(parseJson(row.approval_actions)),
    repetition_threshold: Number(row.repetition_threshold),
    created_at: toIso(row.created_at),
    updated_at: toIso(row.updated_at),
    completed_at: row.completed_at === null || row.completed_at === undefined ? null : toIso(row.completed_at),
  };
}

function parseJson(value: unknown): unknown {
  if (typeof value === 'string') return JSON.parse(value);
  return value;
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string') : [];
}

function toIso(value: unknown): string {
  return value instanceof Date ? value.toISOString() : new Date(String(value)).toISOString();
}
