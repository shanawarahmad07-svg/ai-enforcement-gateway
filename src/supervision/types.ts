export type SupervisedTaskStatus = 'active' | 'completed' | 'cancelled';

export interface SupervisedTask {
  org_id: string;
  task_id: string;
  agent_id: string;
  objective: string;
  status: SupervisedTaskStatus;
  max_tool_calls: number | null;
  max_duration_seconds: number | null;
  approval_actions: string[];
  repetition_threshold: number;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
}

export interface CreateSupervisedTaskInput {
  org_id: string;
  task_id: string;
  agent_id: string;
  objective: string;
  max_tool_calls?: number | null;
  max_duration_seconds?: number | null;
  approval_actions?: string[];
  repetition_threshold?: number;
}

/**
 * Result of checking a call against a supervised task. `unsupervised` means no
 * record exists and the caller decides whether that is allowed. `blocked` is a
 * deterministic refusal. `supervised` may still require approval.
 */
export type SupervisionGate =
  | { kind: 'unsupervised' }
  | {
      kind: 'supervised';
      task: SupervisedTask;
      tool_call_count: number;
      identical_count: number;
      approval_required: boolean;
    }
  | {
      kind: 'blocked';
      task: SupervisedTask | null;
      code: string;
      message: string;
      details: Record<string, unknown>;
    };
