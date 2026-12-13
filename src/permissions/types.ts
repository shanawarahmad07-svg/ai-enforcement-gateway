import type { TaskPermission } from '../types.ts';

export const PERMISSION_ACTIONS = ['send_email'] as const;
export type PermissionAction = (typeof PERMISSION_ACTIONS)[number];

export interface PermissionPayload {
  version: 1;
  permission_id: string;
  org_id: string;
  agent_id: string;
  task_id: string;
  objective?: string;
  permission: TaskPermission;
  actions: PermissionAction[];
  issued_at: string;
  expires_at: string;
  max_uses: number;
  issuer: string;
  key_id: string;
  nonce: string;
}

export interface SignedPermission {
  payload: PermissionPayload;
  signature: string;
}

export interface PermissionRecord {
  permission_id: string;
  org_id: string;
  agent_id: string;
  task_id: string;
  payload: PermissionPayload;
  signature: string;
  key_id: string;
  permission: TaskPermission;
  actions: PermissionAction[];
  issuer: string;
  issued_at: string;
  expires_at: string;
  max_uses: number;
  uses: number;
  revoked_at: string | null;
  created_at: string;
}

export type PermissionFailureCode =
  | 'PERMISSION_NOT_FOUND'
  | 'PERMISSION_INVALID'
  | 'PERMISSION_SIGNATURE_INVALID'
  | 'PERMISSION_KEY_UNKNOWN'
  | 'PERMISSION_ORG_MISMATCH'
  | 'PERMISSION_AGENT_MISMATCH'
  | 'PERMISSION_TASK_MISMATCH'
  | 'PERMISSION_ACTION_DENIED'
  | 'PERMISSION_EXPIRED'
  | 'PERMISSION_REVOKED'
  | 'PERMISSION_EXHAUSTED';
