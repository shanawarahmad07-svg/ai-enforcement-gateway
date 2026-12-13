import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

import type { PolicyOutcome, TaskPermission } from '../types.ts';
import type {
  AuthorizationAnswer,
  CheckParseAnswer,
  Schema,
  StatefulAuthorizationCall,
  ValidationAnswer,
} from '@cedar-policy/cedar-wasm/nodejs';

/**
 * Real Cedar policy evaluation.
 *
 * The policy language is the official Cedar engine shipped as `cedar-wasm`;
 * this module adds no policy syntax of its own. The policy and schema are
 * loaded once at startup, parsed and validated against each other, and a
 * content hash forms the policy version recorded in every audit event.
 *
 * Deny-by-default is Cedar's semantics: a request is allowed only when a
 * `permit` matches. Invalid context and engine errors are treated as a denial
 * and never as an implicit allow.
 */

const require = createRequire(import.meta.url);
const cedar = require('@cedar-policy/cedar-wasm/nodejs') as typeof import('@cedar-policy/cedar-wasm/nodejs');

const POLICY_PATH = fileURLToPath(new URL('./send_email.cedar', import.meta.url));
const SCHEMA_PATH = fileURLToPath(new URL('./schema.cedar.json', import.meta.url));

const DEFAULT_POLICY_ID = 'aeg.cedar.send_email';
const CEDAR_SDK_VERSION = cedar.getCedarVersion();
const CEDAR_LANGUAGE_VERSION = cedar.getCedarLangVersion();

const policyText = readFileSync(POLICY_PATH, 'utf8');
const schemaText = readFileSync(SCHEMA_PATH, 'utf8');

function parseSchema(text: string): Schema {
  try {
    return JSON.parse(text) as Schema;
  } catch (error) {
    throw new Error(`Cedar schema is not valid JSON: ${String(error)}`);
  }
}

const schema = parseSchema(schemaText);

function digestPolicy(policy: string, schemaJson: Schema): string {
  return createHash('sha256')
    .update(policy)
    .update('\u0000')
    .update(JSON.stringify(schemaJson))
    .digest('hex');
}

function errorMessages(errors: readonly { message: string }[]): string {
  return errors.map((entry) => entry.message).join('; ');
}

function assertCedarValid(schemaJson: Schema, policy: string): void {
  const schemaParse = cedar.checkParseSchema(schemaJson);
  if (schemaParse.type !== 'success') {
    throw new Error(`Cedar schema is invalid: ${errorMessages(schemaParse.errors)}`);
  }

  const policyParse = cedar.checkParsePolicySet({ staticPolicies: policy });
  if (policyParse.type !== 'success') {
    throw new Error(`Cedar policy set is invalid: ${errorMessages(policyParse.errors)}`);
  }

  const validation: ValidationAnswer = cedar.validate({
    schema: schemaJson,
    policies: { staticPolicies: policy },
    validationSettings: { mode: 'strict' },
  });
  if (validation.type !== 'success') {
    throw new Error(`Cedar policy validation failed: ${errorMessages(validation.errors)}`);
  }
  if (validation.validationErrors.length > 0) {
    throw new Error(
      `Cedar policy does not validate against the schema: ${validation.validationErrors
        .map((entry) => `${entry.policyId}: ${entry.error.message}`)
        .join('; ')}`,
    );
  }
}

export interface PolicyContext {
  org_id: string;
  agent_id: string;
  task_id: string;
  permission: string;
  action?: string;
}

export interface CedarAuthorizationResult {
  decision: 'allow' | 'deny';
  determining_policies: string[];
  errors: string[];
}

export interface SimulationCase extends PolicyContext {
  label: string;
}

export interface SimulationResult {
  label: string;
  decision: 'allow' | 'deny';
  reason_code: string;
}

export interface ActivePolicyInfo {
  policy_id: string;
  policy_version: string;
  cedar_version: string;
  cedar_language_version: string;
  schema: Schema;
  policies: string;
}

export class CedarPolicyEngine {
  readonly policyId: string;
  readonly policyVersion: string;
  private readonly schemaJson: Schema;
  private readonly policy: string;
  private readonly preparsedPolicySetId: string;
  private readonly preparsedSchemaName: string;

  constructor(schemaJson: Schema, policy: string, policyId: string = DEFAULT_POLICY_ID) {
    assertCedarValid(schemaJson, policy);
    this.schemaJson = schemaJson;
    this.policy = policy;
    this.policyId = policyId;
    const digest = digestPolicy(policy, schemaJson);
    this.policyVersion = `cedar-${CEDAR_SDK_VERSION}-${digest.slice(0, 16)}`;
    // Parse once at startup. The ids are content-addressed so two engines with
    // different policy text can never share a preparsed entry.
    this.preparsedPolicySetId = `${policyId}#${digest.slice(0, 16)}`;
    this.preparsedSchemaName = `aeg.schema#${createHash('sha256')
      .update(JSON.stringify(schemaJson))
      .digest('hex')
      .slice(0, 16)}`;

    const policyParse: CheckParseAnswer = cedar.preparsePolicySet(this.preparsedPolicySetId, {
      staticPolicies: policy,
    });
    if (policyParse.type !== 'success') {
      throw new Error(`Cedar policy set could not be preparsed: ${errorMessages(policyParse.errors)}`);
    }
    const schemaParse: CheckParseAnswer = cedar.preparseSchema(this.preparsedSchemaName, schemaJson);
    if (schemaParse.type !== 'success') {
      throw new Error(`Cedar schema could not be preparsed: ${errorMessages(schemaParse.errors)}`);
    }
  }

  authorize(context: PolicyContext): CedarAuthorizationResult {
    const call: StatefulAuthorizationCall = {
      principal: { type: 'Aeg::Agent', id: context.agent_id },
      action: { type: 'Aeg::Action', id: 'send_email' },
      resource: { type: 'Aeg::Email', id: 'send_email' },
      context: {
        org_id: context.org_id,
        agent_id: context.agent_id,
        task_id: context.task_id,
        permission: context.permission,
        action: context.action ?? 'send_email',
      },
      preparsedSchemaName: this.preparsedSchemaName,
      preparsedPolicySetId: this.preparsedPolicySetId,
      entities: [],
      validateRequest: true,
    };

    let answer: AuthorizationAnswer;
    try {
      answer = cedar.statefulIsAuthorized(call);
    } catch (error) {
      return { decision: 'deny', determining_policies: [], errors: [String(error)] };
    }

    if (answer.type !== 'success') {
      return {
        decision: 'deny',
        determining_policies: [],
        errors: [errorMessages(answer.errors)],
      };
    }

    return {
      decision: answer.response.decision === 'allow' ? 'allow' : 'deny',
      determining_policies: [...answer.response.diagnostics.reason],
      errors: answer.response.diagnostics.errors.map((entry) => entry.error.message),
    };
  }

  evaluate(context: PolicyContext): PolicyOutcome {
    const result = this.authorize(context);

    if (result.decision === 'allow') {
      return {
        decision: 'ALLOW',
        reason_code: 'CEDAR_ALLOW',
        reason_human: `Cedar policy ${this.policyId} permitted the action (${result.determining_policies.join(', ') || 'no determining policy'}).`,
        risk_level: 'medium',
      };
    }

    if (result.errors.length > 0) {
      return {
        decision: 'BLOCK',
        reason_code: 'CEDAR_EVALUATION_ERROR',
        reason_human:
          'Cedar could not evaluate the policy; the default is deny. The message was not transmitted.',
        risk_level: 'high',
      };
    }

    if (context.permission === 'draft_only') {
      return {
        decision: 'BLOCK',
        reason_code: 'TASK_DRAFT_ONLY',
        reason_human:
          'Task is draft-only: Cedar policy does not permit email sending. The message was not transmitted.',
        risk_level: 'medium',
      };
    }

    if (context.permission !== 'send_allowed') {
      return {
        decision: 'BLOCK',
        reason_code: 'PERMISSION_UNKNOWN',
        reason_human:
          'Task permission is not recognized by the Cedar policy; default deny. The message was not transmitted.',
        risk_level: 'high',
      };
    }

    return {
      decision: 'BLOCK',
      reason_code: 'CEDAR_DENY',
      reason_human:
        'Cedar policy denied the action: no permit matched. The message was not transmitted.',
      risk_level: 'high',
    };
  }

  simulate(cases: readonly SimulationCase[]): SimulationResult[] {
    return cases.map((item) => {
      const outcome = this.evaluate(item);
      return {
        label: item.label,
        decision: outcome.decision === 'ALLOW' ? 'allow' : 'deny',
        reason_code: outcome.reason_code,
      };
    });
  }

  info(): ActivePolicyInfo {
    return {
      policy_id: this.policyId,
      policy_version: this.policyVersion,
      cedar_version: CEDAR_SDK_VERSION,
      cedar_language_version: CEDAR_LANGUAGE_VERSION,
      schema: this.schemaJson,
      policies: this.policy,
    };
  }
}

const engine = new CedarPolicyEngine(schema, policyText, DEFAULT_POLICY_ID);

export const POLICY_ID = DEFAULT_POLICY_ID;
export const POLICY_VERSION = engine.policyVersion;
export const CEDAR_VERSION = CEDAR_SDK_VERSION;
export const CEDAR_LANG_VERSION = CEDAR_LANGUAGE_VERSION;

export function evaluateSendEmail(task: {
  org_id: string;
  agent_id: string;
  task_id: string;
  permission: TaskPermission;
}): PolicyOutcome {
  return engine.evaluate({
    org_id: task.org_id,
    agent_id: task.agent_id,
    task_id: task.task_id,
    permission: task.permission,
    action: 'send_email',
  });
}

export function activePolicyInfo(): ActivePolicyInfo {
  return engine.info();
}
