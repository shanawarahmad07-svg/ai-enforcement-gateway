/**
 * Compatibility entry point for the policy used by the enforcement service.
 *
 * The policy itself is real Cedar (`src/policy/cedar.ts`, `send_email.cedar`,
 * `schema.cedar.json`); this module only re-exports it under the historical
 * filename so existing imports keep one enforcement path.
 */
export {
  POLICY_ID,
  POLICY_VERSION,
  CEDAR_VERSION,
  CEDAR_LANG_VERSION,
  CedarPolicyEngine,
  activePolicyInfo,
  evaluateSendEmail,
} from './cedar.ts';
export type { PolicyContext, SimulationCase, SimulationResult } from './cedar.ts';
