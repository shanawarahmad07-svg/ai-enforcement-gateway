import { readJsonFile } from '../config.ts';

export type CoverageStatus = 'PROTECTED' | 'UNPROTECTED' | 'UNKNOWN';

export interface IntegrationCoverage {
  integration_id: string;
  tool: string;
  mode: string;
  coverage: CoverageStatus;
  evidence: string;
  protected_operations: string[];
}

export interface CoverageReport {
  summary: Record<CoverageStatus, number>;
  integrations: IntegrationCoverage[];
  limitations: string[];
}

const COVERAGE_VALUES: CoverageStatus[] = ['PROTECTED', 'UNPROTECTED', 'UNKNOWN'];

export function loadIntegrations(path: string): IntegrationCoverage[] {
  const raw = readJsonFile(path);
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error(`${path}: expected a non-empty array of integrations.`);
  }

  const ids = new Set<string>();
  return raw.map((entry, index) => {
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      throw new Error(`${path}: integration #${index} must be an object.`);
    }
    const value = entry as Record<string, unknown>;
    const integrationId = requiredString(value.integration_id, `integration #${index} integration_id`);
    if (ids.has(integrationId)) throw new Error(`${path}: duplicate integration_id ${integrationId}.`);
    ids.add(integrationId);

    const coverage = value.coverage;
    if (typeof coverage !== 'string' || !COVERAGE_VALUES.includes(coverage as CoverageStatus)) {
      throw new Error(`${path}: integration ${integrationId} has an invalid coverage value.`);
    }
    if (!Array.isArray(value.protected_operations) || !value.protected_operations.every((item) => typeof item === 'string')) {
      throw new Error(`${path}: integration ${integrationId} protected_operations must be a string array.`);
    }

    return {
      integration_id: integrationId,
      tool: requiredString(value.tool, `integration ${integrationId} tool`),
      mode: requiredString(value.mode, `integration ${integrationId} mode`),
      coverage: coverage as CoverageStatus,
      evidence: requiredString(value.evidence, `integration ${integrationId} evidence`),
      protected_operations: value.protected_operations as string[],
    };
  });
}

export function buildCoverageReport(integrations: IntegrationCoverage[]): CoverageReport {
  const summary: Record<CoverageStatus, number> = { PROTECTED: 0, UNPROTECTED: 0, UNKNOWN: 0 };
  for (const integration of integrations) summary[integration.coverage]++;
  return {
    summary,
    integrations,
    limitations: [
      'Coverage describes configured integrations, not a guarantee about every possible execution path.',
      'An agent that holds its own downstream credential can bypass this gateway. Such paths are reported as UNPROTECTED.',
      'Egress enforcement is not implemented in SaaS mode and is not claimed.',
      'UNKNOWN means the system cannot verify the execution path.',
    ],
  };
}

function requiredString(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.length === 0) throw new Error(`${field} must be a non-empty string.`);
  return value;
}
