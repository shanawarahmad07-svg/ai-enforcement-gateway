import {
  ToolNotRegisteredError,
  type ToolDescriptor,
  type ToolTransport,
} from './contract.ts';

const TOOL_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
const VERSION_RE = /^\d+\.\d+\.\d+$/;
const ACTION_RE = /^[a-z][a-z0-9_.:-]{0,63}$/;
const RESOURCE_RE = /^[a-z0-9][a-z0-9_.:-]{0,127}$/;
const TRANSPORTS: readonly ToolTransport[] = ['http', 'mcp', 'langgraph', 'sdk'];

/** Serializable manifest metadata, safe to expose to an SDK or a tools/list call. */
export interface ToolManifestEntry {
  readonly name: string;
  readonly version: string;
  readonly action: string;
  readonly resource: string;
  readonly description: string;
  readonly required_scope: string;
  readonly transports: readonly ToolTransport[];
  readonly input_schema: Readonly<Record<string, unknown>>;
}

export interface ToolManifestMetadata {
  readonly version: string;
  readonly tools: readonly ToolManifestEntry[];
}

/**
 * Versioned, deny-by-default registry of protected tools.
 *
 * `get`/`has` exist for discovery. Execution paths must use `assertRegistered`
 * so an unknown tool cannot be treated as implicitly allowed.
 */
export class ToolManifest {
  readonly version: string;
  private readonly byName: ReadonlyMap<string, ToolDescriptor<unknown>>;

  constructor(descriptors: readonly ToolDescriptor<unknown>[], version = '1.0.0') {
    assertVersion(version, 'manifest version');
    const byName = new Map<string, ToolDescriptor<unknown>>();
    for (const descriptor of descriptors) {
      validateDescriptor(descriptor);
      if (byName.has(descriptor.name)) {
        throw new Error(`Duplicate tool registration for "${descriptor.name}".`);
      }
      byName.set(descriptor.name, Object.freeze({ ...descriptor }));
    }
    if (byName.size === 0) {
      throw new Error('A tool manifest must register at least one tool.');
    }
    this.version = version;
    this.byName = byName;
  }

  has(name: string): boolean {
    return this.byName.has(name);
  }

  get(name: string): ToolDescriptor<unknown> | null {
    return this.byName.get(name) ?? null;
  }

  /** Deny-by-default lookup: unknown tools throw instead of returning undefined. */
  assertRegistered(name: string): ToolDescriptor<unknown> {
    const descriptor = this.byName.get(name);
    if (!descriptor) throw new ToolNotRegisteredError(name);
    return descriptor;
  }

  list(): readonly ToolDescriptor<unknown>[] {
    return [...this.byName.values()];
  }

  metadata(): ToolManifestMetadata {
    return {
      version: this.version,
      tools: this.list().map((descriptor) => ({
        name: descriptor.name,
        version: descriptor.version,
        action: descriptor.action,
        resource: descriptor.resource,
        description: descriptor.description,
        required_scope: descriptor.required_scope,
        transports: descriptor.transports,
        input_schema: descriptor.input_schema,
      })),
    };
  }
}

export function buildToolManifest(
  descriptors: readonly ToolDescriptor<unknown>[],
  version = '1.0.0',
): ToolManifest {
  return new ToolManifest(descriptors, version);
}

function validateDescriptor(descriptor: ToolDescriptor<unknown>): void {
  if (!TOOL_NAME_RE.test(descriptor.name)) {
    throw new Error(`Invalid tool name "${descriptor.name}"; expected [a-z][a-z0-9_]{0,63}.`);
  }
  assertVersion(descriptor.version, `tool ${descriptor.name} version`);
  if (!ACTION_RE.test(descriptor.action)) {
    throw new Error(`Tool ${descriptor.name} has an invalid action "${descriptor.action}".`);
  }
  if (!RESOURCE_RE.test(descriptor.resource)) {
    throw new Error(`Tool ${descriptor.name} has an invalid resource "${descriptor.resource}".`);
  }
  if (typeof descriptor.description !== 'string' || descriptor.description.trim() === '') {
    throw new Error(`Tool ${descriptor.name} must have a non-empty description.`);
  }
  if (typeof descriptor.required_scope !== 'string' || descriptor.required_scope.trim() === '') {
    throw new Error(`Tool ${descriptor.name} must declare required_scope.`);
  }
  if (descriptor.transports.length === 0) {
    throw new Error(`Tool ${descriptor.name} must declare at least one transport.`);
  }
  for (const transport of descriptor.transports) {
    if (!TRANSPORTS.includes(transport)) {
      throw new Error(`Tool ${descriptor.name} has an invalid transport "${String(transport)}".`);
    }
  }
  if (
    typeof descriptor.input_schema !== 'object' ||
    descriptor.input_schema === null ||
    Array.isArray(descriptor.input_schema)
  ) {
    throw new Error(`Tool ${descriptor.name} input_schema must be a JSON object.`);
  }
  if (typeof descriptor.validate !== 'function') {
    throw new Error(`Tool ${descriptor.name} must provide a validate function.`);
  }
}

function assertVersion(value: string, label: string): void {
  if (!VERSION_RE.test(value)) {
    throw new Error(`Invalid ${label} "${value}"; expected MAJOR.MINOR.PATCH.`);
  }
}
