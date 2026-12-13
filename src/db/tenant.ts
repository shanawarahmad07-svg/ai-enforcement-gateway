import type { Database, Query } from './database.ts';

/**
 * Sets the tenant used by the row-level security policies added in migration
 * 005. `SET LOCAL` scopes the value to the current transaction, so a pooled
 * PostgreSQL connection cannot leak one tenant's context into the next request.
 */
export async function setTenantContext(query: Query, orgId: string): Promise<void> {
  await query(`SELECT set_config('aeg.tenant_id', $1, true)`, [orgId]);
}

/**
 * Runs a unit of work with PostgreSQL row-level security pinned to one tenant.
 *
 * The policies are deliberately permissive when `aeg.tenant_id` is unset, so
 * global-admin and migration paths keep working. Code paths that already know
 * an organization should use this wrapper; the database then enforces the same
 * boundary as the application check instead of trusting it alone.
 */
export async function withTenant<T>(
  db: Database,
  orgId: string,
  fn: (query: Query) => Promise<T>,
): Promise<T> {
  return db.transaction(async (query) => {
    await setTenantContext(query, orgId);
    return fn(query);
  });
}
