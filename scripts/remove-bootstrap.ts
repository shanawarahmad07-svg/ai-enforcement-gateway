/**
 * Removes the bootstrap administrator after a durable administrator exists.
 *
 * Usage:
 *   GATEWAY_URL=http://127.0.0.1:4100 \
 *   ADMIN_TOKEN=adm_... \
 *   node scripts/remove-bootstrap.ts
 *
 * ADMIN_TOKEN should be a durable global administrator with
 * admin_credentials:write, not the bootstrap credential itself: revoking the
 * bootstrap invalidates that token for any later step in this run.
 *
 * Run this before removing ADMIN_BOOTSTRAP_TOKEN from the environment. The
 * script revokes every credential whose admin_id is "bootstrap" and exits
 * non-zero if none were found, so a silent no-op cannot look like success.
 */

const gatewayUrl = (process.env.GATEWAY_URL ?? 'http://127.0.0.1:4100').replace(/\/+$/, '');
const token = process.env.ADMIN_TOKEN;

if (!token) {
  console.error('ADMIN_TOKEN is required (a global admin credential with admin_credentials:write).');
  process.exit(2);
}

const headers = { authorization: `Bearer ${token}` };

async function json<T>(response: Response): Promise<T> {
  const text = await response.text();
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error(`Unexpected non-JSON response (HTTP ${response.status}): ${text.slice(0, 200)}`);
  }
}

async function main(): Promise<void> {
  const listResponse = await fetch(`${gatewayUrl}/v1/admin/admin-credentials`, { headers });
  if (!listResponse.ok) {
    throw new Error(`Unable to list administrator credentials: HTTP ${listResponse.status}`);
  }
  const listed = await json<{ credentials: Array<{ credential_id: string; admin_id: string; revoked_at: string | null }> }>(
    listResponse,
  );
  const active = listed.credentials.filter(
    (credential) => credential.admin_id === 'bootstrap' && credential.revoked_at === null,
  );
  if (active.length === 0) {
    throw new Error('No active bootstrap administrator was found. Rotation may already be complete.');
  }

  const revoked: string[] = [];
  for (const credential of active) {
    const response = await fetch(
      `${gatewayUrl}/v1/admin/admin-credentials/${encodeURIComponent(credential.credential_id)}/revoke`,
      { method: 'POST', headers },
    );
    if (!response.ok) {
      throw new Error(`Failed to revoke ${credential.credential_id}: HTTP ${response.status}`);
    }
    revoked.push(credential.credential_id);
  }

  console.log(
    JSON.stringify({
      status: 'BOOTSTRAP_REVOKED',
      revoked_count: revoked.length,
      credential_ids: revoked,
      next_step: 'Remove ADMIN_BOOTSTRAP_TOKEN from the environment and restart the gateway.',
    }),
  );
}

main().catch((error: unknown) => {
  console.error(JSON.stringify({ status: 'FAILED', error: String(error) }));
  process.exit(1);
});
