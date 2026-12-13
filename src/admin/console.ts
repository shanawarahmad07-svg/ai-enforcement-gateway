/**
 * Self-contained operator console for supervised tasks and approvals.
 *
 * The page contains no credentials. The operator pastes an administrator token,
 * which is kept only in `sessionStorage` for the tab and sent in the
 * `Authorization` header of same-origin admin API calls. A per-response nonce
 * keeps the inline script/style under a strict Content-Security-Policy.
 */
export function renderAdminConsole(nonce: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Enforcement Gateway - Operator Console</title>
<style nonce="${nonce}">
  :root { color-scheme: light dark; }
  body { font-family: system-ui, sans-serif; margin: 0; padding: 1.5rem; max-width: 1200px; }
  h1 { font-size: 1.35rem; margin: 0 0 .25rem; }
  p.hint { margin: 0 0 1rem; opacity: .75; font-size: .875rem; }
  fieldset { border: 1px solid #8884; border-radius: 8px; padding: .75rem 1rem; margin-bottom: 1rem; }
  legend { padding: 0 .35rem; font-weight: 600; }
  label { display: inline-block; margin: .25rem 1rem .25rem 0; font-size: .9rem; }
  input, select, button { font: inherit; }
  input[type=text], input[type=password] { padding: .3rem .4rem; min-width: 16rem; }
  button { padding: .35rem .7rem; border-radius: 6px; border: 1px solid #8886; cursor: pointer; }
  button.primary { font-weight: 600; }
  button:disabled { opacity: .5; cursor: not-allowed; }
  #banner { min-height: 1.4rem; margin: .5rem 0 1rem; font-size: .9rem; }
  #banner.error { color: #b00020; }
  #banner.ok { color: #0a6b2d; }
  table { border-collapse: collapse; width: 100%; font-size: .85rem; }
  th, td { border-bottom: 1px solid #8883; padding: .35rem .45rem; text-align: left; vertical-align: top; }
  code { font-size: .8rem; word-break: break-all; }
  .muted { opacity: .7; }
  .row-actions button { margin: 0 .25rem .25rem 0; }
</style>
</head>
<body>
<h1>AI Enforcement Gateway - Operator Console</h1>
<p class="hint">Admin-credential console. The token stays in this browser tab (sessionStorage) and is sent only to this origin. Not an end-user login.</p>

<fieldset>
  <legend>Connection</legend>
  <label>Organization <input id="org" type="text" autocomplete="off" placeholder="org_demo"></label>
  <label>Admin token <input id="token" type="password" autocomplete="off" placeholder="adm_..."></label>
</fieldset>

<div id="banner" role="status" aria-live="polite"></div>

<fieldset>
  <legend>Supervised tasks</legend>
  <button id="load-tasks" class="primary">Load tasks</button>
  <label class="muted">Status
    <select id="task-status">
      <option value="">all</option>
      <option value="active">active</option>
      <option value="completed">completed</option>
      <option value="cancelled">cancelled</option>
    </select>
  </label>
  <table>
    <thead><tr><th>Task</th><th>Agent</th><th>Objective</th><th>Status</th><th>Limits</th><th>Approval actions</th><th>Actions</th></tr></thead>
    <tbody id="tasks"><tr><td colspan="7" class="muted">Not loaded.</td></tr></tbody>
  </table>
</fieldset>

<fieldset>
  <legend>Approvals</legend>
  <button id="load-approvals" class="primary">Load approvals</button>
  <label class="muted">Status
    <select id="approval-status">
      <option value="pending">pending</option>
      <option value="approved">approved</option>
      <option value="rejected">rejected</option>
      <option value="expired">expired</option>
      <option value="consumed">consumed</option>
      <option value="">all</option>
    </select>
  </label>
  <table>
    <thead><tr><th>Approval</th><th>Tool</th><th>Task</th><th>Status</th><th>Recipients</th><th>Subject</th><th>Expires</th><th>Actions</th></tr></thead>
    <tbody id="approvals"><tr><td colspan="8" class="muted">Not loaded.</td></tr></tbody>
  </table>
</fieldset>

<script nonce="${nonce}">
(function () {
  'use strict';
  var orgInput = document.getElementById('org');
  var tokenInput = document.getElementById('token');
  var banner = document.getElementById('banner');
  var tasksBody = document.getElementById('tasks');
  var approvalsBody = document.getElementById('approvals');

  orgInput.value = sessionStorage.getItem('aeg.org') || '';
  tokenInput.value = sessionStorage.getItem('aeg.token') || '';

  function remember() {
    sessionStorage.setItem('aeg.org', orgInput.value.trim());
    sessionStorage.setItem('aeg.token', tokenInput.value.trim());
  }

  function say(message, kind) {
    banner.textContent = message;
    banner.className = kind || '';
  }

  function cell(row, text, tag) {
    var td = document.createElement(tag || 'td');
    td.textContent = text === null || text === undefined || text === '' ? '-' : String(text);
    row.appendChild(td);
    return td;
  }

  function resetRows(tbody, columns, message) {
    tbody.replaceChildren();
    var tr = document.createElement('tr');
    var td = document.createElement('td');
    td.colSpan = columns;
    td.className = 'muted';
    td.textContent = message;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  async function api(path, options) {
    var org = orgInput.value.trim();
    var token = tokenInput.value.trim();
    if (!org) throw new Error('Enter an organization id.');
    if (!token) throw new Error('Enter an administrator token.');
    remember();
    var url = new URL(path, window.location.origin);
    if (!url.searchParams.has('org_id')) url.searchParams.set('org_id', org);
    var init = Object.assign({ method: 'GET', credentials: 'omit' }, options || {});
    init.headers = Object.assign({ authorization: 'Bearer ' + token }, init.headers || {});
    var response = await fetch(url.toString(), init);
    var text = await response.text();
    var body = null;
    try { body = text ? JSON.parse(text) : null; } catch (e) { body = null; }
    if (!response.ok) {
      var code = body && (body.error || body.reason_code) ? (body.error || body.reason_code) : 'HTTP ' + response.status;
      throw new Error(code);
    }
    return body;
  }

  async function loadTasks() {
    say('Loading tasks...');
    try {
      var status = document.getElementById('task-status').value;
      var query = status ? '&status=' + encodeURIComponent(status) : '';
      var body = await api('/v1/admin/supervised-tasks?limit=100' + query);
      var tasks = (body && body.tasks) || [];
      tasksBody.replaceChildren();
      if (!tasks.length) { resetRows(tasksBody, 7, 'No supervised tasks.'); say('', ''); return; }
      tasks.forEach(function (task) {
        var tr = document.createElement('tr');
        cell(tr, task.task_id);
        cell(tr, task.agent_id);
        cell(tr, task.objective);
        cell(tr, task.status);
        var limits = [];
        if (task.max_tool_calls !== null) limits.push('calls<=' + task.max_tool_calls);
        if (task.max_duration_seconds !== null) limits.push('duration<=' + task.max_duration_seconds + 's');
        limits.push('repeat>' + task.repetition_threshold);
        cell(tr, limits.join(', '));
        cell(tr, (task.approval_actions || []).join(', '));
        var actions = cell(tr, '');
        actions.className = 'row-actions';
        if (task.status === 'active') {
          var complete = document.createElement('button');
          complete.textContent = 'Complete';
          complete.addEventListener('click', function () { finishTask(task.task_id, 'completed'); });
          var cancel = document.createElement('button');
          cancel.textContent = 'Cancel';
          cancel.addEventListener('click', function () { finishTask(task.task_id, 'cancelled'); });
          actions.appendChild(complete);
          actions.appendChild(cancel);
        }
        tasksBody.appendChild(tr);
      });
      say('Loaded ' + tasks.length + ' task(s).', 'ok');
    } catch (error) { say(String(error && error.message ? error.message : error), 'error'); }
  }

  async function finishTask(taskId, status) {
    if (!window.confirm('Mark task ' + taskId + ' as ' + status + '?')) return;
    try {
      await api('/v1/admin/supervised-tasks/' + encodeURIComponent(taskId) + '/complete', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ status: status })
      });
      say('Task ' + taskId + ' is ' + status + '.', 'ok');
      await loadTasks();
    } catch (error) { say(String(error && error.message ? error.message : error), 'error'); }
  }

  async function loadApprovals() {
    say('Loading approvals...');
    try {
      var status = document.getElementById('approval-status').value;
      var query = status ? '&status=' + encodeURIComponent(status) : '';
      var body = await api('/v1/admin/approvals?limit=100' + query);
      var approvals = (body && body.approvals) || [];
      approvalsBody.replaceChildren();
      if (!approvals.length) { resetRows(approvalsBody, 8, 'No approvals.'); say('', ''); return; }
      approvals.forEach(function (approval) {
        var summary = approval.summary || {};
        var tr = document.createElement('tr');
        var id = cell(tr, '');
        var code = document.createElement('code');
        code.textContent = approval.approval_id;
        id.appendChild(code);
        cell(tr, approval.tool_name);
        cell(tr, approval.task_id);
        cell(tr, approval.status);
        cell(tr, Array.isArray(summary.to) ? summary.to.join(', ') : summary.to);
        cell(tr, summary.subject);
        cell(tr, approval.expires_at);
        var actions = cell(tr, '');
        actions.className = 'row-actions';
        if (approval.status === 'pending') {
          var approve = document.createElement('button');
          approve.textContent = 'Approve';
          approve.className = 'primary';
          approve.addEventListener('click', function () { decide(approval.approval_id, 'approve'); });
          var reject = document.createElement('button');
          reject.textContent = 'Reject';
          reject.addEventListener('click', function () { decide(approval.approval_id, 'reject'); });
          actions.appendChild(approve);
          actions.appendChild(reject);
        }
        approvalsBody.appendChild(tr);
      });
      say('Loaded ' + approvals.length + ' approval(s).', 'ok');
    } catch (error) { say(String(error && error.message ? error.message : error), 'error'); }
  }

  async function decide(approvalId, decision) {
    var reason = window.prompt((decision === 'approve' ? 'Approve' : 'Reject') + ' ' + approvalId + '. Optional reason:', '') || '';
    try {
      await api('/v1/admin/approvals/' + encodeURIComponent(approvalId) + '/' + decision, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ reason: reason })
      });
      say('Approval ' + approvalId + ' ' + decision + 'd.', 'ok');
      await loadApprovals();
    } catch (error) { say(String(error && error.message ? error.message : error), 'error'); }
  }

  document.getElementById('load-tasks').addEventListener('click', loadTasks);
  document.getElementById('load-approvals').addEventListener('click', loadApprovals);
})();
</script>
</body>
</html>`;
}
