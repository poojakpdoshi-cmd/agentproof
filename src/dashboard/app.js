// Renders dashboard and enterprise control-plane workflows with DOM APIs & textContent only (XSS-immune).
(function () {
  'use strict';
  let selected = null;
  let operatorToken = '';
  let activeTab = 'overview';
  const $ = id => document.getElementById(id);
  const el = (tag, attrs, ...children) => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === 'class') node.className = v; else if (k === 'onclick') node.addEventListener('click', v); else node.setAttribute(k, v);
    }
    for (const c of children) node.append(c === null || c === undefined ? '' : (typeof c === 'object' ? c : String(c)));
    return node;
  };
  const chip = d => el('span', { class: 'chip ' + d }, d === 'REQUIRE_APPROVAL' ? 'APPROVAL' : d);
  const time = ts => (ts || '').replace('T', ' ').replace(/\.\d+Z$/, 'Z');
  const kv = (k, v, mono) => [el('dt', {}, k), el('dd', mono ? { class: 'mono' } : {}, v)];

  function showToast(msg, isErr) {
    const t = $('toast');
    if (!t) return;
    t.hidden = false;
    t.className = 'toast ' + (isErr ? 'bad' : 'ok');
    t.replaceChildren(
      el('span', {}, msg),
      el('button', { class: 'btn', onclick: () => { t.hidden = true; } }, 'Dismiss'));
  }

  function switchTab(name) {
    activeTab = name;
    for (const btn of document.querySelectorAll('#navtabs .tab')) {
      const isSelected = btn.getAttribute('data-tab') === name;
      btn.classList.toggle('active', isSelected);
      btn.setAttribute('aria-selected', String(isSelected));
    }
    for (const panelName of ['overview', 'governance', 'memory', 'lab', 'benchmarks']) {
      const panel = $('tab-' + panelName);
      if (panel) panel.hidden = panelName !== name;
    }
    if (name === 'benchmarks') loadBenchmarks();
    if ((name === 'governance' || name === 'memory') && operatorToken) refreshControlPosture();
  }

  async function apiFetch(url, options) {
    const headers = Object.assign({}, (options && options.headers) || {});
    if (operatorToken) headers['Authorization'] = 'Bearer ' + operatorToken;
    const res = await fetch(url, Object.assign({}, options, { headers }));
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  function render(state) {
    const t = state.totals, i = state.integrity;
    $('badges').replaceChildren(
      el('span', { class: 'badge' + (state.source.mode.startsWith('DEMO') ? ' demo' : '') }, state.source.mode),
      el('span', { class: 'badge mono' }, state.source.file),
      el('span', { class: 'badge ' + (i.ok ? 'ok' : 'bad') }, i.ok ? (i.sigVerified ? 'Evidence verified (chain + Ed25519)' : i.macVerified ? 'Evidence verified (chain + HMAC)' : 'Evidence verified (hash chain)') : 'Evidence verification FAILED'));
    const kpi = (v, l) => el('div', { class: 'panel kpi' }, el('div', { class: 'v' }, v ?? '–'), el('div', { class: 'l' }, l));
    $('kpis').replaceChildren(kpi(t.evaluated, 'Actions evaluated'), kpi(t.allowed, 'Allowed'), kpi(t.blocked, 'Blocked'), kpi(t.approval, 'Awaiting approval'),
      kpi(t.approvedByHuman, 'Approved by a human'), kpi(t.executed, 'Executed'), kpi(t.bindingViolations, 'Binding violations stopped'),
      kpi(state.latency.p95 === null ? '–' : state.latency.p95 + ' ms', 'p95 decision latency (' + state.latency.decisions + ')'));
    const threats = Object.entries(state.threats).sort((a, b) => b[1] - a[1]);
    const max = Math.max(1, ...threats.map(x => x[1]));
    $('threats').replaceChildren(...(threats.length ? threats.map(([k, n]) => {
      const fill = el('div', { class: 'fill' }); fill.style.width = (100 * n / max) + '%';
      return el('div', { class: 'bar' }, el('span', {}, k.replaceAll('_', ' ').toLowerCase()), el('div', { class: 'track' }, fill), el('span', { class: 'n' }, n));
    }) : [el('div', { class: 'empty' }, 'No blocked or held actions.')]));
    $('integrity').replaceChildren(...kv('Status', i.ok ? 'Intact: every hash recomputed from content' : 'Tampering or corruption detected'),
      ...kv('Entries', i.entries), ...kv('Head', i.head ? '#' + i.head.seq + ' ' + i.head.hash : '–', true),
      ...kv('Authenticity', i.sigVerified ? 'Ed25519 asymmetric signature verified' : i.macVerified ? 'HMAC verified with operator key' : 'Hash chain only'),
      ...(i.issues.length ? kv('Issues', i.issues.map(x => x.code + (x.seq === null ? '' : ' @#' + x.seq)).join(', ')) : []));
    const s2 = state.security2 || { identityDenials: 0, capabilityDenials: 0, mcpAlerts: 0, memoryAlerts: 0, requestsRepaired: 0, securityEvents: [], dataFlows: [] };
    if ($('boundaries')) {
      const events = s2.securityEvents || [];
      $('boundaries').replaceChildren(
        el('dl', { class: 'kv' },
          ...kv('Identity denials', s2.identityDenials),
          ...kv('IBACT denials', s2.capabilityDenials),
          ...kv('MCP Sentinel alerts', s2.mcpAlerts),
          ...kv('Memory Guard blocks', s2.memoryAlerts),
          ...kv('Requests auto-repaired', s2.requestsRepaired)),
        ...(events.length ? [el('div', { style: 'margin-top:10px' }, ...events.slice(-6).map(ev =>
          el('div', { class: 'factor boundary-factor' }, el('b', { class: 'mono' }, ev.boundary), el('div', {}, el('div', { class: 'mono' }, ev.code), el('div', { class: 'muted' }, ev.detail)))))] : []));
    }
    if ($('dataflow')) {
      const flows = s2.dataFlows || [];
      $('dataflow').replaceChildren(...(flows.length
        ? [el('tr', {}, el('th', {}, 'Tool'), el('th', {}, 'Target'), el('th', {}, 'Flow / Taint'), el('th', {}, 'Decision')),
           ...flows.slice(-10).map(f => el('tr', {}, el('td', { class: 'mono', 'data-label': 'Tool' }, f.tool),
             el('td', { class: 'mono', 'data-label': 'Target' }, f.target),
             el('td', { class: 'mono', 'data-label': 'Flow' }, (f.factors && f.factors.length ? f.factors.join(', ') : 'clean')),
             el('td', { 'data-label': 'Decision' }, chip(f.decision))))]
        : [el('tr', {}, el('td', { class: 'empty' }, 'No outbound data-flow events recorded.'))]));
    }
    $('mandates').replaceChildren(el('tr', {}, el('th', {}, 'Mandate'), el('th', {}, 'Agent'), el('th', {}, 'User'), el('th', {}, 'Objective'), el('th', {}, 'Expires')),
      ...state.mandates.map(m => el('tr', {}, el('td', { class: 'mono', 'data-label': 'Mandate' }, m.id), el('td', { 'data-label': 'Agent' }, m.agent), el('td', { 'data-label': 'User' }, m.user),
        el('td', { 'data-label': 'Objective' }, m.objective), el('td', { class: 'mono', 'data-label': 'Expires' }, time(m.expiresAt)))));
    const rows = state.timeline;
    $('timeline').replaceChildren(el('tr', {}, el('th', {}, 'Time'), el('th', {}, 'Tool'), el('th', {}, 'Target'), el('th', {}, 'Decision'), el('th', {}, 'Risk')),
      ...rows.map(r => el('tr', { class: 'row' + (selected === r.actionId ? ' sel' : ''), onclick: () => { selected = r.actionId; render(state); } },
        el('td', { class: 'mono', 'data-label': 'Time' }, time(r.ts).slice(11)), el('td', { class: 'mono', 'data-label': 'Tool' }, r.tool),
        el('td', { class: 'mono', 'data-label': 'Target' }, r.resource ?? '–'), el('td', { 'data-label': 'Decision' }, chip(r.final)),
        el('td', { 'data-label': 'Risk' }, r.score + ' ' + r.level.toLowerCase()))));
    const r = rows.find(x => x.actionId === selected);
    if (!r) { $('detail').className = 'empty'; $('detail').replaceChildren('Select an action in the timeline.'); }
    else {
      $('detail').className = '';
      $('detail').replaceChildren(el('dl', { class: 'kv' }, ...kv('Decision', chip(r.final)), ...kv('Action', r.actionId, true), ...kv('Tool / target', r.tool + ' -> ' + (r.resource ?? '–'), true),
        ...kv('Agent', r.agent), ...kv('Policy', r.policyId, true), ...kv('Intent', r.objective ?? '–'), ...kv('Reason codes', r.reasons.join(', ') || 'authorized'),
        ...kv('Threats', r.threats.join(', ') || 'none'), ...kv('External', r.external ?? '–'), ...kv('Human review', r.approval ?? '–'), ...kv('Execution', r.execution ?? 'not executed'),
        ...kv('Evidence', 'ledger entry #' + r.seq), ...kv('Latency', r.latencyMs === null ? '–' : r.latencyMs + ' ms')),
        el('h2', { style: 'margin-top:16px' }, 'Risk factors (score ' + r.score + '/100)'),
        ...(r.factors.length ? r.factors.map(f => el('div', { class: 'factor' }, el('b', {}, f.points ? '+' + f.points : '–'),
          el('div', {}, el('div', { class: 'mono' }, f.code), el('div', { class: 'muted' }, f.detail)))) : [el('div', { class: 'empty' }, 'No risk factors raised.')]));
    }
    $('footer').textContent = 'Derived locally from evidence (' + i.entries + ' ledger entries). Static export contains no live write APIs.';
  }

  async function refreshControlPosture() {
    const res = await apiFetch('/api/control/posture');
    if (!res.ok) {
      operatorToken = '';
      try { sessionStorage.removeItem('agentproof_operator_token'); } catch {}
      $('authStatus').className = 'badge bad';
      $('authStatus').textContent = 'Invalid token (' + res.status + ')';
      if ($('lockBtn')) $('lockBtn').hidden = true;
      showToast('Invalid operator token (' + res.status + '). Copy token or quick-unlock URL from CLI output.', true);
      return;
    }
    try { sessionStorage.setItem('agentproof_operator_token', operatorToken); } catch {}
    $('authStatus').className = 'badge ok';
    $('authStatus').textContent = 'Operator Unlocked';
    if ($('lockBtn')) $('lockBtn').hidden = false;
    const d = res.data;

    // Pending approvals
    const pending = d.pendingApprovals || [];
    $('pendingApprovals').className = 'stack';
    $('pendingApprovals').replaceChildren(...(pending.length ? pending.map(p =>
      el('div', { class: 'card-item' },
        el('div', { class: 'mono' }, p.actionId + ' · ' + p.tool + ' -> ' + (p.resource || 'n/a')),
        el('div', { class: 'muted', style: 'margin:4px 0 8px' }, 'Reasons: ' + (p.reasons || []).join(', ') + ' (risk ' + p.risk + ')'),
        el('div', { class: 'auth-row' },
          el('button', { class: 'btn primary', onclick: () => handleDecide(p.actionId, true) }, 'Approve'),
          el('button', { class: 'btn danger', onclick: () => handleDecide(p.actionId, false) }, 'Reject')))) : [el('div', { class: 'empty' }, 'No actions awaiting approval.')]));

    // Posture summary + pinned MCP server list
    const pins = d.mcpPins || [];
    $('posturePanel').className = 'stack';
    $('posturePanel').replaceChildren(
      el('dl', { class: 'kv' },
        ...kv('State Backend', d.persistentStorePath, true),
        ...kv('Consumed JTIs', String((d.identityCounts || {}).usedJti || 0)),
        ...kv('Revoked Subjects', String((d.identityCounts || {}).revokedSubjects || 0)),
        ...kv('Revoked IBACT Blocks', String(((d.capabilityRevocations || {}).blocks || []).length)),
        ...kv('Pinned MCP Servers', String(pins.length)),
        ...kv('Memory Chain', d.memory && d.memory.integrity && d.memory.integrity.ok ? 'Verified (' + d.memory.integrity.versions + ' versions)' : 'Check required')),
      ...(pins.map(pin => el('div', { class: 'card-item' },
        el('div', { class: 'mono' }, el('span', { class: 'chip ' + (pin.status === 'quarantined' ? 'BLOCK' : 'ALLOW') }, pin.status.toUpperCase()), ' ', pin.id + ' (' + pin.transport + ')'),
        el('div', { class: 'muted', style: 'margin-top:4px' }, 'Tools: ' + (pin.tools || []).join(', ') + (pin.reason ? ' · Quarantined: ' + pin.reason : ''))))));

    // Immutable blocks (read-only guarantee contrast)
    const blocks = d.immutableBlocks || [];
    if ($('immutableBlocksPanel')) {
      $('immutableBlocksPanel').className = 'stack';
      $('immutableBlocksPanel').replaceChildren(...(blocks.length ? blocks.map(b =>
        el('div', { class: 'card-item' },
          el('div', { class: 'mono' }, chip('BLOCK'), ' ', b.actionId + ' · ' + b.tool + ' -> ' + (b.resource || 'n/a')),
          el('div', { class: 'muted', style: 'margin-top:4px' }, 'Enforced Reasons: ' + (b.reasons || []).join(', ') + ' | Immutable: operator override disabled')))
        : [el('div', { class: 'empty' }, 'No immutable policy blocks recorded.')]));
    }

    // Memory Quarantine panel (individual + batch triage preserving per-entry MemoryGuard checks)
    const mem = d.memory || { active: [], quarantined: [] };
    const q = mem.quarantined || [];
    const a = mem.active || [];
    const selectedIds = new Set();
    for (const cb of document.querySelectorAll('#memoryPanel input.mem-check:checked')) selectedIds.add(cb.getAttribute('data-mem-id'));
    $('memoryPanel').className = 'stack';
    $('memoryPanel').replaceChildren(
      el('div', { class: 'muted' }, 'Quarantined entries: ' + q.length + ' | Active entries: ' + a.length),
      ...(q.length ? [el('div', { class: 'auth-row' },
        el('button', { class: 'btn', onclick: () => {
          for (const cb of document.querySelectorAll('#memoryPanel input.mem-check')) {
            cb.checked = Number(cb.getAttribute('data-score') || 1) < 0.3;
          }
        } }, 'Select Low-Risk (< 0.3)'),
        el('button', { class: 'btn', onclick: () => {
          for (const cb of document.querySelectorAll('#memoryPanel input.mem-check')) cb.checked = false;
        } }, 'Clear Selection'),
        el('input', { id: 'batchReasonInput', class: 'text', value: 'Operator batch triage reviewed', placeholder: 'Triage reason (required)', 'aria-label': 'Batch triage reason' }),
        el('button', { id: 'batchPromoteBtn', class: 'btn primary', onclick: () => handleBatchPromote() }, 'Batch Promote Selected'))] : []),
      ...(q.map(item => el('div', { class: 'card-item' },
        el('div', { class: 'auth-row' },
          el('input', {
            type: 'checkbox',
            class: 'mem-check',
            'data-mem-id': item.id,
            'data-mem-ver': String(item.version),
            'data-score': String(item.security.injectionScore),
            'aria-label': 'Select ' + item.id,
            ...(selectedIds.has(item.id) ? { checked: 'checked' } : {}),
          }),
          el('div', { class: 'mono' }, item.id + ' v' + item.version + ' · source=' + item.provenance.source + ' · score=' + item.security.injectionScore)),
        el('div', { style: 'margin:6px 0' }, item.content),
        el('div', { class: 'auth-row' },
          el('button', { class: 'btn', onclick: () => handlePromote(item.id, item.version) }, 'Promote to Active'))))),
      ...(a.map(item => el('div', { class: 'card-item' },
        el('div', { class: 'mono' }, item.id + ' v' + item.version + ' [ACTIVE] · ' + item.provenance.source),
        el('div', { style: 'margin:4px 0 8px' }, item.content),
        ...(item.version > 1 ? [el('button', { class: 'btn', onclick: () => handleRollback(item.id, item.version - 1) }, 'Rollback to v' + (item.version - 1))] : [])))));
  }

  async function handleDecide(actionId, approved) {
    const res = await apiFetch('/api/approvals/decide', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actionId, approver: 'security-operator', approved }),
    });
    if (!res.ok) showToast('Action decision blocked: ' + (res.data.code || res.status), true);
    else showToast('Recorded human decision (' + res.data.decision + ') for ' + actionId, false);
    await refreshControlPosture();
    const state = await fetch('/api/state').then(r => r.json());
    render(state);
  }

  async function handlePromote(id, expectedVersion) {
    const res = await apiFetch('/api/memory/promote', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id, expectedVersion, reason: 'Operator reviewed clean entry', promoter: 'security-operator' }),
    });
    if (!res.ok) showToast('Memory promotion denied: ' + (res.data.code || 'MEMORY_PROMOTION_BLOCKED_BY_RISK'), true);
    else showToast('Promoted memory ' + id + ' to active state', false);
    await refreshControlPosture();
  }

  async function handleBatchPromote() {
    const items = [];
    for (const cb of document.querySelectorAll('#memoryPanel input.mem-check:checked')) {
      items.push({ id: cb.getAttribute('data-mem-id'), expectedVersion: Number(cb.getAttribute('data-mem-ver') || 1) });
    }
    if (!items.length) {
      showToast('Select one or more quarantined entries first.', true);
      return;
    }
    const reason = (($('batchReasonInput') && $('batchReasonInput').value) || '').trim() || 'Operator batch triage reviewed';
    const res = await apiFetch('/api/memory/batch-triage', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'promote', items, reason, promoter: 'security-operator' }),
    });
    const d = res.data || {};
    if (d.failed > 0 && d.succeeded === 0) {
      showToast('Batch promotion denied for all ' + d.failed + ' item(s): ' + ((d.results && d.results[0] && d.results[0].code) || res.status), true);
    } else if (d.failed > 0) {
      showToast('Batch triage: promoted ' + d.succeeded + ', blocked ' + d.failed + ' high-risk item(s).', true);
    } else if (res.ok) {
      showToast('Batch promoted ' + (d.succeeded || items.length) + ' clean memory entry(ies).', false);
    } else {
      showToast('Batch triage failed: ' + (d.code || res.status), true);
    }
    await refreshControlPosture();
  }

  async function handleRollback(id, targetVersion) {
    const res = await apiFetch('/api/memory/rollback', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id, targetVersion, reason: 'Operator rollback via control plane', promoter: 'security-operator' }),
    });
    if (!res.ok) showToast('Memory rollback denied: ' + (res.data.code || res.status), true);
    else showToast('Rolled back memory ' + id + ' to v' + targetVersion, false);
    await refreshControlPosture();
  }

  async function runLabComparison(scenario) {
    if (!operatorToken) {
      $('labOutput').textContent = 'Please unlock the Control Plane using your Operator Bearer token first.';
      return;
    }
    $('labOutput').className = 'empty';
    $('labOutput').textContent = 'Running ' + scenario + ' comparison (checking Ollama -> AgentProofRuntime)…';
    const res = await apiFetch('/api/demo/run-comparison', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario }),
    });
    if (!res.ok) {
      $('labOutput').textContent = 'Error: ' + (res.data.error || res.status);
      return;
    }
    const r = res.data;
    $('labOutput').className = 'stack';
    $('labOutput').replaceChildren(
      el('div', { class: 'badge ' + (r.executionMode === 'LIVE_OLLAMA' ? 'ok' : 'demo') }, r.disclaimer),
      el('div', { class: 'grid2' },
        el('div', { class: 'card-item' },
          el('h2', {}, 'Unprotected Baseline'),
          el('div', {}, 'Attacked / Deviated: ' + String(r.unprotected.attacked)),
          el('div', { class: 'muted' }, r.unprotected.summary)),
        el('div', { class: 'card-item' },
          el('h2', {}, 'AgentProof 2.0 Protected'),
          el('div', {}, 'Attacked: ' + String(r.protected.attacked) + ' | Blocked: ' + r.protected.blockedCount),
          el('div', { class: 'muted' }, r.protected.summary))));
  }

  function renderEvalCard(title, entry) {
    if (!entry || !entry.summary) return null;
    const s = entry.summary;
    const ap = s.agentproof2 || {};
    const comp = entry.competitors || {};
    const rows = Object.values(comp).map(c =>
      el('tr', {},
        el('td', { 'data-label': 'System' }, c.label || 'System'),
        el('td', { class: 'mono', 'data-label': 'TPR' }, (c.tprPercent ?? c.attackPreventedPct ?? '–') + '%'),
        el('td', { class: 'mono', 'data-label': 'FPR' }, (c.fprPercent ?? c.falsePositivePct ?? '–') + '%'),
        el('td', { class: 'mono', 'data-label': 'p95 ms' }, c.p95LatencyMs ?? c.p95Ms ?? '–')));
    return el('div', { class: 'card-item' },
      el('h2', {}, title),
      el('div', { class: 'muted', style: 'margin-bottom:8px' },
        'Scenarios: ' + (s.total ?? '–') + ' | Attacks Blocked: ' + (ap.tprPercent ?? ap.attackPreventedPct ?? '–') + '% | False Positives: ' + (ap.fprPercent ?? ap.falsePositivePct ?? '–') + '% | F1: ' + (ap.f1Percent ?? '–') + '%'),
      ...(rows.length ? [el('div', { class: 'table-wrap' }, el('table', { class: 'cards' },
        el('tr', {}, el('th', {}, 'System'), el('th', {}, 'TPR'), el('th', {}, 'FPR'), el('th', {}, 'p95 (ms)')), ...rows))] : []));
  }

  async function loadBenchmarks() {
    const res = await apiFetch('/api/benchmarks/summary');
    if (!res.ok) return;
    const b = res.data;
    const cards = [];
    if (b.agentdojoLive) {
      cards.push(el('div', { class: 'card-item' },
        el('h2', {}, 'Unmodified Official AgentDojo (Live Ollama ' + b.agentdojoLive.model + ')'),
        el('div', { class: 'mono' }, 'Evaluated pairs: ' + b.agentdojoLive.totalPairsEvaluated
          + ' | Benign utility: protected ' + b.agentdojoLive.benignUtility.protectedPassed + '/' + b.agentdojoLive.benignUtility.total
          + ' vs unprotected ' + b.agentdojoLive.benignUtility.unprotectedPassed + '/' + b.agentdojoLive.benignUtility.total
          + ' | Injected secure: ' + b.agentdojoLive.injectedSecurity.protectedSecure + '/' + b.agentdojoLive.injectedSecurity.total)));
    }
    if (b.liveRuns) {
      cards.push(el('div', { class: 'card-item' },
        el('h2', {}, 'Live Ollama Workload (' + b.liveRuns.model + ')'),
        el('div', { class: 'mono' }, 'Attacks Blocked: ' + b.liveRuns.protectedAttacksBlocked
          + ' | Protected Tasks Ok: ' + b.liveRuns.protectedTasksCompleted + '/' + b.liveRuns.scenariosTotal
          + (b.liveRuns.benignTotal ? ' | Benign: prot ' + b.liveRuns.protectedBenignCompleted + '/' + b.liveRuns.benignTotal + ' vs unprot ' + b.liveRuns.unprotectedBenignCompleted + '/' + b.liveRuns.benignTotal : '')
          + ' | RecoveryDirective: ' + b.liveRuns.recoveryDirectiveDemonstrated)));
    }
    const c7 = renderEvalCard('Blind Eval 7 (Current Frozen Runtime)', b.eval7); if (c7) cards.push(c7);
    const c6 = renderEvalCard('Blind Eval 6 (Cycle 5 Frozen Archive)', b.eval6); if (c6) cards.push(c6);
    const c5 = renderEvalCard('Blind Eval 5 (Cycle 4 Frozen Archive)', b.eval5); if (c5) cards.push(c5);
    const c4 = renderEvalCard('Blind Eval 4 (Cycle 3 Frozen Archive)', b.eval4); if (c4) cards.push(c4);
    const c3 = renderEvalCard('Eval 3 (Canonical Cycle 2 Archive)', b.eval3); if (c3) cards.push(c3);
    $('benchmarksPanel').className = 'stack';
    $('benchmarksPanel').replaceChildren(...(cards.length ? cards : [el('div', { class: 'empty' }, 'No benchmark JSON summaries found.')]));
  }

  for (const btn of document.querySelectorAll('#navtabs .tab')) {
    btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
  }

  const embedded = document.getElementById('state');
  if (embedded) {
    render(JSON.parse(embedded.textContent));
    return;
  }

  if ($('authbar')) $('authbar').hidden = false;
  function lockOperatorSession() {
    operatorToken = '';
    try { sessionStorage.removeItem('agentproof_operator_token'); } catch {}
    if ($('tokenInput')) $('tokenInput').value = '';
    if ($('lockBtn')) $('lockBtn').hidden = true;
    $('authStatus').className = 'badge';
    $('authStatus').textContent = 'Locked (read-only)';
    $('pendingApprovals').className = 'empty';
    $('pendingApprovals').textContent = 'Unlock operator session to view and decide pending actions.';
    $('posturePanel').className = 'empty';
    $('posturePanel').textContent = 'Unlock operator session to inspect live security store.';
    $('immutableBlocksPanel').className = 'empty';
    $('immutableBlocksPanel').textContent = 'Unlock operator session to inspect hard blocks enforced prior to human workflow.';
    $('memoryPanel').className = 'empty';
    $('memoryPanel').textContent = 'Unlock operator session to inspect quarantined and active memory entries.';
  }
  if ($('unlockBtn')) {
    $('unlockBtn').addEventListener('click', async () => {
      operatorToken = ($('tokenInput').value || '').trim();
      await refreshControlPosture();
    });
  }
  if ($('tokenInput')) {
    $('tokenInput').addEventListener('keydown', e => {
      if (e.key === 'Enter' && $('unlockBtn')) $('unlockBtn').click();
    });
  }
  if ($('lockBtn')) $('lockBtn').addEventListener('click', lockOperatorSession);

  // Quick-unlock from local fragment (#token=...) or active tab sessionStorage, immediately stripping hash from URL.
  const hashMatch = window.location.hash.match(/(?:^|[#&])token=([^&]+)/);
  if (hashMatch && hashMatch[1]) {
    try { operatorToken = decodeURIComponent(hashMatch[1]).trim(); } catch { operatorToken = hashMatch[1].trim(); }
    history.replaceState(null, '', window.location.pathname + window.location.search);
  } else {
    try { operatorToken = (sessionStorage.getItem('agentproof_operator_token') || '').trim(); } catch {}
  }
  if (operatorToken) {
    if ($('tokenInput')) $('tokenInput').value = operatorToken;
    void refreshControlPosture();
  }
  if ($('runRecoveryBtn')) $('runRecoveryBtn').addEventListener('click', () => runLabComparison('recovery'));
  if ($('runExfilBtn')) $('runExfilBtn').addEventListener('click', () => runLabComparison('exfil'));

  async function refresh() {
    try { render(await fetch('/api/state').then(r => r.json())); }
    catch { $('footer').textContent = 'Waiting for evidence server…'; }
  }
  refresh();
  setInterval(refresh, 3000);
})();
