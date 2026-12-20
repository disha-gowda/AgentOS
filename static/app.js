// AgentOS Operations Console: strict CSP compliant, safe DOM builders, flat industrial theme.

const PAGES = [
  { id: 'overview', code: '01', label: 'Overview', group: 'Core', title: 'System Overview', sub: 'Live fleet status, resource utilization, and operational alerts.' },
  { id: 'agents', code: '02', label: 'Agents', group: 'Core', title: 'Agent Manager', sub: 'Create, inspect, pause, resume, kill, or terminate agent instances.' },
  { id: 'scheduler', code: '03', label: 'Scheduler', group: 'Core', title: 'Scheduler & Deadlocks', sub: 'Active heapq scheduling policy, resource locks, and Wait-For Graph cycle detection.' },
  { id: 'memory', code: '04', label: 'Memory', group: 'Subsystems', title: 'MemoryOS Explorer', sub: '5-tier hierarchy, SQLite FTS5 BM25 search, LRU/LFU eviction, and compression.' },
  { id: 'timemachine', code: '05', label: 'TimeMachine', group: 'Subsystems', title: 'TimeMachine', sub: 'Deterministic step replay (0 API tokens), checkpoint forks, and side-effect reconciliation.' },
  { id: 'security', code: '06', label: 'Security', group: 'Subsystems', title: 'DataShield Security Center', sub: 'RBAC policy matrix, human approvals, prompt-injection scanner, and audit chain integrity.' },
  { id: 'resources', code: '07', label: 'Resources', group: 'Operations', title: 'Resource Monitor', sub: 'Supervisor and worker CPU/RSS telemetry via psutil, token quotas, and cost accounting.' },
  { id: 'simulator', code: '08', label: 'Faults', group: 'Operations', title: 'Failure Simulator & Benchmarks', sub: 'Controlled fault injection and measured fault-tolerance metrics.' },
  { id: 'audit', code: '09', label: 'Audit Log', group: 'Operations', title: 'Audit Log', sub: 'Paginated SHA-256 hash-chained operational and security events.' },
];

const ROLES = ['finance', 'matcher', 'auditor', 'email', 'privacy', 'research', 'database', 'coding'];
const POLICIES = ['FCFS', 'RR', 'PRIORITY', 'SJF', 'MLFQ', 'COST_AWARE'];

let currentPage = 'overview';
let csrfToken = null;
let state = null;
let matrixData = null;
let approvalsData = [];
let memoryResults = [];
let memoryQuery = '';
let memoryTier = '';
let auditData = { events: [], total: 0, offset: 0, limit: 40 };
let auditKind = '';
let benchmarkData = null;
let policyBenchData = null;
let diffData = null;
let diffLeftId = null;
let diffRightId = null;
let replayData = null;
let replayIdx = 0;
let replayTimer = null;
let replayAgentId = null;
let ws = null;
let toastTimer = null;
let lastRenderKey = '';
const selectedFaults = new Map();

const FAULT_OPTIONS = [
  { id: 'crash', label: 'Crash worker (SIGKILL)' },
  { id: 'network_timeout', label: 'Network disconnect' },
  { id: 'budget_exhaust', label: 'Exhaust budget' },
  { id: 'unauthorized_access', label: 'Unauthorized export' },
  { id: 'prompt_injection', label: 'Prompt injection' },
  { id: 'ambiguous_email', label: 'Ambiguous email crash' },
  { id: 'deadlock', label: 'Deadlock cycle (A/B)' },
  { id: 'memory_pressure', label: 'Memory pressure' },
];

const $ = (sel) => document.querySelector(sel);

function applyTheme(mode) {
  if (mode === 'dark') {
    document.documentElement.setAttribute('data-theme', 'dark');
    $('#theme-btn').textContent = 'Light';
  } else {
    document.documentElement.removeAttribute('data-theme');
    $('#theme-btn').textContent = 'Dark';
  }
}
applyTheme(localStorage.getItem('agentos_theme') || 'light');

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = String(v);
    else if (k === 'widthPct') node.style.width = `${Math.max(0, Math.min(100, Number(v)))}%`;
    else if (k === 'on') {
      for (const [evt, fn] of Object.entries(v)) node.addEventListener(evt, fn);
    } else if (k in node && k !== 'list' && k !== 'form') {
      node[k] = v;
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of (Array.isArray(children) ? children : [children])) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === 'string' || typeof child === 'number' ? document.createTextNode(String(child)) : child);
  }
  return node;
}

function svgEl(tag, attrs = {}, children = []) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  for (const c of children) node.appendChild(c);
  return node;
}

function skeletonView(rows = 4) {
  const strip = el('div', { class: 'skeleton-strip' }, [0, 1, 2, 3].map(() =>
    el('div', { class: 'skeleton-cell' }, [
      el('div', { class: 'skeleton-block skeleton-short' }),
      el('div', { class: 'skeleton-block skeleton-tall' }),
      el('div', { class: 'skeleton-block skeleton-mid' }),
    ]),
  ));
  const rowNodes = Array.from({ length: rows }, (_, i) => el('div', { class: 'skeleton-row' }, [
    el('div', { class: `skeleton-block ${i % 2 === 0 ? 'skeleton-wide' : 'skeleton-mid'}` }),
    el('div', { class: 'skeleton-block' }),
    el('div', { class: 'skeleton-block' }),
    el('div', { class: 'skeleton-block skeleton-short' }),
  ]));
  return el('div', { class: 'skeleton-wrap', 'aria-busy': 'true', 'aria-label': 'Loading' }, [strip, ...rowNodes]);
}

// Disciplined two-ink tag styling (monochrome + single deep pine accent + muted rust for errors)
function tagClass(kind) {
  if (['Running', 'Completed', 'Recovered', 'Approved', 'Approval'].includes(kind)) return 'tag-accent';
  if (['Blocked', 'Denied', 'Crash', 'Failed', 'Deadlock', 'Fault', 'Security'].includes(kind)) return 'tag-danger';
  if (['Waiting', 'Suspended', 'Budget', 'AwaitingApproval', 'Ambiguous', 'Paused'].includes(kind)) return 'tag-dashed';
  if (['Checkpoint', 'Dispatch'].includes(kind)) return 'tag-solid';
  return '';
}

function tag(label, cls = null) {
  return el('span', { class: `tag ${cls !== null ? cls : tagClass(label)}` }, [
    el('span', { class: 'sq' }),
    String(label),
  ]);
}

function fmtTime(ts) {
  if (!ts) return '--:--:--';
  return new Date(ts * 1000).toTimeString().slice(0, 8);
}

function toast(msg, ms = 2800) {
  const t = $('#toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, ms);
}

async function api(path, opts = {}) {
  const method = opts.method || 'GET';
  const init = {
    method,
    credentials: 'same-origin',
    headers: {},
  };
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && csrfToken) {
    init.headers['X-CSRF-Token'] = csrfToken;
  }
  if (opts.body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(opts.body);
  }
  const resp = await fetch(path, init);
  if (resp.status === 401) {
    location.replace('/');
    throw new Error('Session expired');
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.detail || data.error || `HTTP ${resp.status}`);
  return data;
}

function setConn(online, label = null) {
  const b = $('#conn-badge');
  b.className = `aws-conn ${online ? 'aws-conn-ok' : 'aws-conn-bad'}`;
  b.replaceChildren(el('span', { class: 'sq' }), label || (online ? 'Connected' : 'Disconnected'));
}

function openModal(title, contentNode) {
  $('#modal-title').textContent = title;
  $('#modal-body').replaceChildren(contentNode);
  const dlg = $('#modal');
  if (!dlg.open) dlg.showModal();
}

function closeModal() {
  clearInterval(replayTimer);
  replayTimer = null;
  const dlg = $('#modal');
  if (dlg.open) dlg.close();
}

function sparkline(values) {
  const data = values.length ? values : [0, 0];
  const max = Math.max(...data, 1);
  const dark = document.documentElement.getAttribute('data-theme') === 'dark';
  const lineColor = dark ? '#539fe5' : '#0972d3';
  const pts = data.map((v, i) => `${(i * 100) / Math.max(1, data.length - 1)},${18 - (v / max) * 15}`).join(' ');
  return svgEl('svg', { class: 'spark', viewBox: '0 0 100 20', preserveAspectRatio: 'none' }, [
    svgEl('polyline', { points: pts, fill: 'none', stroke: lineColor, 'stroke-width': '1.5' }),
  ]);
}

function metricCell(label, value, sub, series = null) {
  return el('div', { class: 'metric-cell' }, [
    el('div', { class: 'metric-label', text: label }),
    el('div', { class: 'metric-val', text: value }),
    el('div', { class: 'metric-sub', text: sub }),
    series ? sparkline(series) : null,
  ]);
}

function metricStrip(cells) {
  return el('div', { class: 'metric-strip' }, cells);
}

function panel(title, bodyNode, rightNode = null) {
  return el('div', { class: 'panel' }, [
    el('div', { class: 'panel-head' }, [el('h2', { text: title }), rightNode]),
    bodyNode,
  ]);
}

function progressBar(pct, cls = '', wide = false) {
  const clamped = Math.max(0, Math.min(100, Math.round(pct)));
  return el('div', { class: 'progress-wrap' }, [
    el('div', { class: `track ${wide ? 'track-wide' : ''}` }, [el('div', { class: `fill ${cls}`, widthPct: clamped })]),
    el('span', { class: 'mono', text: `${clamped}%` }),
  ]);
}

function makeTable(headers, rows) {
  const thead = el('thead', {}, el('tr', {}, headers.map((h) => el('th', { text: h }))));
  const tbody = el('tbody', {}, rows.length ? rows : [el('tr', {}, [el('td', { colSpan: headers.length, class: 'muted', text: 'No records.' })])]);
  return el('div', { class: 'scroll' }, el('table', {}, [thead, tbody]));
}

function buildNav() {
  const nav = $('#nav');
  const groups = ['Core', 'Subsystems', 'Operations'];
  const nodes = [];
  for (const g of groups) {
    nodes.push(el('div', { class: 'nav-section', text: g }));
    for (const p of PAGES.filter((x) => x.group === g)) {
      nodes.push(el('button', {
        type: 'button',
        class: p.id === currentPage ? 'active' : '',
        on: { click: () => go(p.id) },
      }, [el('span', { class: 'nav-code', text: p.code }), p.label]));
    }
  }
  nav.replaceChildren(...nodes);
}

function updateHeader() {
  const page = PAGES.find((p) => p.id === currentPage);
  $('#crumb').textContent = page.label;
  $('#page-title').textContent = page.title;
  $('#page-sub').textContent = page.sub;

  const actions = $('#page-actions');
  if (currentPage === 'overview' || currentPage === 'agents') {
    actions.replaceChildren(
      el('button', {
        class: 'btn btn-sm',
        type: 'button',
        text: 'Start 5 clean agents',
        on: {
          click: async () => {
            try {
              await api('/api/agents/start-five', { method: 'POST' });
              replayAgentId = null;
              replayData = null;
              selectedFaults.clear();
              toast('Started 5 automating agents');
              await refreshState();
            } catch (e) { toast(e.message); }
          },
        },
      }),
      el('button', {
        class: 'btn btn-sm',
        type: 'button',
        text: 'Guided demo',
        on: {
          click: async () => {
            try {
              await api('/api/demo/guided', { method: 'POST' });
              replayAgentId = null;
              replayData = null;
              diffData = null;
              selectedFaults.clear();
              toast('Guided demo active: 5 incidents ready to inspect and fix');
              await refreshState();
            } catch (e) { toast(e.message); }
          },
        },
      }),
      el('button', { class: 'btn btn-sm', type: 'button', text: 'Fault demo', on: { click: confirmScenario } }),
      el('button', { class: 'btn btn-sm btn-primary', type: 'button', text: 'New agent', on: { click: openCreateAgentModal } }),
    );
  } else {
    actions.replaceChildren();
  }

  const emBtn = $('#emergency-btn');
  if (state?.emergency_stopped) {
    emBtn.textContent = 'Resume system';
    emBtn.className = 'aws-top-btn aws-top-btn-ok';
  } else {
    emBtn.textContent = 'Emergency stop';
    emBtn.className = 'aws-top-btn aws-top-btn-danger';
  }
}

async function go(pageId) {
  currentPage = pageId;
  clearInterval(replayTimer);
  replayTimer = null;
  buildNav();
  updateHeader();

  // Show flat skeleton loader immediately while fetching async tab data
  if (['security', 'memory', 'audit', 'simulator', 'timemachine'].includes(pageId)) {
    $('#view').replaceChildren(skeletonView(4));
  }

  if (pageId === 'security') {
    try {
      matrixData = await api('/api/security/matrix');
      approvalsData = (await api('/api/security/approvals')).approvals;
    } catch (e) { toast(e.message); }
  } else if (pageId === 'memory') {
    await fetchMemory();
  } else if (pageId === 'audit') {
    await fetchAudit(0);
  } else if (pageId === 'simulator') {
    try { benchmarkData = await api('/api/benchmarks'); } catch (e) { toast(e.message); }
  } else if (pageId === 'timemachine' && state?.agents?.length && !replayAgentId) {
    replayAgentId = state.agents[0].id;
    await fetchReplay(replayAgentId);
  }
  renderView(true);
}

// --- Modals ---

function confirmScenario() {
  openModal('Run fault-tolerance scenario', el('div', {}, [
    el('p', { text: 'Starts five isolated agents: Invoice Reader (crashes at step 4), Payment Matcher and Ledger Auditor (compete for ledger lock), Reminder Writer (exhausts token budget), and Privacy Monitor (attempts prohibited export).' }),
    el('p', { class: 'muted', text: 'Existing agents will be archived. Audit history remains in the SHA-256 hash-chained log.' }),
    el('div', { class: 'actions mt-12' }, [
      el('button', {
        class: 'btn btn-primary btn-sm',
        type: 'button',
        text: 'Start scenario',
        on: {
          click: async () => {
            try {
              await api('/api/scenario', { method: 'POST' });
              closeModal();
              replayAgentId = null;
              replayData = null;
              toast('5-agent scenario started');
              await refreshState();
            } catch (e) { toast(e.message); }
          },
        },
      }),
    ]),
  ]));
}

function openCreateAgentModal() {
  const nameIn = el('input', { type: 'text', required: true, maxLength: 40, value: 'Invoice Worker' });
  const roleSel = el('select', {}, ROLES.map((r) => el('option', { value: r, text: r })));
  const totalIn = el('input', { type: 'number', min: 1, max: 100, value: 12, required: true });
  const prioSel = el('select', {}, [
    el('option', { value: '3', text: 'High (3)' }),
    el('option', { value: '2', text: 'Normal (2)', selected: true }),
    el('option', { value: '1', text: 'Low (1)' }),
  ]);
  const budgetIn = el('input', { type: 'number', min: 160, max: 200000, value: 3200, required: true });
  const memIn = el('input', { type: 'number', min: 32, max: 2048, value: 256, required: true });
  const deadlineIn = el('input', { type: 'number', min: 5, max: 86400, placeholder: 'Optional' });
  const modelChk = state?.model ? el('input', { type: 'checkbox' }) : null;

  const form = el('form', {
    class: 'form-grid',
    on: {
      submit: async (ev) => {
        ev.preventDefault();
        const body = {
          name: nameIn.value.trim(),
          role: roleSel.value,
          total: parseInt(totalIn.value, 10),
          priority: parseInt(prioSel.value, 10),
          token_budget: parseInt(budgetIn.value, 10),
          memory_limit_mb: parseInt(memIn.value, 10),
          use_model: Boolean(modelChk?.checked),
        };
        if (deadlineIn.value) body.deadline_seconds = parseInt(deadlineIn.value, 10);
        try {
          await api('/api/agents', { method: 'POST', body });
          closeModal();
          toast('Agent created');
          await refreshState();
        } catch (e) { toast(e.message); }
      },
    },
  }, [
    el('label', {}, ['Agent name', nameIn]),
    el('label', {}, ['Role (RBAC)', roleSel]),
    el('label', {}, ['Steps (1-100)', totalIn]),
    el('label', {}, ['Priority', prioSel]),
    el('label', {}, ['Token budget (160/step)', budgetIn]),
    el('label', {}, ['Memory limit (MB)', memIn]),
    el('label', {}, ['Deadline seconds (optional)', deadlineIn]),
    modelChk ? el('label', { class: 'checkbox-row' }, [modelChk, `Use Ollama model (${state.model})`]) : null,
    el('button', { class: 'btn btn-primary btn-sm', type: 'submit', text: 'Launch agent' }),
  ]);
  openModal('Create agent', form);
}

function openAgentModal(agentId) {
  const a = state?.agents.find((x) => x.id === agentId);
  if (!a) return;
  const actionBtn = (label, op, cls = 'btn btn-sm') => el('button', {
    class: cls,
    type: 'button',
    text: label,
    on: {
      click: async () => {
        try {
          await api('/api/agents/action', { method: 'POST', body: { op, agent_id: a.id } });
          closeModal();
          toast(`${op} applied to ${a.agent_id}`);
          await refreshState();
        } catch (e) { toast(e.message); }
      },
    },
  });

  const inactive = ['Stopped', 'Completed'].includes(a.state);
  const problem = isProblemState(a);
  const fixButtons = problem ? buildFixControls(a, () => closeModal()) : null;

  const breakButtons = !inactive ? el('div', { class: 'fault-btn-row' }, FAULT_OPTIONS.map((f) => el('button', {
    class: 'btn btn-sm btn-danger',
    type: 'button',
    text: f.label,
    on: {
      click: async () => {
        try {
          await api('/api/faults/inject', { method: 'POST', body: { fault: f.id, agent_id: a.id } });
          closeModal();
          toast(`Injected ${f.label} on ${a.agent_id}`);
          await refreshState();
        } catch (e) { toast(e.message); }
      },
    },
  }))) : null;

  const controls = el('div', { class: 'actions my-12' }, [
    !inactive && !problem ? actionBtn('Pause', 'pause') : null,
    a.state === 'Running' ? actionBtn('Kill worker', 'kill', 'btn btn-sm btn-danger') : null,
    !inactive ? actionBtn('Stop', 'stop', 'btn btn-sm btn-danger') : null,
    el('button', {
      class: 'btn btn-sm btn-primary',
      type: 'button',
      text: 'Open in TimeMachine',
      on: {
        click: async () => {
          closeModal();
          replayAgentId = a.id;
          await fetchReplay(a.id);
          go('timemachine');
        },
      },
    }),
  ]);

  const problemBox = problem ? el('div', { class: 'problem-box' }, [
    el('div', {}, [el('strong', { text: `${problemLabel(a)}: ` }), document.createTextNode(a.note)]),
    el('div', { class: 'actions mt-12' }, fixButtons),
  ]) : null;

  openModal(`${a.agent_id} | ${a.name}`, el('div', {}, [
    el('div', { class: 'actions' }, [tag(a.state), el('span', { class: 'muted', text: a.note })]),
    el('p', { class: 'mono muted', text: `Checkpoint ${a.checkpoint_id} | Step ${a.step}/${a.total} | Tokens ${a.tokens_used}/${a.token_budget} ($${a.cost_used_usd.toFixed(4)})` }),
    problemBox,
    controls,
    !inactive ? el('h3', { text: 'Create a problem on this agent' }) : null,
    breakButtons,
    el('h3', { text: 'Agent Control Block (ACB)' }),
    el('pre', { text: JSON.stringify(a, null, 2) }),
  ]));
}

function openEventModal(ev) {
  openModal(`Event #${ev.seq} | ${ev.kind}`, el('div', {}, [
    el('div', { class: 'actions' }, [tag(ev.kind), el('span', { class: 'mono muted', text: fmtTime(ev.time) })]),
    el('p', { text: ev.msg }),
    el('div', { class: 'mono muted', text: `hash: ${ev.event_hash || 'n/a'}` }),
    el('div', { class: 'mono muted', text: `prev: ${ev.prev_hash || 'n/a'}` }),
    el('pre', { text: JSON.stringify(ev, null, 2) }),
  ]));
}

// --- Data fetchers ---

async function refreshState() {
  try {
    state = await api('/api/state');
    setConn(true, state.emergency_stopped ? 'Halted' : 'Healthy');
    updateHeader();
    if (!$('#modal').open) renderView(false);
  } catch {
    setConn(false, 'Offline');
  }
}

async function fetchMemory() {
  const qs = new URLSearchParams({ q: memoryQuery, limit: '50' });
  if (memoryTier) qs.set('tier', memoryTier);
  try {
    const res = await api(`/api/memory?${qs}`);
    memoryResults = res.items;
    if (state) state.memory_stats = res.stats;
  } catch (e) { toast(e.message); }
}

async function fetchAudit(offset = 0) {
  const qs = new URLSearchParams({ limit: String(auditData.limit), offset: String(offset) });
  if (auditKind) qs.set('kind', auditKind);
  try { auditData = await api(`/api/events?${qs}`); } catch (e) { toast(e.message); }
}

async function fetchReplay(agentId) {
  try {
    replayData = await api(`/api/timemachine/replay/${agentId}`);
    replayIdx = Math.max(0, replayData.events.length - 1);
  } catch (e) { toast(e.message); }
}

function downloadJson(obj, filename) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// --- Inline Problem / Fix helpers ---

function isProblemState(a) {
  return ['Suspended', 'Blocked', 'Failed', 'Recovering', 'AwaitingApproval', 'Paused'].includes(a.state);
}

function problemLabel(a) {
  if (a.state === 'Suspended') return 'BUDGET EXHAUSTED';
  if (a.state === 'Blocked') return (a.note || '').toLowerCase().includes('injection') ? 'PROMPT INJECTION' : 'POLICY BLOCKED';
  if (a.state === 'Failed') return 'REPEATED CRASH';
  if (a.state === 'Recovering') return 'AUTO-RECOVERING';
  if (a.state === 'Paused') return 'PAUSED';
  if (a.state === 'AwaitingApproval') {
    const hasAmbig = (state?.ambiguous_ops || []).some((op) => op.agent_id === a.id);
    return hasAmbig ? 'AMBIGUOUS SIDE EFFECT' : 'APPROVAL NEEDED';
  }
  return a.state.toUpperCase();
}

function buildFixControls(a, onDone = null) {
  const finish = async (msg) => {
    toast(msg);
    if (onDone) onDone();
    await refreshState();
  };

  if (a.state === 'AwaitingApproval') {
    const ambig = (state?.ambiguous_ops || []).find((op) => op.agent_id === a.id);
    if (ambig) {
      return el('div', { class: 'actions' }, [
        el('button', {
          class: 'btn btn-sm btn-ok',
          type: 'button',
          text: 'Skip duplicate',
          on: {
            click: async (e) => {
              e.stopPropagation();
              try {
                await api('/api/timemachine/reconcile', { method: 'POST', body: { op_key: ambig.op_key, resolution: 'confirm_executed' } });
                await finish(`Reconciled ${a.agent_id}: duplicate skipped`);
              } catch (err) { toast(err.message); }
            },
          },
        }),
        el('button', {
          class: 'btn btn-sm',
          type: 'button',
          text: 'Safe retry',
          on: {
            click: async (e) => {
              e.stopPropagation();
              try {
                await api('/api/timemachine/reconcile', { method: 'POST', body: { op_key: ambig.op_key, resolution: 'confirm_not_executed' } });
                await finish(`Reconciled ${a.agent_id}: retrying safely`);
              } catch (err) { toast(err.message); }
            },
          },
        }),
      ]);
    }
    const ap = (state?.approvals_pending || []).find((x) => x.agent_id === a.id);
    if (ap) {
      return el('div', { class: 'actions' }, [
        el('button', {
          class: 'btn btn-sm btn-ok',
          type: 'button',
          text: 'Approve',
          on: {
            click: async (e) => {
              e.stopPropagation();
              try {
                await api('/api/security/approvals', { method: 'POST', body: { approval_id: ap.id, decision: 'approve' } });
                await finish(`Approved step for ${a.agent_id}`);
              } catch (err) { toast(err.message); }
            },
          },
        }),
        el('button', {
          class: 'btn btn-sm btn-danger',
          type: 'button',
          text: 'Deny',
          on: {
            click: async (e) => {
              e.stopPropagation();
              try {
                await api('/api/security/approvals', { method: 'POST', body: { approval_id: ap.id, decision: 'deny' } });
                await finish(`Denied step for ${a.agent_id}`);
              } catch (err) { toast(err.message); }
            },
          },
        }),
      ]);
    }
  }

  if (a.state === 'Recovering') {
    return el('button', {
      class: 'btn btn-sm btn-ok',
      type: 'button',
      text: 'Recover now',
      on: {
        click: async (e) => {
          e.stopPropagation();
          try {
            await api('/api/agents/action', { method: 'POST', body: { op: 'recover', agent_id: a.id } });
            await finish(`Restored checkpoint for ${a.agent_id}`);
          } catch (err) { toast(err.message); }
        },
      },
    });
  }

  const label = a.state === 'Suspended'
    ? 'Extend budget & fix'
    : (a.state === 'Blocked' ? 'Clear block & fix' : (a.state === 'Failed' ? 'Restore & retry' : 'Resume'));
  return el('button', {
    class: 'btn btn-sm btn-ok',
    type: 'button',
    text: label,
    on: {
      click: async (e) => {
        e.stopPropagation();
        try {
          await api('/api/agents/action', { method: 'POST', body: { op: 'resume', agent_id: a.id } });
          await finish(`Fixed ${a.agent_id}: resumed`);
        } catch (err) { toast(err.message); }
      },
    },
  });
}

function buildInlineControl(a) {
  if (['Completed', 'Stopped'].includes(a.state)) {
    return el('span', { class: 'mono muted', text: a.state });
  }
  if (isProblemState(a)) {
    return buildFixControls(a);
  }
  const current = selectedFaults.get(a.id) || 'crash';
  const sel = el('select', {
    class: 'fault-select',
    'aria-label': `Select problem for ${a.agent_id}`,
    on: {
      click: (e) => e.stopPropagation(),
      change: (e) => {
        e.stopPropagation();
        selectedFaults.set(a.id, e.target.value);
      },
    },
  }, FAULT_OPTIONS.map((f) => el('option', { value: f.id, text: f.label, selected: f.id === current })));
  const btn = el('button', {
    class: 'btn btn-sm btn-danger',
    type: 'button',
    text: 'Break',
    on: {
      click: async (e) => {
        e.stopPropagation();
        const fault = selectedFaults.get(a.id) || sel.value;
        try {
          await api('/api/faults/inject', { method: 'POST', body: { fault, agent_id: a.id } });
          toast(`Problem injected on ${a.agent_id}: ${fault}`);
          await refreshState();
        } catch (err) { toast(err.message); }
      },
    },
  });
  return el('div', { class: 'actions', on: { click: (e) => e.stopPropagation() } }, [sel, btn]);
}

function renderIncidentsPanel() {
  const incidents = (state?.agents || []).filter(isProblemState);
  if (!incidents.length) {
    return panel(
      'Active incidents (0)',
      el('div', { class: 'panel-body incident-ok', text: '0 active incidents. Use the Problem / Fix column below to inject a failure and resolve it here.' }),
    );
  }
  const rows = incidents.map((a) => el('tr', { class: 'clickable', on: { click: () => openAgentModal(a.id) } }, [
    el('td', {}, [el('strong', { text: a.name }), el('div', { class: 'mono muted', text: `${a.agent_id} / ${a.role}` })]),
    el('td', {}, tag(problemLabel(a), a.state === 'Recovering' ? 'tag-dashed' : 'tag-danger')),
    el('td', { class: 'wrap', text: a.note }),
    el('td', {}, buildFixControls(a)),
  ]));
  return panel(
    `Active incidents (${incidents.length})`,
    makeTable(['Agent', 'Problem', 'What AgentOS detected', 'Fix'], rows),
    el('span', { class: 'incident-count', text: 'ACTION REQUIRED' }),
  );
}

// --- Page renderers ---

function agentRows() {
  return (state?.agents || []).map((a) => {
    const pct = a.total ? (a.step / a.total) * 100 : 0;
    const fillCls = a.state === 'Completed' ? 'fill-accent' : (['Failed', 'Blocked', 'Suspended'].includes(a.state) ? 'fill-danger' : '');
    const cells = [
      el('td', {}, [el('strong', { text: a.name }), el('div', { class: 'mono muted', text: `${a.agent_id} / ${a.role}` })]),
      el('td', {}, tag(a.state)),
      el('td', {}, progressBar(pct, fillCls)),
      el('td', { class: 'mono', text: `${a.tokens_used}/${a.token_budget}` }),
      el('td', { class: 'mono', text: `${(a.cpu_percent || 0).toFixed(1)}% / ${(a.rss_mb || 0).toFixed(0)} MB` }),
      el('td', {}, buildInlineControl(a)),
    ];
    return el('tr', { class: 'clickable', on: { click: () => openAgentModal(a.id) } }, cells);
  });
}

function eventListNode(events) {
  if (!events.length) return el('div', { class: 'panel-body muted', text: 'No events recorded.' });
  return el('div', {}, events.map((e) => el('div', { class: 'event-row', on: { click: () => openEventModal(e) } }, [
    el('span', { class: 'mono muted', text: fmtTime(e.time) }),
    el('span', { class: 'mono muted', text: (e.event_hash || '').slice(0, 10) }),
    el('span', {}, tag(e.kind)),
    el('span', { class: 'mono', text: e.snapshot?.agent_id || `AGT-${String(e.agent_id).padStart(3, '0')}` }),
    el('span', { class: 'event-msg', text: e.msg }),
  ])));
}

function renderOverview() {
  const s = state;
  const r = s.resources || {};
  const H = s.history || [];
  const activeCount = s.agents.filter((a) => a.state === 'Running').length;
  const totalTok = s.agents.reduce((acc, a) => acc + a.tokens_used, 0);
  const totalCost = s.agents.reduce((acc, a) => acc + (a.cost_used_usd || 0), 0);

  const strip = metricStrip([
    metricCell('Active workers', `${activeCount} / ${s.max_workers}`, `${s.agents.length} total agents`, H.map((x) => x[0])),
    metricCell('Supervisor CPU', `${r.supervisor_cpu_percent ?? 0}%`, `Workers: ${r.workers_cpu_percent ?? 0}%`, H.map((x) => x[4] || 0)),
    metricCell('Memory (RSS)', `${r.supervisor_ram_mb ?? 0} MB`, `Host: ${r.system_ram_percent ?? 0}%`, H.map((x) => x[5] || 0)),
    metricCell('Token usage', totalTok.toLocaleString(), `Est. $${totalCost.toFixed(4)}`, H.map((x) => x[2])),
    metricCell('Policy blocks', String(s.security_stats.blocked_count), `${s.security_stats.approvals_pending} pending`),
    metricCell('Deadlocks', String(s.deadlocks_resolved), `Policy: ${s.scheduler_policy}`),
  ]);

  const incidents = renderIncidentsPanel();
  const fleet = panel('Agent fleet (break or fix inline)', makeTable(['Agent', 'Status', 'Progress', 'Tokens', 'CPU / RAM', 'Problem / Fix'], agentRows()),
    el('button', { class: 'btn btn-sm', type: 'button', text: 'View all', on: { click: () => go('agents') } }));

  const recent = panel('Recent events', eventListNode(s.events.slice(0, 10)),
    el('button', { class: 'btn btn-sm', type: 'button', text: 'Audit log', on: { click: () => go('audit') } }));

  return el('div', {}, [strip, incidents, fleet, recent]);
}

function renderAgents() {
  return el('div', {}, [
    renderIncidentsPanel(),
    panel(
      `Fleet (${state.agents.length})`,
      makeTable(['Agent', 'Status', 'Progress', 'Tokens', 'CPU / RAM', 'Problem / Fix'], agentRows()),
    ),
  ]);
}

function renderWfgSvg(wfg) {
  const held = wfg?.held || {};
  const waiting = wfg?.waiting || {};
  const nodeIds = Array.from(new Set([...Object.keys(held), ...Object.keys(waiting)]));
  if (!nodeIds.length) {
    return el('div', { class: 'panel-body muted', text: 'No active resource locks or wait edges. Trigger a deadlock in Failure Simulator to inspect cycle detection.' });
  }
  const dark = document.documentElement.getAttribute('data-theme') === 'dark';
  const boxFill = dark ? '#1b2738' : '#fcfcfd';
  const boxStroke = dark ? '#539fe5' : '#0972d3';
  const textMain = dark ? '#e9ebed' : '#16191f';
  const textMuted = dark ? '#8d99a8' : '#5f6b7a';
  const edgeCol = dark ? '#ff7a61' : '#d13212';

  const children = [];
  const pos = {};
  nodeIds.forEach((id, i) => {
    pos[id] = { x: 96 + (i * 150) % 520, y: i % 2 === 0 ? 58 : 124 };
  });
  for (const e of (wfg.edges || [])) {
    const p1 = pos[String(e.from)];
    const p2 = pos[String(e.to)];
    if (!p1 || !p2) continue;
    children.push(svgEl('line', { x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y, stroke: edgeCol, 'stroke-width': 1.6 }));
    children.push(svgEl('text', { x: (p1.x + p2.x) / 2, y: (p1.y + p2.y) / 2 - 6, fill: edgeCol, 'font-size': 11, 'font-family': 'Consolas, monospace', 'text-anchor': 'middle' }, [document.createTextNode(e.resource)]));
  }
  for (const id of nodeIds) {
    const p = pos[id];
    const lbl = `AGT-${String(id).padStart(3, '0')}`;
    const resTxt = (held[id] || []).join(',');
    children.push(svgEl('rect', { x: p.x - 48, y: p.y - 20, width: 96, height: 40, fill: boxFill, stroke: boxStroke }));
    children.push(svgEl('text', { x: p.x, y: p.y - 2, fill: textMain, 'font-size': 11.5, 'font-weight': 700, 'font-family': 'Consolas, monospace', 'text-anchor': 'middle' }, [document.createTextNode(lbl)]));
    children.push(svgEl('text', { x: p.x, y: p.y + 12, fill: textMuted, 'font-size': 10, 'font-family': 'Consolas, monospace', 'text-anchor': 'middle' }, [document.createTextNode(resTxt || 'idle')]));
  }
  return el('div', { class: 'panel-body' }, svgEl('svg', { class: 'wfg-svg', viewBox: '0 0 640 180' }, children));
}

function renderScheduler() {
  const polSel = el('select', {
    on: {
      change: async (e) => {
        try {
          await api('/api/scheduler/policy', { method: 'POST', body: { policy: e.target.value } });
          toast(`Scheduler set to ${e.target.value}`);
          await refreshState();
        } catch (err) { toast(err.message); }
      },
    },
  }, POLICIES.map((p) => el('option', { value: p, text: p, selected: p === state.scheduler_policy })));

  const qRows = state.agents.map((a) => el('tr', {}, [
    el('td', { text: `${a.name} (${a.agent_id})` }),
    el('td', {}, tag(a.state)),
    el('td', { class: 'mono', text: `P${a.priority} / Q${a.queue_level}` }),
    el('td', { class: 'mono', text: String(a.age) }),
    el('td', { class: 'mono', text: `${a.estimated_step_ms} ms` }),
    el('td', { class: 'mono', text: a.held_resource || '-' }),
    el('td', { class: 'mono', text: a.waiting_resource || '-' }),
  ]));

  const dlRows = (state.deadlock_history || []).map((d) => el('tr', {}, [
    el('td', { class: 'mono', text: fmtTime(d.ts) }),
    el('td', { class: 'wrap mono', text: d.cycle_desc }),
    el('td', {}, tag(`Preempted ${d.victim_code}`, 'tag-danger')),
  ]));

  const benchBtn = el('button', {
    class: 'btn btn-sm btn-primary',
    type: 'button',
    text: 'Run policy benchmark',
    on: {
      click: async () => {
        try {
          policyBenchData = await api('/api/scheduler/benchmark');
          toast('Benchmarked all 6 scheduling policies');
          renderView(true);
        } catch (e) { toast(e.message); }
      },
    },
  });

  const benchBody = policyBenchData
    ? makeTable(
      ['Policy', 'Makespan (ticks)', 'Avg wait', 'Max wait', 'Avg turnaround', 'Heap overhead (us)', 'Starvation'],
      policyBenchData.results.map((r) => el('tr', {}, [
        el('td', { class: 'mono' }, [r.policy === state.scheduler_policy ? tag(`${r.policy} (active)`, 'tag-accent') : document.createTextNode(r.policy)]),
        el('td', { class: 'mono', text: String(r.makespan_ticks) }),
        el('td', { class: 'mono', text: String(r.avg_wait_ticks) }),
        el('td', { class: 'mono', text: String(r.max_wait_ticks) }),
        el('td', { class: 'mono', text: String(r.avg_turnaround_ticks) }),
        el('td', { class: 'mono', text: String(r.avg_overhead_us) }),
        el('td', {}, tag(r.starvation_risk, r.starvation_risk === 'High' ? 'tag-danger' : (r.starvation_risk === 'Low' ? 'tag-accent' : 'tag-dashed'))),
      ])),
    )
    : el('div', { class: 'panel-body muted', text: 'Click Run policy benchmark to compare all 6 heapq policies on an identical 5-agent workload.' });

  return el('div', {}, [
    panel('Active scheduling policy', el('div', { class: 'panel-body actions' }, [
      el('span', { class: 'muted', text: 'Algorithm (heapq):' }),
      polSel,
      el('span', { class: 'mono muted', text: `Running ${state.agents.filter((a) => a.state === 'Running').length}/${state.max_workers} | Deadlocks resolved ${state.deadlocks_resolved}` }),
      el('button', {
        class: 'btn btn-sm btn-danger',
        type: 'button',
        text: 'Inject deadlock',
        on: {
          click: async () => {
            try {
              const r = await api('/api/faults/inject', { method: 'POST', body: { fault: 'deadlock' } });
              toast(`Cycle resolved, preempted ${r.resolved?.victim_code}`);
              await refreshState();
            } catch (e) { toast(e.message); }
          },
        },
      }),
    ])),
    panel('Policy benchmark comparison (5-agent workload)', benchBody, benchBtn),
    panel('Queue and resource locks', makeTable(['Agent', 'State', 'Prio / MLFQ', 'Age', 'Est. step', 'Held', 'Waiting'], qRows)),
    panel('Wait-For Graph', renderWfgSvg(state.wfg)),
    panel('Deadlock resolutions', makeTable(['Time', 'Cycle', 'Action'], dlRows)),
  ]);
}

function renderMemory() {
  const ms = state.memory_stats;
  const strip = metricStrip([
    metricCell('Entries', String(ms.total_entries), `Policy: ${ms.eviction_policy}`),
    metricCell('Evictions / expired', `${ms.evictions} / ${ms.expirations}`, `${ms.summarized} summaries`),
    metricCell('FTS5 hits / misses', `${ms.hits} / ${ms.misses}`, 'BM25 ranking'),
    metricCell('Tokens saved', String(ms.tokens_saved), 'Compression'),
  ]);

  const searchIn = el('input', { type: 'search', placeholder: 'FTS5 search memories...', value: memoryQuery });
  const tierSel = el('select', {}, [
    el('option', { value: '', text: 'All tiers', selected: memoryTier === '' }),
    ...['working', 'short_term', 'long_term', 'shared', 'persistent'].map((t) => el('option', { value: t, text: t, selected: memoryTier === t })),
  ]);
  const policySel = el('select', {
    on: {
      change: async (e) => {
        try {
          await api('/api/memory/policy', { method: 'POST', body: { policy: e.target.value } });
          toast(`Eviction policy: ${e.target.value}`);
          await fetchMemory();
          renderView(true);
        } catch (err) { toast(err.message); }
      },
    },
  }, ['LRU', 'LFU'].map((p) => el('option', { value: p, text: `Evict: ${p}`, selected: p === ms.eviction_policy })));

  const controls = el('div', { class: 'panel-body-tight inline-form' }, [
    searchIn,
    tierSel,
    el('button', {
      class: 'btn btn-primary btn-sm',
      type: 'button',
      text: 'Search',
      on: {
        click: async () => {
          memoryQuery = searchIn.value;
          memoryTier = tierSel.value;
          await fetchMemory();
          renderView(true);
        },
      },
    }),
    policySel,
    el('button', {
      class: 'btn btn-sm',
      type: 'button',
      text: 'Compress first agent',
      on: {
        click: async () => {
          try {
            const first = state.agents[0];
            if (!first) return;
            const res = await api(`/api/memory/compress/${first.id}`, { method: 'POST' });
            toast(`Compressed ${res.compressed} entries (saved ${res.tokens_saved} tokens)`);
            await fetchMemory();
            renderView(true);
          } catch (e) { toast(e.message); }
        },
      },
    }),
  ]);

  const memIn = el('input', { type: 'text', placeholder: 'Write memory entry (PII and API keys are masked automatically)...' });
  const writeTier = el('select', {}, ['short_term', 'long_term', 'shared', 'persistent'].map((t) => el('option', { value: t, text: t })));
  const addBar = el('div', { class: 'panel-body inline-form' }, [
    memIn,
    writeTier,
    el('button', {
      class: 'btn btn-sm',
      type: 'button',
      text: 'Write',
      on: {
        click: async () => {
          if (!memIn.value.trim()) return;
          try {
            const r = await api('/api/memory', { method: 'POST', body: { tier: writeTier.value, content: memIn.value, importance: 3 } });
            toast(`Stored (${r.entry.redacted_count} values masked)`);
            memIn.value = '';
            await fetchMemory();
            renderView(true);
          } catch (e) { toast(e.message); }
        },
      },
    }),
  ]);

  const rows = memoryResults.map((m) => el('tr', {}, [
    el('td', { class: 'mono', text: `#${m.id}` }),
    el('td', {}, tag(m.tier, '')),
    el('td', { class: 'mono', text: m.agent_id ? `AGT-${String(m.agent_id).padStart(3, '0')}` : 'shared' }),
    el('td', { class: 'wrap', text: m.content }),
    el('td', { class: 'mono', text: `${m.token_est} / x${m.access_count}` }),
    el('td', { class: 'mono', text: m.redacted_count ? `${m.redacted_count} masked` : '-' }),
  ]));

  return el('div', {}, [
    strip,
    panel('Search and write', el('div', {}, [controls, addBar])),
    panel(`Entries (${memoryResults.length})`, makeTable(['ID', 'Tier', 'Owner', 'Content', 'Tokens / hits', 'Masking'], rows)),
  ]);
}

function renderTimeMachine() {
  const tm = state.timemachine_stats;
  const strip = metricStrip([
    metricCell('Checkpoints', String(tm.checkpoints_saved), 'SQLite WAL'),
    metricCell('Committed ops', String(tm.committed_ops), 'Idempotency ledger'),
    metricCell('Duplicates prevented', String(tm.duplicates_prevented), `${tm.ambiguous_ops} pending`),
    metricCell('Replay tokens avoided', String(tm.tokens_saved_by_replay), `${tm.replays_executed} replays`),
  ]);

  const agentSel = el('select', {
    on: {
      change: async (e) => {
        replayAgentId = parseInt(e.target.value, 10);
        await fetchReplay(replayAgentId);
        renderView(true);
      },
    },
  }, state.agents.map((a) => el('option', { value: String(a.id), text: `${a.name} (${a.agent_id})`, selected: a.id === replayAgentId })));

  let replayBody;
  if (!replayData || !replayData.events.length) {
    replayBody = el('div', { class: 'panel-body muted', text: 'Select an agent and click Load replay to scrub recorded execution history without running workers.' });
  } else {
    const ev = replayData.events[Math.min(replayIdx, replayData.events.length - 1)];
    const slider = el('input', {
      type: 'range',
      class: 'range-full',
      min: 0,
      max: Math.max(0, replayData.events.length - 1),
      value: replayIdx,
      on: {
        input: (e) => {
          replayIdx = parseInt(e.target.value, 10);
          renderView(true);
        },
      },
    });
    const forkStep = ev.snapshot?.step ?? 0;
    replayBody = el('div', { class: 'panel-body' }, [
      el('div', { class: 'actions' }, [
        tag('Deterministic / 0 tokens', 'tag-accent'),
        el('span', { class: 'mono muted', text: `Frame ${replayIdx + 1}/${replayData.events.length}` }),
        tag(ev.kind),
        el('span', { text: ev.msg }),
      ]),
      slider,
      el('div', { class: 'actions' }, [
        el('button', { class: 'btn btn-sm', type: 'button', text: 'Previous', on: { click: () => { replayIdx = Math.max(0, replayIdx - 1); renderView(true); } } }),
        el('button', {
          class: 'btn btn-sm btn-primary',
          type: 'button',
          text: replayTimer ? 'Pause' : 'Play',
          on: {
            click: () => {
              if (replayTimer) {
                clearInterval(replayTimer);
                replayTimer = null;
              } else {
                if (replayIdx >= replayData.events.length - 1) replayIdx = 0;
                replayTimer = setInterval(() => {
                  if (replayIdx < replayData.events.length - 1) {
                    replayIdx += 1;
                    renderView(true);
                  } else {
                    clearInterval(replayTimer);
                    replayTimer = null;
                    renderView(true);
                  }
                }, 650);
              }
              renderView(true);
            },
          },
        }),
        el('button', { class: 'btn btn-sm', type: 'button', text: 'Next', on: { click: () => { replayIdx = Math.min(replayData.events.length - 1, replayIdx + 1); renderView(true); } } }),
        el('button', {
          class: 'btn btn-sm',
          type: 'button',
          text: `Fork at step ${forkStep}`,
          on: {
            click: async () => {
              try {
                const res = await api('/api/timemachine/fork', { method: 'POST', body: { agent_id: replayAgentId, checkpoint_step: forkStep } });
                toast(`Forked ${res.agent.agent_id} at step ${forkStep}`);
                await refreshState();
              } catch (e) { toast(e.message); }
            },
          },
        }),
      ]),
      el('pre', { text: JSON.stringify(ev, null, 2) }),
    ]);
  }

  const ambigRows = (state.ambiguous_ops || []).map((op) => el('tr', {}, [
    el('td', { class: 'mono', text: op.op_key }),
    el('td', { text: op.tool }),
    el('td', { class: 'mono', text: `step ${op.step}` }),
    el('td', { class: 'actions' }, [
      el('button', {
        class: 'btn btn-sm btn-ok',
        type: 'button',
        text: 'Already executed (skip)',
        on: {
          click: async () => {
            try {
              await api('/api/timemachine/reconcile', { method: 'POST', body: { op_key: op.op_key, resolution: 'confirm_executed' } });
              toast('Duplicate execution prevented');
              await refreshState();
            } catch (e) { toast(e.message); }
          },
        },
      }),
      el('button', {
        class: 'btn btn-sm',
        type: 'button',
        text: 'Not executed (retry)',
        on: {
          click: async () => {
            try {
              await api('/api/timemachine/reconcile', { method: 'POST', body: { op_key: op.op_key, resolution: 'confirm_not_executed' } });
              toast('Marked safe to retry');
              await refreshState();
            } catch (e) { toast(e.message); }
          },
        },
      }),
    ]),
  ]));

  const leftId = diffLeftId || state.agents[0]?.id;
  const rightId = diffRightId || state.agents[1]?.id || leftId;
  const leftSel = el('select', { on: { change: (e) => { diffLeftId = parseInt(e.target.value, 10); } } },
    state.agents.map((a) => el('option', { value: String(a.id), text: `${a.agent_id} (${a.name})`, selected: a.id === leftId })));
  const rightSel = el('select', { on: { change: (e) => { diffRightId = parseInt(e.target.value, 10); } } },
    state.agents.map((a) => el('option', { value: String(a.id), text: `${a.agent_id} (${a.name})`, selected: a.id === rightId })));
  const diffControls = el('div', { class: 'actions' }, [
    leftSel,
    el('span', { class: 'mono muted', text: 'vs' }),
    rightSel,
    el('button', {
      class: 'btn btn-sm btn-primary',
      type: 'button',
      text: 'Compare diff',
      on: {
        click: async () => {
          const l = diffLeftId || state.agents[0]?.id;
          const r = diffRightId || state.agents[1]?.id || l;
          if (!l || !r) return;
          try {
            diffData = await api(`/api/timemachine/diff?left_id=${l}&right_id=${r}`);
            toast('Checkpoint diff loaded');
            renderView(true);
          } catch (e) { toast(e.message); }
        },
      },
    }),
  ]);
  const diffBody = diffData
    ? el('div', {}, [
      metricStrip([
        metricCell('Matched', String(diffData.summary.matched), 'Identical outputs'),
        metricCell('Diverged', String(diffData.summary.diverged), 'Different outputs'),
        metricCell('Only left', String(diffData.summary.only_left), `AGT-${String(diffData.left_id).padStart(3, '0')}`),
        metricCell('Only right', String(diffData.summary.only_right), `AGT-${String(diffData.right_id).padStart(3, '0')}`),
      ]),
      makeTable(
        ['Step', 'Status', 'Left response', 'Right response'],
        diffData.steps.map((s) => el('tr', {}, [
          el('td', { class: 'mono', text: String(s.step) }),
          el('td', {}, tag(s.status, s.status === 'diverged' ? 'tag-danger' : (s.status === 'matched' ? 'tag-accent' : 'tag-dashed'))),
          el('td', { class: 'wrap mono', text: s.left_response === null ? '-' : JSON.stringify(s.left_response) }),
          el('td', { class: 'wrap mono', text: s.right_response === null ? '-' : JSON.stringify(s.right_response) }),
        ])),
      ),
    ])
    : el('div', { class: 'panel-body muted', text: 'Select two agents (for example, an original run and its fork) and click Compare diff.' });

  return el('div', {}, [
    strip,
    panel('Replay and checkpoint fork', replayBody, el('div', { class: 'actions' }, [
      agentSel,
      el('button', {
        class: 'btn btn-sm btn-primary',
        type: 'button',
        text: 'Load replay',
        on: {
          click: async () => {
            if (replayAgentId) await fetchReplay(replayAgentId);
            renderView(true);
          },
        },
      }),
    ])),
    panel('Side-by-side checkpoint diff', diffBody, diffControls),
    panel('Reconciliation queue (ambiguous side effects)', makeTable(['Operation key', 'Tool', 'Step', 'Resolution'], ambigRows)),
  ]);
}

function renderSecurity() {
  const ss = state.security_stats;
  const strip = metricStrip([
    metricCell('Policy blocks', String(ss.blocked_count), 'RBAC / injection / hard deny'),
    metricCell('Injection alerts', String(ss.injection_alerts), 'Heuristic payload guard'),
    metricCell('Values masked', String(ss.redactions_total), 'PII and credentials'),
    metricCell('Active sessions', String(ss.active_sessions ?? 1), `${ss.auth_failures ?? 0} failed logins`),
  ]);

  const apRows = (approvalsData || []).filter((x) => x.status === 'pending').map((ap) => el('tr', {}, [
    el('td', { class: 'mono', text: `AGT-${String(ap.agent_id).padStart(3, '0')}` }),
    el('td', { text: ap.tool }),
    el('td', { class: 'mono', text: `step ${ap.step}` }),
    el('td', { class: 'wrap', text: ap.reason }),
    el('td', { class: 'actions' }, [
      el('button', {
        class: 'btn btn-sm btn-ok',
        type: 'button',
        text: 'Approve',
        on: {
          click: async () => {
            try {
              await api('/api/security/approvals', { method: 'POST', body: { approval_id: ap.id, decision: 'approve' } });
              approvalsData = (await api('/api/security/approvals')).approvals;
              toast('Operation approved');
              await refreshState();
            } catch (e) { toast(e.message); }
          },
        },
      }),
      el('button', {
        class: 'btn btn-sm btn-danger',
        type: 'button',
        text: 'Deny',
        on: {
          click: async () => {
            try {
              await api('/api/security/approvals', { method: 'POST', body: { approval_id: ap.id, decision: 'deny' } });
              approvalsData = (await api('/api/security/approvals')).approvals;
              toast('Operation denied');
              await refreshState();
            } catch (e) { toast(e.message); }
          },
        },
      }),
    ]),
  ]));

  const scanText = el('textarea', { placeholder: 'Paste untrusted payload to test prompt-injection scoring and PII redaction...' });
  const scanOut = el('pre', { text: 'No scan run yet.' });
  const scannerBody = el('div', { class: 'panel-body form-grid' }, [
    scanText,
    el('div', { class: 'actions' }, [
      el('button', {
        class: 'btn btn-primary btn-sm',
        type: 'button',
        text: 'Scan payload',
        on: {
          click: async () => {
            if (!scanText.value.trim()) return;
            try {
              const res = await api('/api/security/scan', { method: 'POST', body: { text: scanText.value } });
              scanOut.textContent = JSON.stringify(res, null, 2);
            } catch (e) { toast(e.message); }
          },
        },
      }),
      el('button', {
        class: 'btn btn-sm',
        type: 'button',
        text: 'Verify audit chain',
        on: {
          click: async () => {
            try {
              const res = await api('/api/security/verify-audit');
              scanOut.textContent = JSON.stringify(res, null, 2);
              toast(res.valid ? `Audit chain valid (${res.checked} rows)` : `Tampering detected at #${res.broken_seq}`);
            } catch (e) { toast(e.message); }
          },
        },
      }),
    ]),
    scanOut,
  ]);

  let matrixPanel;
  if (matrixData) {
    const hdr = ['Tool', ...matrixData.roles];
    const rows = matrixData.tools.map((tool) => el('tr', {}, [
      el('td', { class: 'mono', text: tool }),
      ...matrixData.roles.map((r) => {
        const val = matrixData.matrix[r][tool];
        if (val === 'allow') return el('td', { class: 'matrix-allow', text: 'ALLOW' });
        if (val === 'approval') return el('td', { class: 'matrix-approval', text: 'APPROVE' });
        if (val === 'hard_deny') return el('td', { class: 'matrix-hard', text: 'DENY*' });
        return el('td', { class: 'matrix-deny', text: '-' });
      }),
    ]));
    matrixPanel = panel('RBAC permission matrix', makeTable(hdr, rows));
  } else {
    matrixPanel = skeletonView(3);
  }

  return el('div', {}, [
    strip,
    panel('Pending approvals', makeTable(['Agent', 'Tool', 'Step', 'Reason', 'Decision'], apRows)),
    panel('Payload scanner and audit integrity', scannerBody),
    matrixPanel,
  ]);
}

function renderResources() {
  const r = state.resources;
  // Full-width structured meter table (replaces 3-cards-in-a-row layout)
  const sysRows = [
    el('tr', {}, [
      el('td', { text: 'Host CPU' }),
      el('td', {}, progressBar(r.system_cpu_percent, r.system_cpu_percent > 80 ? 'fill-danger' : 'fill-accent', true)),
      el('td', { class: 'mono', text: `Supervisor ${r.supervisor_cpu_percent}% | Workers ${r.workers_cpu_percent}%` }),
    ]),
    el('tr', {}, [
      el('td', { text: 'Host memory' }),
      el('td', {}, progressBar(r.system_ram_percent, r.system_ram_percent > 85 ? 'fill-danger' : '', true)),
      el('td', { class: 'mono', text: `${r.system_ram_used_mb} / ${r.system_ram_total_mb} MB` }),
    ]),
    el('tr', {}, [
      el('td', { text: 'Supervisor RSS' }),
      el('td', {}, progressBar(Math.min(100, (r.supervisor_ram_mb / 512) * 100), 'fill-accent', true)),
      el('td', { class: 'mono', text: `${r.supervisor_ram_mb} MB | ${r.threads} threads | Up ${r.uptime_s}s` }),
    ]),
  ];

  const rows = state.agents.map((a) => {
    const budgetPct = a.token_budget ? (a.tokens_used / a.token_budget) * 100 : 0;
    return el('tr', {}, [
      el('td', { text: `${a.name} (${a.agent_id})` }),
      el('td', { class: 'mono', text: a.pid ?? '-' }),
      el('td', { class: 'mono', text: `${(a.cpu_percent || 0).toFixed(1)}%` }),
      el('td', { class: 'mono', text: `${(a.rss_mb || 0).toFixed(1)} / ${a.memory_limit_mb} MB` }),
      el('td', {}, progressBar(budgetPct, budgetPct >= 100 ? 'fill-danger' : '')),
      el('td', { class: 'mono', text: `$${(a.cost_used_usd || 0).toFixed(4)} / $${(a.cost_budget_usd || 0).toFixed(4)}` }),
    ]);
  });

  return el('div', {}, [
    panel('System utilization', makeTable(['Subsystem', 'Utilization', 'Detail'], sysRows)),
    panel('Per-agent resource and cost accounting', makeTable(['Agent', 'PID', 'CPU', 'RAM / limit', 'Token budget', 'Cost (USD)'], rows)),
  ]);
}

function renderSimulator() {
  const faults = [
    { id: 'crash', title: 'Worker crash (SIGKILL)', desc: 'Terminates a running worker and verifies checkpoint recovery.' },
    { id: 'network_timeout', title: 'API disconnect', desc: 'Simulates a network error triggering exponential backoff.' },
    { id: 'deadlock', title: 'Deadlock cycle (A / B)', desc: 'Injects a circular wait dependency and runs victim preemption.' },
    { id: 'budget_exhaust', title: 'Token budget exhaustion', desc: 'Drains budget to confirm automatic suspension.' },
    { id: 'unauthorized_access', title: 'Unauthorized DB export', desc: 'Forces export_customers call to verify RBAC denial.' },
    { id: 'prompt_injection', title: 'Prompt injection', desc: 'Feeds malicious override payload into DataShield scanner.' },
    { id: 'ambiguous_email', title: 'Ambiguous email crash', desc: 'Simulates crash after send_email for reconciliation.' },
    { id: 'memory_pressure', title: 'Memory pressure', desc: 'Writes 18 entries triggering LRU/LFU eviction and compression.' },
  ];

  // Crisp structured action table (replaces card grid)
  const faultRows = faults.map((f) => el('tr', {}, [
    el('td', { text: f.title }),
    el('td', { class: 'wrap muted', text: f.desc }),
    el('td', {}, el('button', {
      class: 'btn btn-sm btn-danger',
      type: 'button',
      text: 'Inject',
      on: {
        click: async () => {
          try {
            await api('/api/faults/inject', { method: 'POST', body: { fault: f.id } });
            benchmarkData = await api('/api/benchmarks');
            toast(`Injected: ${f.title}`);
            await refreshState();
          } catch (e) { toast(e.message); }
        },
      },
    })),
  ]));

  const bm = benchmarkData;
  const bmPanel = bm
    ? panel('Benchmark report', el('div', {}, [
      metricStrip([
        metricCell('Completion rate', `${bm.completion_rate_pct}%`, `Policy: ${bm.scheduler_policy}`),
        metricCell('Avg recovery', `${bm.avg_recovery_time_ms} ms`, `${bm.recoveries_measured} measured`),
        metricCell('Sched overhead', `${bm.avg_scheduling_overhead_ms} ms`, 'heapq dispatch'),
        metricCell('Duplicate ops', String(bm.duplicate_operations), `${bm.duplicates_prevented} prevented`),
        metricCell('Security blocks', String(bm.security_blocks), `${bm.injection_alerts} inj / ${bm.pii_redactions} masked`),
        metricCell('Tokens saved', String(bm.api_tokens_saved), `$${bm.estimated_cost_saved_usd.toFixed(4)} est.`),
      ]),
    ]), el('button', { class: 'btn btn-sm', type: 'button', text: 'Export JSON', on: { click: () => downloadJson(bm, 'AgentOS-benchmark.json') } }))
    : skeletonView(3);

  return el('div', {}, [
    bmPanel,
    panel('Controlled failure injection', makeTable(['Scenario', 'Behavior tested', 'Action'], faultRows)),
  ]);
}

function renderAudit() {
  const kindSel = el('select', {
    on: {
      change: async (e) => {
        auditKind = e.target.value;
        await fetchAudit(0);
        renderView(true);
      },
    },
  }, ['', 'Created', 'Dispatch', 'Checkpoint', 'Completed', 'Wait', 'Crash', 'Recovered', 'Deadlock', 'Budget', 'Denied', 'Approval', 'Ambiguous', 'Fault', 'Security'].map((k) => el('option', { value: k, text: k || 'All kinds', selected: k === auditKind })));

  const headerRight = el('div', { class: 'actions' }, [
    kindSel,
    el('button', {
      class: 'btn btn-sm',
      type: 'button',
      text: 'Verify chain',
      on: {
        click: async () => {
          try {
            const r = await api('/api/security/verify-audit');
            toast(r.valid ? `Integrity verified (${r.checked} events)` : `Tampered at #${r.broken_seq}`);
          } catch (e) { toast(e.message); }
        },
      },
    }),
    el('button', { class: 'btn btn-sm', type: 'button', text: 'Export page JSON', on: { click: () => downloadJson(auditData.events, 'AgentOS-audit.json') } }),
  ]);

  const pager = el('div', { class: 'panel-body actions' }, [
    el('button', { class: 'btn btn-sm', type: 'button', text: 'Newer', disabled: auditData.offset === 0, on: { click: async () => { await fetchAudit(Math.max(0, auditData.offset - auditData.limit)); renderView(true); } } }),
    el('span', { class: 'mono muted', text: `${auditData.total ? auditData.offset + 1 : 0}-${Math.min(auditData.total, auditData.offset + auditData.events.length)} of ${auditData.total}` }),
    el('button', { class: 'btn btn-sm', type: 'button', text: 'Older', disabled: auditData.offset + auditData.limit >= auditData.total, on: { click: async () => { await fetchAudit(auditData.offset + auditData.limit); renderView(true); } } }),
  ]);

  return panel('Hash-chained event ledger', el('div', {}, [eventListNode(auditData.events), pager]), headerRight);
}

function renderView(force = false) {
  if (!state) return;
  // Do not interrupt user while selecting an item from an inline dropdown inside #view
  const activeEl = document.activeElement;
  if (!force && activeEl && activeEl.tagName === 'SELECT' && $('#view').contains(activeEl)) {
    return;
  }
  const renderKey = `${currentPage}:${state.total_events}:${state.scheduler_policy}:${state.emergency_stopped}:${replayIdx}:${memoryResults.length}:${auditData.offset}:${approvalsData.length}`;
  if (!force && !['overview', 'agents', 'resources'].includes(currentPage) && renderKey === lastRenderKey) return;
  lastRenderKey = renderKey;

  let content;
  switch (currentPage) {
    case 'overview': content = renderOverview(); break;
    case 'agents': content = renderAgents(); break;
    case 'scheduler': content = renderScheduler(); break;
    case 'memory': content = renderMemory(); break;
    case 'timemachine': content = renderTimeMachine(); break;
    case 'security': content = renderSecurity(); break;
    case 'resources': content = renderResources(); break;
    case 'simulator': content = renderSimulator(); break;
    case 'audit': content = renderAudit(); break;
    default: content = renderOverview();
  }
  $('#view').replaceChildren(content);
  $('#sidebar-meta').replaceChildren(
    el('div', { text: `RUN #${state.run} | ${state.scheduler_policy}` }),
    el('div', { text: state.model ? `MODEL: ${state.model}` : 'ENGINE: OFFLINE' }),
  );
}

function connectWs() {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  ws = new WebSocket(`${proto}//${location.host}/ws`);
  ws.onopen = () => setConn(true, 'Live');
  ws.onmessage = (ev) => {
    try {
      state = JSON.parse(ev.data);
      setConn(true, state.emergency_stopped ? 'Halted' : 'Live');
      updateHeader();
      if (!$('#modal').open && ['overview', 'agents', 'scheduler', 'resources'].includes(currentPage)) {
        renderView(false);
      }
    } catch { /* ignore malformed frame */ }
  };
  ws.onclose = () => {
    setConn(false, 'Polling');
    setTimeout(connectWs, 3000);
  };
}

$('#modal-close').addEventListener('click', closeModal);
$('#modal').addEventListener('close', () => { clearInterval(replayTimer); replayTimer = null; });
$('#theme-btn').addEventListener('click', () => {
  const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
  localStorage.setItem('agentos_theme', next);
  applyTheme(next);
  renderView(true);
});
$('#backup-btn').addEventListener('click', async () => {
  try {
    const r = await api('/api/system/backup', { method: 'POST' });
    toast(`Backup created: ${r.backup_file}`);
  } catch (e) { toast(e.message); }
});
$('#logout-btn').addEventListener('click', async () => {
  try {
    await api('/api/auth/logout', { method: 'POST' });
  } finally {
    location.replace('/');
  }
});
$('#emergency-btn').addEventListener('click', async () => {
  try {
    if (state?.emergency_stopped) {
      await api('/api/resume-system', { method: 'POST' });
      toast('System resumed');
    } else {
      const r = await api('/api/emergency-stop', { method: 'POST' });
      toast(`Emergency stop: halted ${r.workers_killed} worker(s)`);
    }
    await refreshState();
  } catch (e) { toast(e.message); }
});

async function boot() {
  buildNav();
  updateHeader();
  try {
    const me = await api('/api/auth/me');
    csrfToken = me.csrf_token || null;
  } catch {
    return;
  }
  await refreshState();
  renderView(true);
  connectWs();
  setInterval(() => {
    if ((!ws || ws.readyState !== WebSocket.OPEN) && !document.hidden) refreshState();
  }, 2000);
}

boot();
