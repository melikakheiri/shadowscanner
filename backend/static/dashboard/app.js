'use strict';

/*
 * ShadowScanner dashboard — بدون هیچ وابستگی بیرونی (نه React، نه build).
 * همه داده‌ها از همان API موجود خوانده می‌شود:
 *   /api/triage/            اینباکس یافته‌ها + شمارش‌ها
 *   /api/findings/{id}      جزئیات یافته + شواهد
 *   /api/scans/             اسکن‌های وب
 *   /api/source-scans/      اسکن‌های سورس
 *   /api/source-scans/{id}  جزئیات اسکن سورس
 *   /api/source-scans/rules فهرست قواعد سورس
 *   /api/targets/           هدف‌های وب
 */

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_FA = { critical: 'بحرانی', high: 'بالا', medium: 'متوسط', low: 'کم', info: 'اطلاعاتی' };
const STATUS_FA = { open: 'باز', resolved: 'حل‌شده', dismissed: 'ردشده' };
const VALID_FA = { validated: 'تأییدشده', rejected: 'ردشده', uncertain: 'نامشخص' };
const SCAN_STATUS_FA = {
  pending: 'در انتظار',
  running: 'در حال اجرا',
  completed: 'تمام‌شده',
  failed: 'ناموفق',
  cancelled: 'لغو‌شده',
};

const state = {
  view: 'overview',
  triage: { items: [], counts: { total: 0, by_severity: {}, by_status: {} } },
  filters: { severity: '', status: '', validation: '', scanId: '', query: '', sort: 'severity' },
  scans: [],
  sourceScans: [],
  targets: [],
  rules: null,
  sourceDetail: null,
  chat: { messages: [], suggestions: [], pending: false },
  terminalLogs: [],
  page: 1,
  dataError: false,
  triageVersions: new Map(),
  triageDrafts: new Map(),
  triageBusy: false,
  globalCounts: null,
  heroPreset: 'quick',
  modal: null,
  busy: false,
  lastRefresh: null,
};

// ── i18n: فارسی / English ──
const LANG_KEY = 'shadowscanner-lang';
const I18N = {
  fa: {
    'nav.overview': 'داشبورد', 'nav.findings': 'یافته‌ها', 'nav.scans': 'تاریخچه اسکن', 'nav.source': 'اسکن سورس',
    'nav.targets': 'هدف‌ها', 'nav.assistant': 'دستیار', 'nav.docs': 'گزارش / API ↗',
    'app.sub': 'اسکن قاعده‌ای وب و سورس‌کد با دستیار محلی و پشتیبانی از Ollama.',
    'top.refresh': 'به‌روزرسانی', 'top.theme': '☀️', 'top.lang': 'EN',
    'title.overview': 'نمای کلی امنیت', 'title.findings': 'یافته‌های امنیتی', 'title.scans': 'اسکن‌های وب',
    'title.source': 'اسکن سورس‌کد', 'title.targets': 'هدف‌های مجاز', 'title.assistant': 'دستیار هوشمند محلی',
    'hero.online': 'DASHBOARD',
    'hero.ready': 'Scan workspace',
    'hero.sub': 'سیستم و اهداف وب خود را برای ریسک‌های امنیتی و خطاهای پیکربندی بررسی کنید.',
    'hero.quick': 'Quick scan (سریع)',
    'hero.full': 'Full active scan (کامل)',
    'hero.source': 'Source code scan (سورس)',
    'hero.start': '▷ Start scan',
    'panel.latest': 'یافته‌های اولویت‌دار',
    'panel.viewAll': 'مشاهده همه ↗',
    'panel.terminal': 'Live terminal',
    'panel.clear': 'پاک‌کردن',
    'findings.search': 'جستجو در عنوان/محل/دسته…', 'findings.export': 'خروجی گزارش',
    'sort.severity': 'مرتب‌سازی: شدت', 'sort.newest': 'مرتب‌سازی: جدیدترین',
    'sev.critical': 'Critical', 'sev.high': 'High', 'sev.medium': 'Medium', 'sev.low': 'Low', 'sev.info': 'Info',
    'st.open': 'باز', 'st.resolved': 'حل‌شده', 'st.dismissed': 'ردشده',
    'scan.pending': 'در انتظار', 'scan.running': 'در حال اجرا', 'scan.completed': 'تمام‌شده', 'scan.failed': 'ناموفق', 'scan.cancelled': 'لغو‌شده',
    'th.title': 'عنوان', 'th.severity': 'شدت', 'th.validation': 'اعتبارسنجی', 'th.status': 'وضعیت', 'th.location': 'محل',
    'th.id': 'شناسه', 'th.target': 'هدف', 'th.profile': 'پروفایل', 'th.started': 'شروع',
    'btn.findings': 'یافته‌ها', 'btn.cancel': 'لغو', 'btn.report': 'گزارش',
    'toast.exported': 'خروجی CSV دانلود شد', 'toast.cancelled': 'اسکن لغو شد',
  },
  en: {
    'nav.overview': 'Overview', 'nav.findings': 'Findings', 'nav.scans': 'History', 'nav.source': 'Source',
    'nav.targets': 'Targets', 'nav.assistant': 'Assistant', 'nav.docs': 'Reports / API ↗',
    'app.sub': 'Web & source-code scanning — fully local and rule-based, no cloud API.',
    'top.refresh': 'Refresh', 'top.theme': '☀️', 'top.lang': 'فا',
    'title.overview': 'Security overview', 'title.findings': 'Security findings', 'title.scans': 'Scan history',
    'title.source': 'Source code scan', 'title.targets': 'Authorized targets', 'title.assistant': 'Local assistant',
    'hero.online': 'DASHBOARD',
    'hero.ready': 'Scan workspace',
    'hero.sub': 'Check your system for security risks and misconfigurations.',
    'hero.quick': 'Quick scan',
    'hero.full': 'Full active scan',
    'hero.source': 'Source code scan',
    'hero.start': '▷ Start scan',
    'panel.latest': 'Priority findings',
    'panel.viewAll': 'View all ↗',
    'panel.terminal': 'Live terminal',
    'panel.clear': 'Clear',
    'findings.search': 'Search title / location / category…', 'findings.export': 'Export report',
    'sort.severity': 'Sort: severity', 'sort.newest': 'Sort: newest',
    'sev.critical': 'Critical', 'sev.high': 'High', 'sev.medium': 'Medium', 'sev.low': 'Low', 'sev.info': 'Info',
    'st.open': 'Open', 'st.resolved': 'Resolved', 'st.dismissed': 'Dismissed',
    'scan.pending': 'Pending', 'scan.running': 'Running', 'scan.completed': 'Completed', 'scan.failed': 'Failed', 'scan.cancelled': 'Cancelled',
    'th.title': 'Title', 'th.severity': 'Severity', 'th.validation': 'Validation', 'th.status': 'Status', 'th.location': 'Location',
    'th.id': 'ID', 'th.target': 'Target', 'th.profile': 'Profile', 'th.started': 'Started',
    'btn.findings': 'Findings', 'btn.cancel': 'Cancel', 'btn.report': 'Report',
    'toast.exported': 'CSV export downloaded', 'toast.cancelled': 'Scan cancelled',
  },
};

function currentLang() {
  try {
    const saved = localStorage.getItem(LANG_KEY);
    return saved === 'en' ? 'en' : 'fa';
  } catch (_) {
    return 'en';
  }
}

function t(key) {
  const table = I18N[currentLang()] || I18N.fa;
  return table[key] || I18N.fa[key] || key;
}

function applyLang(lang) {
  try { localStorage.setItem(LANG_KEY, lang); } catch (_) { /* noop */ }
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'en' ? 'ltr' : 'rtl';
  document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
  const langButton = $('#lang-toggle');
  if (langButton) langButton.textContent = t('top.lang');
  const title = $('#page-title');
  if (title) title.textContent = t('title.' + state.view);
  if (state.view) render();
}

function sevLabel(key) { return t('sev.' + key) || key; }
function statusLabel(key) { return t('st.' + key) || key; }
function scanStatusLabel(key) {
  const special = {queued: 'در صف', partial: 'ناقص', skipped: 'ردشده'};
  if (Object.hasOwn(special, key)) return currentLang() === 'fa' ? special[key] : key;
  return Object.hasOwn(SCAN_STATUS_FA, key) ? t('scan.' + key) : key || '—';
}
function sevMap() { return Object.fromEntries(SEVERITIES.map((key) => [key, sevLabel(key)])); }
function statusMap() { return Object.fromEntries(Object.keys(STATUS_FA).map((key) => [key, statusLabel(key)])); }

// ──────────────────────────────────────────────
// HELPERS
// ──────────────────────────────────────────────
const $ = (selector) => document.querySelector(selector);

function esc(value) {
  return String(value === null || value === undefined ? '' : value).replace(/[&<>"']/g, (char) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[char]));
}

function fmtDate(iso) {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(currentLang() === 'en' ? 'en-US' : 'fa-IR');
}

function fmtNum(val) {
  const n = Number(val || 0);
  return currentLang() === 'en' ? n.toLocaleString('en-US') : n.toLocaleString('fa-IR');
}

function shortId(id) {
  return id ? String(id).slice(0, 8) : '—';
}

function sevBadge(severity) {
  const key = String(severity || 'info').toLowerCase();
  return `<span class="badge sev-${esc(key)}">${esc(sevLabel(key) || key)}</span>`;
}

function statusPill(status) {
  const map = { completed: 'pill-ok', failed: 'pill-danger', cancelled: 'pill-warn', partial: 'pill-warn', skipped: 'pill-warn' };
  return `<span class="badge ${map[status] || 'pill'}">${esc(scanStatusLabel(status) || status)}</span>`;
}

function triagePill(status) {
  const map = { open: 'pill-danger', resolved: 'pill-ok', dismissed: 'pill' };
  return `<span class="badge ${map[status] || 'pill'}">${esc(statusLabel(status) || status)}</span>`;
}

function logTerminal(text, ok = false) {
  state.terminalLogs.push({ text: String(text), ok: Boolean(ok) });
  if (state.terminalLogs.length > 40) state.terminalLogs.shift();
  const box = $('#live-terminal');
  if (box) {
    box.innerHTML = renderTerminalLines();
    box.scrollTop = box.scrollHeight;
  }
}

function renderTerminalLines() {
  if (!state.terminalLogs.length) {
    return '<div class="term-line"><span class="term-prompt">&gt;</span><span>No events</span></div><span class="term-cursor"></span>';
  }
  return state.terminalLogs.map((entry) => `
    <div class="term-line">
      <span class="term-prompt">&gt;</span>
      <span class="${entry.ok ? 'term-ok' : ''}">${esc(entry.text)}</span>
    </div>`).join('') + '<span class="term-cursor"></span>';
}

const API_KEY_STORAGE = 'shadowscanner-api-key';

function apiKey() {
  try { return localStorage.getItem(API_KEY_STORAGE) || ''; } catch (_) { return ''; }
}

// ── اتصال هوشمند به بک‌اند پایتون (حتی وقتی صفحه روی پورت ۳۰۰۰ و با Live Server باز شده باشد) ──
const API_BASE_STORAGE = 'shadowscanner-api-base';
let apiBaseCache = null;
let apiBasePromise = null;

function getManualApiBase() {
  if (typeof window.SHADOWSCAN_API_BASE === 'string' && window.SHADOWSCAN_API_BASE.trim()) {
    return window.SHADOWSCAN_API_BASE.trim().replace(/\/+$/, '');
  }
  try {
    const saved = (localStorage.getItem(API_BASE_STORAGE) || '').trim();
    if (saved) return saved.replace(/\/+$/, '');
  } catch (_) { /* noop */ }
  return null;
}

function syncDocsLink() {
  try {
    const link = document.getElementById('docs-link') || document.querySelector('a.nav-link[href$="/docs"]');
    if (link) link.href = (apiBaseCache || '') + '/docs';
  } catch (_) { /* noop */ }
}

async function probeFastApi(base, timeoutMs = 1400) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch((base || '') + '/api/health', {
      signal: controller.signal,
      cache: 'no-store',
    });
    if (!resp.ok) return false;
    const data = await resp.json(); // اگر Live Server پاسخ HTML "File not found" بدهد، اینجا خطا می‌شود و رد می‌شود
    return !!(data && typeof data === 'object' && data.status === 'ok');
  } catch (_) {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

async function resolveApiBase() {
  if (apiBaseCache !== null) return apiBaseCache;
  if (apiBasePromise) return apiBasePromise;

  apiBasePromise = (async () => {
    const manual = getManualApiBase();
    if (manual !== null) {
      apiBaseCache = manual;
      return manual;
    }

    const candidates = [];
    if (location.protocol === 'http:' || location.protocol === 'https:') {
      candidates.push(location.origin); // اگر پشت همین پورت (مثلاً ۳۰۰۰) خود FastAPI باشد
    }
    ['http://127.0.0.1:3000', 'http://127.0.0.1:8010', 'http://127.0.0.1:8000'].forEach((u) => {
      if (!candidates.includes(u)) candidates.push(u);
    });

    const probeResults = await Promise.all(candidates.map((cand) => probeFastApi(cand)));
    for (let i = 0; i < candidates.length; i++) {
      if (probeResults[i]) {
        const cand = candidates[i];
        const isSameOrigin = (location.protocol === 'http:' || location.protocol === 'https:') && cand === location.origin;
        apiBaseCache = isSameOrigin ? '' : cand;
        syncDocsLink();
        return apiBaseCache;
      }
    }

    // هنوز هیچ بک‌اندی بالا نیامده؛ کش نمی‌کنیم تا با کلیک بعدی دوباره جستجو شود.
    const fallback = (location.protocol === 'http:' || location.protocol === 'https:') ? location.origin : 'http://127.0.0.1:3000';
    return fallback;
  })();

  try {
    return await apiBasePromise;
  } finally {
    apiBasePromise = null;
  }
}

async function api(path, options = {}) {
  const key = apiKey();
  const base = await resolveApiBase();
  const targetUrl = /^https?:\/\//i.test(path) ? path : base + (path.startsWith('/') ? path : '/' + path);
  const response = await fetch(targetUrl, {
    ...options,
    headers: { 'Content-Type': 'application/json', ...(key ? { 'X-API-Key': key } : {}), ...options.headers },
  });

  if (options.csv && response.ok) {
    if (!response.headers.get('content-type')?.includes('text/csv')) throw Error('Invalid CSV');
    return response.blob();
  }
  const text = await response.text();
  let data = null;

  if (text) {
    try {
      data = JSON.parse(text);
    } catch (_) {
      data = text;
    }
  }

  if (!response.ok) {
    let detail = `درخواست ناموفق (${response.status})`;
    if (response.status === 401) {
      detail = 'API key لازم است (یا کلید ذخیره‌شده اشتباه است). از دکمه 🔑 بالای صفحه کلید را وارد کنید.';
      const pop = $('#key-popover');
      if (pop) pop.hidden = false;
      const input = $('#api-key-input');
      if (input) input.focus();
    }

    if (typeof data === 'string' && (data.indexOf('File not found') !== -1 || data.indexOf('<!DOCTYPE') !== -1)) {
      detail = 'داشبورد از سرور استاتیک (Live Server روی پورت ۳۰۰۰) باز شده و بک‌اند پایتون پاسخ نداده است. دستور python run_local.py را اجرا کنید و آدرس http://127.0.0.1:3000/dashboard/ را باز کنید.';
    }

    if (data && typeof data === 'object' && data.detail) {
      detail = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail);
    }

    throw Object.assign(new Error(detail), {status: response.status});
  }

  return data;
}

function flash(message, type = 'error') {
  const box = $('#flash');
  if (!message) {
    box.hidden = true;
    box.textContent = '';
    return;
  }
  box.className = `flash ${type}`;
  box.textContent = message;
  box.hidden = false;
}

let toastTimer = null;
function toast(message) {
  const box = $('#toast');
  box.textContent = message;
  box.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.hidden = true; }, 2600);
}

// ──────────────────────────────────────────────
// DATA LOADERS
// ──────────────────────────────────────────────
const SS6_SEARCH_DEBOUNCE_MS = 300;
let _ss6Seq = 0;
let inboxRequest;

function inboxQuery() {
  const { severity, status, validation, scanId, query, sort } = state.filters;
  const params = new URLSearchParams({ sort_by: sort === 'newest' ? 'created_at' : 'severity', sort_order: sort === 'newest' ? 'desc' : 'asc' });
  for (const [k,v] of Object.entries({severity, status, validation, scan_id: scanId, q: query.trim()})) {
    if (v) params.set(k, v);
  }
  return params;
}

async function loadTriage() {
  const seq = ++_ss6Seq;
  inboxRequest?.abort();
  inboxRequest = new AbortController();
  const options = {signal: inboxRequest.signal};
  const inbox = state.view === 'findings';
  const params = inboxQuery();
  params.set('page', state.page);
  const [stats, page] = await Promise.all([
    api('/api/triage/stats', options),
    inbox ? api('/api/triage/?' + params, options) : null,
  ]);
  if (seq !== _ss6Seq) return;
  if (!Number.isInteger(stats?.counts?.total) || !Array.isArray(stats.top_findings) ||
      (inbox && (!Array.isArray(page?.items) || !page.pagination))) throw Error('Invalid triage response');
  state.globalCounts = stats.counts;
  state.triage = page || {items:stats.top_findings, counts:stats.counts};
}

let receivedSnapshot = false;
let scanSequence = 0;
const observed = new Map();
function recordStatus(scan) {
  if (!scan.id || typeof scan.status !== 'string' || observed.get(scan.id) === scan.status) return;
  observed.set(scan.id, scan.status);
  if (observed.size > 1000) observed.delete(observed.keys().next().value);
  if (!/^[a-z_]{1,30}$/i.test(scan.status)) return;
  logTerminal(`Scan ${shortId(scan.id)} → ${scanStatusLabel(scan.status)}`, scan.status === 'completed');
}

async function loadScans() {
  const sequence = ++scanSequence;
  const [allScans, sourceScans] = await Promise.all([
    api('/api/scans/'),
    api('/api/source-scans/'),
  ]);
  if (!Array.isArray(allScans) || !Array.isArray(sourceScans)) throw Error('Invalid scan response');
  if (sequence !== scanSequence) return;
  const scans = allScans.filter(scan => scan.scan_type !== 'source');
  state.sourceCount = allScans.length - scans.length;
  const combined = allScans;
  if (!receivedSnapshot) {
    receivedSnapshot = true;
    for (const entry of combined.slice(0, 1000)) observed.set(entry.id, entry.status);
    logTerminal(`API · Web: ${scans.length} · Source: ${state.sourceCount}`);
    for (const entry of combined.slice(0, 4).reverse()) {
      observed.delete(entry.id);
      recordStatus(entry);
    }
  } else {
    for (const entry of combined.slice(0, 1000)) recordStatus(entry);
  }
  state.scans = scans;
  state.sourceScans = sourceScans;
}

async function loadTargets() {
  const targets = await api('/api/targets/');
  if (!Array.isArray(targets)) throw Error('Invalid target response');
  state.targets = targets;
}

async function loadRules() {
  if (state.rules) return;
  state.rules = await api('/api/source-scans/rules');
}

function markRefresh() {
  state.lastRefresh = new Date();
  const label = $('#last-refresh');
  if (label) {
    label.textContent = state.lastRefresh.toLocaleTimeString(currentLang() === 'en' ? 'en-US' : 'fa-IR');
  }
}

// ──────────────────────────────────────────────
// ROUTER
// ──────────────────────────────────────────────
function currentViewFromHash() {
  const raw = (window.location.hash || '#/overview').replace(/^#\/?/, '').split('?')[0];
  return ['overview', 'findings', 'scans', 'source', 'targets', 'assistant'].includes(raw) ? raw : 'overview';
}

let viewSequence = 0;
async function setView(view) {
  const sequence = ++viewSequence;
  if (view !== state.view) clearTimeout(searchTimer);
  state.view = view;
  state.sourceDetail = null;

  try {
    if (view === 'overview') {
      await Promise.all([loadTriage(), loadScans(), loadTargets()]);
    } else if (view === 'findings') {
      await loadTriage();
    } else if (view === 'scans') {
      await Promise.all([loadScans(), loadTargets()]);
    } else if (view === 'source') {
      await Promise.all([loadScans(), loadRules()]);
    } else if (view === 'targets') {
      await loadTargets();
    } else if (view === 'assistant') {
      await loadSuggestions();
    }
  } catch (error) {
    if (sequence !== viewSequence || error.name === 'AbortError') return;
    state.dataError = true;
    render();
    return;
  }
  if (sequence !== viewSequence) return;
  state.dataError = false;
  render();
  markRefresh();
}

// RENDER: SHELL
// ──────────────────────────────────────────────
function render() {
  document.querySelectorAll('.nav-item[data-view]').forEach((item) => {
    item.classList.toggle('active', item.dataset.view === state.view);
  });

  $('#page-title').textContent = t('title.' + state.view);

  const openCount = state.globalCounts?.open_findings;
  $('#nav-findings-count').textContent = state.dataError || openCount == null ? '—' : fmtNum(openCount);
  const view = $('#view');
  if (state.dataError) {
    $('#last-refresh').textContent = '—';
    view.innerHTML = '<div role="alert" class="card">' +
      (currentLang() === 'fa' ? 'داده در دسترس نیست. دوباره به‌روزرسانی کنید.' : 'Data unavailable. Refresh to retry.') + '</div>';
    return;
  }

  if (state.view === 'overview') {
    view.innerHTML = renderOverview();
  } else if (state.view === 'findings') view.innerHTML = renderFindings();
  else if (state.view === 'scans') view.innerHTML = renderScans();
  else if (state.view === 'source') view.innerHTML = renderSource();
  else if (state.view === 'targets') view.innerHTML = renderTargets();
  else if (state.view === 'assistant') view.innerHTML = renderAssistant();

}

// ──────────────────────────────────────────────
// VIEW: OVERVIEW (Cyber-Emerald Hero + Findings + Live Terminal)
// ──────────────────────────────────────────────
function renderOverview() {
  const items = state.triage.items || [];
  const counts = state.triage.counts || { total: 0, by_severity: {}, by_status: {} };
  const validated = counts.validated_findings;
  const total = counts.total;

  const sortedFindings = items.slice(0, 5);

  const cards = [
    { label: currentLang() === 'en' ? 'Open findings' : 'یافته‌های باز', value: counts.open_findings, sub: currentLang() === 'en' ? 'Awaiting triage' : 'در انتظار تریاژ' },
    { label: currentLang() === 'en' ? 'Total findings' : 'کل یافته‌ها', value: total, sub: currentLang() === 'en' ? 'Web + Source' : 'اسکن وب + سورس' },
    { label: currentLang() === 'en' ? 'Validated' : 'تأییدشده', value: validated, sub: 'validation=validated' },
    { label: currentLang() === 'en' ? 'Web scans' : 'اسکن‌های وب', value: state.scans.length, sub: currentLang() === 'en' ? 'Active & history' : 'اجرا و تاریخچه' },
    { label: currentLang() === 'en' ? 'Source scans' : 'اسکن‌های سورس', value: state.sourceCount, sub: currentLang() === 'en' ? 'Source history' : 'قاعده‌ای + AST' },
    { label: currentLang() === 'en' ? 'Targets' : 'هدف‌ها', value: state.targets.length, sub: currentLang() === 'en' ? 'Scoped origins' : 'دامنه‌های مجاز' },
  ];

  return `
    <section class="hero-card">
      <div class="hero-content">
        <div class="hero-eyebrow" dir="ltr">
          <span class="status-dot"></span>
          <span>${esc(t('hero.online'))}</span>
        </div>
        <h2 class="hero-title" dir="ltr">${esc(t('hero.ready'))}<span class="cursor-underscore">_</span></h2>
        <p class="hero-sub">${esc(t('hero.sub'))}</p>
        <div class="hero-controls">
          <select id="hero-preset" class="hero-select" aria-label="Scan preset">
            <option value="quick" ${state.heroPreset === 'quick' ? 'selected' : ''}>${esc(t('hero.quick'))}</option>
            <option value="full" ${state.heroPreset === 'full' ? 'selected' : ''}>${esc(t('hero.full'))}</option>
            <option value="source" ${state.heroPreset === 'source' ? 'selected' : ''}>${esc(t('hero.source'))}</option>
          </select>
          <button type="button" class="btn btn-neon" data-action="hero-start-scan">${esc(t('hero.start'))}</button>
        </div>
      </div>
    </section>

    <section class="overview-grid">
      <div class="panel-card">
        <div class="panel-head">
          <h3 class="panel-title">
            <span class="panel-glyph">◈</span>
            <span>${esc(t('panel.latest'))}</span>
          </h3>
          <a class="panel-action" href="#/findings">${esc(t('panel.viewAll'))}</a>
        </div>
        <div class="finding-list">
          ${sortedFindings.length ? sortedFindings.map((item, idx) => `
            <div class="finding-row" data-finding="${esc(item.finding_id)}">
              <span class="finding-idx">${esc(String(idx + 1).padStart(2, '0'))}</span>
              <div class="finding-meta">
                <div class="finding-name">${esc(item.title)}</div>
                <div class="finding-cat">${esc(item.category || 'security')}${item.cwe_id ? ` · ${esc(item.cwe_id)}` : ''}${item.location ? ` · ${esc(item.location)}` : ''}</div>
              </div>
              ${sevBadge(item.severity)}
            </div>
          `).join('') : `
            <div class="empty">
              ${currentLang() === 'en'
                ? 'No findings recorded yet. Click "Start scan" above to launch an assessment.'
                : 'هنوز یافته‌ای ثبت نشده است. از دکمه Start scan بالا اسکن جدید را آغاز کنید.'}
            </div>
          `}
        </div>
      </div>

      <div class="panel-card">
        <div class="panel-head">
          <h3 class="panel-title" dir="ltr">
            <span class="panel-glyph">&gt;_</span>
            <span>${esc(t('panel.terminal'))}</span>
          </h3>
          <button type="button" class="panel-action" data-action="clear-terminal">${esc(t('panel.clear'))}</button>
        </div>
        <div class="terminal-body" id="live-terminal">
          ${renderTerminalLines()}
        </div>
      </div>
    </section>

    <section class="grid grid-6">
      ${cards.map((card) => `
        <div class="stat">
          <div class="stat-label">${esc(card.label)}</div>
          <div class="stat-value">${card.value == null ? '—' : fmtNum(card.value)}</div>
          <div class="stat-sub">${esc(card.sub)}</div>
        </div>`).join('')}
    </section>
  `;
}

// ──────────────────────────────────────────────
// VIEW: FINDINGS
// ──────────────────────────────────────────────
async function exportFindingsCsv() {
  const params = state.view === 'findings' ? inboxQuery() : new URLSearchParams();
  const blob = await api('/api/triage/export.csv?' + params, {csv: true});
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = 'shadowscanner-findings.csv';
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  toast(t('toast.exported'));
}

function renderFindings() {
  const {items, pagination} = state.triage;
  const filters = state.filters;

  const options = (map, selected, placeholder) => `
    <option value="">${esc(placeholder)}</option>
    ${Object.entries(map).map(([value, label]) =>
      `<option value="${esc(value)}" ${value === selected ? 'selected' : ''}>${esc(label)}</option>`
    ).join('')}`;

  return `
    <div class="card">
      <div class="row">
        <div class="shrink" style="flex:1 1 140px">
          <label for="filter-severity">${esc(t('th.severity'))}</label>
          <select id="filter-severity" data-filter="severity">${options(sevMap(), filters.severity, 'All severities')}</select>
        </div>
        <div class="shrink" style="flex:1 1 140px">
          <label for="filter-status">${esc(t('th.status'))}</label>
          <select id="filter-status" data-filter="status">${options(statusMap(), filters.status, 'All statuses')}</select>
        </div>
        <div class="shrink" style="flex:1 1 140px">
          <label for="filter-validation">${esc(t('th.validation'))}</label>
          <select id="filter-validation" data-filter="validation">${options(VALID_FA, filters.validation, 'All')}</select>
        </div>
        <div class="shrink" style="flex:2 1 240px">
          <label for="findings-search">${esc(t('th.title'))}</label>
          <input id="findings-search" class="input" type="search" value="${esc(filters.query || '')}" placeholder="${esc(t('findings.search'))}" autocomplete="off" />
        </div>
        <div class="shrink">
          <label for="filter-sort">${esc(t('th.severity'))}</label>
          <select id="filter-sort" data-filter="sort">
            <option value="severity" ${filters.sort === 'severity' ? 'selected' : ''}>${esc(t('sort.severity'))}</option>
            <option value="newest" ${filters.sort === 'newest' ? 'selected' : ''}>${esc(t('sort.newest'))}</option>
          </select>
        </div>
        <div class="shrink">
          <button type="button" class="btn btn-ghost" data-action="export-findings">${esc(t('findings.export'))}</button>
          <button type="button" class="btn btn-ghost" data-action="refresh">${esc(t('top.refresh'))}</button>
        </div>
      </div>

      <div class="row">
        <button class="btn" data-action="previous-page" aria-label="Previous" ${pagination?.has_previous ? '' : 'disabled'}>‹</button>
        <span>${fmtNum(state.page)} / ${fmtNum(pagination?.total_pages || 1)}</span>
        <button class="btn" data-action="next-page" aria-label="Next" ${pagination?.has_next ? '' : 'disabled'}>›</button>
      </div>
      ${filters.scanId ? `
        <p class="card-note" style="margin-top:10px">
          Scan filter <span class="mono">${esc(shortId(filters.scanId))}</span> —
          <button type="button" class="btn btn-ghost btn-sm" data-action="clear-scan-filter">Clear filter</button>
        </p>` : ''}

      <div class="table-wrap" style="margin-top:14px">
        ${items.length ? `
        <table>
          <thead>
            <tr><th>#</th><th>${t('th.title')}</th><th>${t('th.severity')}</th><th>${t('th.validation')}</th><th>${t('th.status')}</th><th>${t('th.location')}</th><th></th></tr>
          </thead>
          <tbody>
            ${items.map((item, idx) => `
              <tr class="clickable" data-finding="${esc(item.finding_id)}">
                <td class="mono cell-sub">${esc(String(idx + 1).padStart(2, '0'))}</td>
                <td>
                  <div class="cell-title">${esc(item.title)}</div>
                  <div class="cell-sub mono">${esc(item.category || '')}${item.cwe_id ? ` · ${esc(item.cwe_id)}` : ''}</div>
                </td>
                <td>${sevBadge(item.severity)}</td>
                <td><span class="badge ${item.validation === 'validated' ? 'pill-ok' : item.validation === 'rejected' ? 'pill-danger' : 'pill'}">${esc(VALID_FA[item.validation] || item.validation)}</span></td>
                <td>${triagePill(item.status)}</td>
                <td class="mono cell-sub">${esc(item.location || '—')}</td>
                <td>
                  <button type="button" class="btn btn-ghost btn-sm" data-action="copy-finding" data-id="${esc(item.finding_id)}">Copy PoC</button>
                </td>
              </tr>`).join('')}
          </tbody>
        </table>` : '<div class="empty">یافته‌ای با این فیلترها وجود ندارد.</div>'}
      </div>
    </div>
  `;
}

// ──────────────────────────────────────────────
// VIEW: WEB SCANS
// ──────────────────────────────────────────────
function renderScans() {
  const targetOptions = state.targets.length
    ? state.targets.map((target) =>
        `<option value="${esc(target.id)}">${esc(target.name)} — ${esc(target.base_url)}</option>`).join('')
    : '<option value="">ابتدا یک هدف بسازید</option>';

  const defaultProfile = state.heroPreset === 'full' ? 'lab-active' : 'safe';

  return `
    <div class="card">
      <div class="card-head"><h2>اسکن وب جدید / Launch Web Scan</h2></div>
      <div class="alert">
        ⚠️ اسکن فعال فقط روی هدفی مجاز است که مالک آن هستید یا مجوز تست آن را دارید.
        بدون نام تأییدکننده و تیک تأیید، اسکن شروع نمی‌شود.
      </div>
      <div class="row">
        <div><label for="web-target">هدف (Target)</label><select id="web-target">${targetOptions}</select></div>
        <div><label for="web-profile">پروفایل (Profile)</label>
          <select id="web-profile">
            <option value="safe" ${defaultProfile === 'safe' ? 'selected' : ''}>safe — فقط پسیو (Quick)</option>
            <option value="assessment">assessment — تحلیل بدون تست فعال</option>
            <option value="lab-active" ${defaultProfile === 'lab-active' ? 'selected' : ''}>lab-active — با تست‌های فعال پنتست</option>
          </select>
        </div>
        <div><label for="web-authorized">نام تأییدکننده مجوز</label>
          <input id="web-authorized" class="input" placeholder="مثلاً: tester" />
        </div>
        <div class="shrink">
          <label class="check"><input type="checkbox" id="web-confirmed" /> تأیید می‌کنم مجوز تست را دارم</label>
        </div>
        <div class="shrink">
          <button type="button" class="btn btn-neon" data-action="start-web-scan">▷ Start scan</button>
        </div>
      </div>
      <p class="card-note" style="margin-top:10px">
        هر درخواست اسکن فعال هدر <code>X-ShadowScan-Engagement</code> دارد تا مالک هدف ترافیک را بشناسد.
        هدف جدید را از صفحه <a href="#/targets">هدف‌ها</a> بسازید.
      </p>
    </div>

    <div class="card">
      <div class="card-head"><h2>تاریخچه اسکن‌های وب</h2></div>
      <div id="web-scan-list">${renderWebScanList()}</div>
    </div>
  `;
}

function renderWebScanList() {
  if (!state.scans.length) {
    return '<div class="empty">هنوز اسکن وبی ثبت نشده است.</div>';
  }

  const targetName = (id) => {
    const target = state.targets.find((item) => item.id === id);
    return target ? target.name : shortId(id);
  };

  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>${t('th.id')}</th><th>${t('th.target')}</th><th>${t('th.profile')}</th><th>${t('th.status')}</th><th>${t('th.started')}</th><th></th></tr></thead>
        <tbody>
          ${state.scans.map((scan) => {
            const profile = (scan.config || {}).profile || 'safe';
            const active = scan.status === 'pending' || scan.status === 'running';
            return `
              <tr>
                <td class="mono">${esc(shortId(scan.id))}</td>
                <td>${esc(targetName(scan.target_id))}</td>
                <td><span class="badge pill">${esc(profile)}</span></td>
                <td>${statusPill(scan.status)}${scan.error_message ? `<div class="cell-sub">${esc(String(scan.error_message).slice(0, 80))}</div>` : ''}</td>
                <td class="cell-sub">${esc(fmtDate(scan.started_at || scan.created_at))}</td>
                <td>
                  <button type="button" class="btn btn-ghost btn-sm" data-action="show-scan-findings" data-id="${esc(scan.id)}">${esc(t('btn.findings'))}</button>
                  ${scan.status === 'completed' ? `<button type="button" class="btn btn-ghost btn-sm" data-action="export-scan" data-id="${esc(scan.id)}" data-format="html" title="HTML Report">HTML</button><button type="button" class="btn btn-ghost btn-sm" data-action="export-scan" data-id="${esc(scan.id)}" data-format="sarif" title="SARIF 2.1.0">SARIF</button>` : ''}
                  ${active ? `<button type="button" class="btn btn-danger btn-sm" data-action="cancel-scan" data-id="${esc(scan.id)}">${esc(t('btn.cancel'))}</button>` : ''}
                </td>
              </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>
  `;
}

// ──────────────────────────────────────────────
// VIEW: SOURCE SCANS
// ──────────────────────────────────────────────
function renderSource() {
  const rules = state.rules || { count: 0, languages: [], rules: [] };
  const languages = (rules.languages || []).join(' · ');
  const detail = state.sourceDetail ? renderSourceDetail() : '';

  return `
    <div class="card">
      <div class="card-head"><h2>اسکن سورس‌کد جدید / Source Audit</h2></div>
      <p class="card-note">
        ${rules.count == null ? '—' : fmtNum(rules.count)} قاعده ثابت + تحلیل AST روی ${esc(languages || 'Python · JS/TS · PHP · Java · Go')} —
        کد فقط خوانده می‌شود و هرگز اجرا نمی‌شود.
      </p>
      <div class="row">
        <div style="flex:1 1 300px">
          <label for="source-path">مسیر پروژه (Project path)</label>
          <input id="source-path" class="input mono" dir="ltr" placeholder="/app  یا  C:\\projects\\my-app" />
        </div>
        <div><label for="source-authorized">نام تأییدکننده مجوز</label>
          <input id="source-authorized" class="input" placeholder="مثلاً: tester" />
        </div>
        <div><label for="source-max-files">سقف فایل‌ها</label>
          <input id="source-max-files" class="input mono" type="number" value="2000" min="1" max="2000" />
        </div>
        <div class="shrink">
          <label class="check"><input type="checkbox" id="source-confirmed" /> مجوز اسکن این مسیر را دارم</label>
        </div>
        <div class="shrink">
          <button type="button" class="btn btn-neon" data-action="start-source-scan">▷ Start scan</button>
        </div>
      </div>
    </div>

    ${detail}

    <div class="card">
      <div class="card-head"><h2>تاریخچه اسکن‌های سورس</h2></div>
      <div id="source-scan-list">${renderSourceList()}</div>
    </div>
  `;
}

function renderSourceList() {
  if (!state.sourceScans.length) {
    return '<div class="empty">هنوز اسکن سورسی ثبت نشده است.</div>';
  }

  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>${t('th.id')}</th><th>Path</th><th>${t('th.status')}</th><th>Findings</th><th>${t('th.started')}</th><th></th></tr></thead>
        <tbody>
          ${state.sourceScans.map((scan) => {
            const source = (scan.config || {}).source || {};
            const path = (scan.config || {}).path || '—';
            const active = scan.status === 'pending' || scan.status === 'running';
            return `
              <tr>
                <td class="mono">${esc(shortId(scan.id))}</td>
                <td class="mono cell-sub">${esc(path)}</td>
                <td>${statusPill(scan.status)}</td>
                <td class="mono">${source.findings === undefined ? '—' : fmtNum(source.findings)}</td>
                <td class="cell-sub">${esc(fmtDate(scan.started_at || scan.created_at))}</td>
                <td>
                  <button type="button" class="btn btn-ghost btn-sm" data-action="open-source-scan" data-id="${esc(scan.id)}">Details</button>
                  ${scan.status === 'completed' ? `<button type="button" class="btn btn-ghost btn-sm" data-action="export-scan" data-id="${esc(scan.id)}" data-format="sarif">SARIF</button>` : ''}
                  ${active ? `<button type="button" class="btn btn-danger btn-sm" data-action="cancel-scan" data-id="${esc(scan.id)}">${esc(t('btn.cancel'))}</button>` : ''}
                </td>
              </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>
  `;
}

function renderSourceDetail() {
  const detail = state.sourceDetail;
  const source = detail.source || {};
  const findings = detail.findings || [];

  return `
    <div class="card">
      <div class="card-head">
        <h2>جزئیات اسکن سورس <span class="mono">${esc(shortId(detail.scan && detail.scan.id))}</span></h2>
        <button type="button" class="btn btn-ghost btn-sm" data-action="close-source-detail">✕</button>
      </div>

      <div class="grid grid-3" style="margin-bottom:12px">
        <div class="stat"><div class="stat-label">Files scanned</div><div class="stat-value">${source.files_scanned == null ? '—' : fmtNum(source.files_scanned)}</div></div>
        <div class="stat"><div class="stat-label">Lines scanned</div><div class="stat-value">${source.lines_scanned == null ? '—' : fmtNum(source.lines_scanned)}</div></div>
        <div class="stat"><div class="stat-label">Findings</div><div class="stat-value">${source.findings == null ? '—' : fmtNum(source.findings)}</div></div>
      </div>

      ${source.limited ? '<div class="alert">اسکن به سقف تعیین‌شده رسید؛ پوشش کامل نیست.</div>' : ''}

      ${findings.length ? `
        <div class="table-wrap">
          <table>
            <thead><tr><th>${t('th.title')}</th><th>${t('th.severity')}</th><th>Category</th><th>${t('th.location')}</th></tr></thead>
            <tbody>
              ${findings.map((item) => `
                <tr class="clickable" data-finding="${esc(item.id)}">
                  <td>
                    <div class="cell-title">${esc(item.title)}</div>
                    <div class="cell-sub">${esc(item.evidence_summary || '')}</div>
                  </td>
                  <td>${sevBadge(item.severity)}</td>
                  <td class="cell-sub mono">${esc(item.category || '')}${item.cwe_id ? ` · ${esc(item.cwe_id)}` : ''}</td>
                  <td class="mono cell-sub">${esc(item.location || '—')}</td>
                </tr>`).join('')}
            </tbody>
          </table>
        </div>` : '<div class="empty">این اسکن یافته‌ای نداشت.</div>'}
    </div>
  `;
}

// ──────────────────────────────────────────────
// VIEW: TARGETS
// ──────────────────────────────────────────────
function renderTargets() {
  return `
    <div class="card">
      <div class="card-head"><h2>هدف وب جدید / Add Target</h2></div>
      <div class="row">
        <div><label for="target-name">Name</label><input id="target-name" class="input" placeholder="my-app" /></div>
        <div style="flex:1 1 260px"><label for="target-url">Base URL</label><input id="target-url" class="input mono" dir="ltr" placeholder="http://localhost:18080" /></div>
        <div style="flex:1 1 220px"><label for="target-prefix">Allowed path prefixes</label><input id="target-prefix" class="input mono" dir="ltr" placeholder="/" /></div>
        <div class="shrink"><label class="check"><input type="checkbox" id="target-subdomains" /> Allow subdomains</label></div>
        <div class="shrink"><button type="button" class="btn btn-primary" data-action="create-target">+ Add target</button></div>
      </div>
      <p class="card-note" style="margin-top:10px">
        دامنه هدف و مسیرهای مجاز در <code>ScopeGuard</code> اعتبارسنجی می‌شوند؛ هیچ درخواستی بیرون از این محدوده ارسال نمی‌شود.
      </p>
    </div>

    <div class="card">
      <div class="card-head"><h2>هدف‌های ثبت‌شده</h2></div>
      ${state.targets.length ? `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Base URL</th><th>Scope</th><th>Created</th><th></th></tr></thead>
            <tbody>
              ${state.targets.map((target) => {
                const scope = target.scope_config || {};
                const prefixes = Array.isArray(scope.allowed_path_prefixes)
                  ? scope.allowed_path_prefixes.join(', ') : '—';
                return `
                  <tr>
                    <td class="cell-title">${esc(target.name)}</td>
                    <td class="mono cell-sub">${esc(target.base_url)}</td>
                    <td class="mono cell-sub">${esc(prefixes)}</td>
                    <td class="cell-sub">${esc(fmtDate(target.created_at))}</td>
                    <td><button type="button" class="btn btn-danger btn-sm" data-action="delete-target" data-id="${esc(target.id)}">Delete</button></td>
                  </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>` : '<div class="empty">هنوز هدفی ثبت نشده است.</div>'}
    </div>
  `;
}

// ──────────────────────────────────────────────
// VIEW: ASSISTANT
// ──────────────────────────────────────────────
async function loadSuggestions() {
  const data = await api('/api/assistant/suggestions');
  if (!Array.isArray(data?.suggestions)) throw Error('Invalid suggestions');
  state.chat.suggestions = data.suggestions;
}

function renderAssistant() {
  const messages = state.chat.messages;
  const suggestions = state.chat.suggestions;

  const bubble = (message) => {
    const items = (message.items || []).map((item) => {
      const id = item.finding_id || '';
      return `
        <div class="chat-item" data-finding="${esc(id)}">
          ${sevBadge(item.severity)} ${esc(item.title || '')}
          <span class="cell-sub mono">${esc(item.location || '')}</span>
        </div>`;
    }).join('');

    const links = (message.links || []).map((link) =>
      `<a class="btn btn-ghost btn-sm" href="${esc(link.href)}">${esc(link.label)}</a>`).join('');

    return `
      <div class="chat-msg ${message.role === 'user' ? 'user' : 'bot'}">${esc(message.text)}
          ${message.engine ? `<div class="cell-sub mono" dir="ltr">${esc(message.engine)}</div>` : ''}
        ${items ? `<div class="chat-items">${items}</div>` : ''}
        ${links ? `<div class="chat-suggest">${links}</div>` : ''}
      </div>`;
  };

  return `
    <div class="card">
      <div class="card-head"><h2>ShadowScanner Assistant</h2></div>
      <p class="card-note">
        پاسخ‌ها از داده‌های واقعی دیتابیس ساخته می‌شوند؛ دستیار فقط می‌خواند و وضعیتی را تغییر نمی‌دهد.
      </p>

      <div class="chat-log" id="chat-log">
        ${messages.length ? messages.map(bubble).join('') : `
          <div class="chat-msg bot">سلام! من دستیار محلی ShadowScanner هستم. مثلاً بپرسید: «یافته‌های بحرانی چیست؟»</div>`}
      </div>

      ${suggestions.length ? `
        <div class="chat-suggest">
          ${suggestions.map((text) =>
            `<button type="button" class="btn btn-ghost btn-sm" data-action="ask-suggestion" data-question="${esc(text)}">${esc(text)}</button>`).join('')}
        </div>` : ''}

      <div class="chat-input-row">
        <textarea id="chat-input" placeholder="سؤال خود را بنویسید… (Enter برای ارسال)"></textarea>
        <button type="button" class="btn btn-primary" data-action="ask-assistant" ${state.chat.pending ? 'disabled' : ''}>Send</button>
        <button type="button" class="btn btn-ghost" data-action="clear-chat" title="پاک کردن گفتگو">Clear</button>
      </div>
    </div>
  `;
}

function scrollChat() {
  const log = $('#chat-log');
  if (log) log.scrollTop = log.scrollHeight;
}

async function askAssistant(text) {
  const question = String(text || '').trim();
  if (!question || state.chat.pending) return;

  state.chat.pending = true;
  state.chat.messages.push({ role: 'user', text: question });
  render();
  scrollChat();

  try {
    const reply = await api('/api/assistant/ask', {
      method: 'POST',
      body: JSON.stringify({ question }),
    });
    state.chat.messages.push({
      role: 'bot',
      text: reply.text || '',
      engine: reply.engine,
      items: reply.items || [],
      links: reply.links || [],
    });
    if (Array.isArray(reply.suggestions) && reply.suggestions.length) {
      state.chat.suggestions = reply.suggestions;
    }
  } catch (error) {
    state.chat.messages.push({ role: 'bot', text: `خطا: ${error.message}` });
  } finally {
    state.chat.pending = false;
    render();
    scrollChat();
    const input = $('#chat-input');
    if (input) input.focus();
  }
}

// ──────────────────────────────────────────────
// MODAL: FINDING DETAIL + TRIAGE
// ──────────────────────────────────────────────
async function openFinding(findingId) {
  if (!findingId) return;
  state.modal = { findingId, loading: true, detail: null, triage: null };
  renderModal();

  try {
    const [detail, triage] = await Promise.all([
      api(`/api/findings/${encodeURIComponent(findingId)}`),
      api(`/api/triage/${encodeURIComponent(findingId)}`),
    ]);
    if (state.modal?.findingId !== findingId) return;
    state.triageVersions.set(findingId, triage.version);
    state.modal = { findingId, loading: false, detail, triage };
  } catch (error) {
    if (state.modal?.findingId !== findingId) return;
    state.modal = null;
    flash(error.message);
  }

  renderModal();
}

function renderModal() {
  const modal = $('#modal');
  const body = $('#modal-body');

  if (!state.modal) {
    modal.hidden = true;
    body.innerHTML = '';
    return;
  }

  if (state.modal.loading) {
    modal.hidden = false;
    body.innerHTML = '<div class="loading">در حال خواندن جزئیات یافته…</div>';
    return;
  }

  const detail = state.modal.detail || {};
  const triage = state.modal.triage || { status: 'open', validation: 'uncertain', note: '' };
  $('#modal-title').textContent = detail.title || 'جزئیات یافته';

  const renderEvidence = () => {
    const list = detail.evidences || [];
    if (!list.length) return '<div class="empty">شاهد جداگانه‌ای ثبت نشده است.</div>';

    return list.map((ev) => {
      const blocks = [
        ev.raw_data ? `<pre class="mono">${esc(ev.raw_data)}</pre>` : '',
        ev.request_data ? `<pre class="mono">${esc(ev.request_data)}</pre>` : '',
        ev.response_data ? `<pre class="mono">${esc(ev.response_data)}</pre>` : '',
        ev.payload && !ev.raw_data ? `<pre class="mono">${esc(ev.payload)}</pre>` : '',
      ].filter(Boolean).join('');

      return `
        <div class="card" style="margin-bottom:10px; padding:14px">
          <div class="card-head">
            <h3>${esc(ev.title || ev.ev_type || 'Evidence')}</h3>
            <span class="badge pill">${esc(ev.ev_type || '')}</span>
          </div>
          ${blocks || '<div class="cell-sub">(بدون داده متنی)</div>'}
        </div>`;
    }).join('');
  };

  const action = (status, label, cls) => `
    <button type="button" class="btn ${cls} btn-sm"
      data-action="triage-status" data-status="${esc(status)}"
      ${triage.status === status ? 'disabled' : ''}>${esc(label)}</button>`;

  body.innerHTML = `
    <div style="display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px">
      ${sevBadge(detail.severity)}
      ${triagePill(triage.status)}
      <span class="badge pill">Validation: ${esc(triage.validation || 'unknown')}</span>
      ${detail.cwe_id ? `<span class="badge pill">${esc(detail.cwe_id)}</span>` : ''}
      ${detail.category ? `<span class="badge pill">${esc(detail.category)}</span>` : ''}
      ${detail.confidence ? `<span class="badge pill">confidence: ${esc(detail.confidence)}</span>` : ''}
      ${detail.cvss_score ? `<span class="badge pill">CVSS ${esc(detail.cvss_score)}</span>` : ''}
    </div>

    ${detail.location ? `<p class="mono cell-sub">${esc(detail.http_method ? detail.http_method + ' ' : '')}${esc(detail.location)}${detail.parameter ? `  (param: ${esc(detail.parameter)})` : ''}</p>` : ''}

    <p class="cell-sub">Scan: ${esc(detail.scan_id || '—')} · ${esc(fmtDate(detail.created_at))}</p>
    <p class="cell-sub">${currentLang() === 'fa' ? 'زمان ثبت یافته نمایش داده می‌شود. نسخهٔ تحلیلگر ثبت نشده است. متن بازتولید، مدرک اجرای موفق نیست.' : 'Finding creation time. Analyzer version unavailable. A generated example does not verify execution.'}</p>
    <h3>Description</h3>
    <p>${esc(detail.description || '—')}</p>

    <h3>Impact</h3>
    <p>${esc(detail.impact || '—')}</p>

    <h3>Remediation</h3>
    <p>${esc(detail.remediation || '—')}</p>

    ${detail.evidence_summary ? `<h3>Summary</h3><p class="cell-sub">${esc(detail.evidence_summary)}</p>` : ''}

    <h3>Evidence &amp; PoC</h3>
    ${renderEvidence()}

    <h3>Triage</h3>
    <div class="row" style="margin-bottom:10px">
      <div><label for="triage-validation">Validation</label>
        <select id="triage-validation">
          <option value="uncertain" ${triage.validation === 'uncertain' ? 'selected' : ''}>نامشخص (Uncertain)</option>
          <option value="validated" ${triage.validation === 'validated' ? 'selected' : ''}>تأییدشده (Validated)</option>
          <option value="rejected" ${triage.validation === 'rejected' ? 'selected' : ''}>ردشده (Rejected)</option>
        </select>
      </div>
    </div>
    <label for="triage-note">Note</label>
    <textarea id="triage-note" placeholder="یادداشت تریاژ…">${esc(triage.note || '')}</textarea>

    <div class="modal-actions">
      ${action('open', 'Open', 'btn-ghost')}
      ${action('resolved', 'Resolved ✓', 'btn-primary')}
      ${action('dismissed', 'Dismissed', 'btn-ghost')}
      <button type="button" class="btn btn-ghost btn-sm" data-action="save-triage">Save note</button>
      <button type="button" class="btn btn-ghost btn-sm" data-action="copy-finding" data-id="${esc(state.modal.findingId)}">Copy for Agent</button>
    </div>
  `;

  const draft = state.triageDrafts.get(state.modal.findingId);
  if (draft) {
    $('#triage-note').value = draft.note;
    $('#triage-validation').value = draft.validation;
  }
  modal.hidden = false;
}

function closeModal() {
  state.modal = null;
  renderModal();
}

// ──────────────────────────────────────────────
// ACTIONS
// ──────────────────────────────────────────────
function findingForAgent(item, detail) {
  const lines = [
    `# ${item.title || detail.title || ''}`,
    `Severity: ${item.severity || ''} | ${item.cwe_id || ''} | ${item.location || ''}`,
    '',
    `Description: ${detail.description || ''}`,
    '',
    `Impact: ${detail.impact || ''}`,
    '',
    `Remediation: ${detail.remediation || ''}`,
  ];
  return lines.join('\n');
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('Copied to clipboard');
  } catch (_) {
    const area = document.createElement('textarea');
    area.value = text;
    document.body.appendChild(area);
    area.select();
    try { document.execCommand('copy'); toast('Copied to clipboard'); }
    catch (_err) { flash('کپی ناموفق بود؛ متن را دستی بردارید.'); }
    document.body.removeChild(area);
  }
}

async function handleAction(action, element) {
  if (state.busy) return;

  try {
    if (action === 'previous-page' || action === 'next-page') {
      state.page = Math.max(1, state.page + (action === 'next-page' ? 1 : -1));
      return setView('findings');
    }
    if (action === 'refresh') {
      await setView(state.view);
      return;
    }

    if (action === 'hero-start-scan') {
      const presetEl = $('#hero-preset');
      const preset = presetEl ? presetEl.value : 'quick';
      state.heroPreset = preset;
      if (preset === 'source') {
        window.location.hash = '#/source';
      } else {
        window.location.hash = '#/scans';
      }
      return;
    }

    if (action === 'clear-terminal') {
      state.terminalLogs = [];
      const box = $('#live-terminal');
      if (box) box.innerHTML = renderTerminalLines();
      return;
    }

    if (action === 'toggle-key-panel') {
      const pop = $('#key-popover');
      if (pop) pop.hidden = !pop.hidden;
      return;
    }

    if (action === 'clear-scan-filter') {
      state.filters.scanId = '';
      state.page = 1;
      await setView('findings');
      return;
    }

    if (action === 'close-modal') {
      closeModal();
      return;
    }

    if (action === 'close-source-detail') {
      state.sourceDetail = null;
      render();
      return;
    }

    if (action === 'copy-finding') {
      const id = element.dataset.id;
      if (state.modal && state.modal.findingId === id) {
        await copyText(findingForAgent(state.modal.triage || {}, state.modal.detail || {}));
        return;
      }
      const [detail, triage] = await Promise.all([
        api(`/api/findings/${encodeURIComponent(id)}`),
        api(`/api/triage/${encodeURIComponent(id)}`),
      ]);
      await copyText(findingForAgent(triage || {}, detail || {}));
      return;
    }

    if (action === 'triage-status' || action === 'save-triage') {
      if (state.triageBusy || !state.modal?.triage) return;
      const id = state.modal.findingId;
      const version = state.triageVersions.get(id);
      if (!Number.isInteger(version)) throw Error('Missing triage version');
      const draft = {validation: $('#triage-validation').value, note: $('#triage-note').value};
      const patch = action === 'save-triage' ? draft : {status: element.dataset.status};
      state.triageBusy = true;
      try {
        const updated = await api(`/api/triage/${encodeURIComponent(id)}`, {
          method: 'PATCH',
          headers: {'If-Match': String(version)},
          body: JSON.stringify({...patch, expected_version: version}),
        });
        state.triageVersions.set(id, updated.version);
        if (action === 'save-triage') state.triageDrafts.delete(id);
        else if (draft.note !== updated.note || draft.validation !== updated.validation) state.triageDrafts.set(id, draft);
        if (state.modal?.findingId === id) {
          state.modal.triage = updated;
          renderModal();
        }
        await loadTriage();
        render();
        toast('Triage saved');
      } catch (error) {
        if (error.status !== 409) throw error;
        state.triageDrafts.set(id, draft);
        if (state.modal?.findingId === id) await openFinding(id);
        flash(currentLang() === 'fa' ? 'رکورد تغییر کرده است. پیش‌نویس شما حفظ شد. قبل از ذخیره دوباره بررسی کنید.' : 'Record changed. Review your draft before saving again.');
      } finally {
        state.triageBusy = false;
      }
      return;
    }

    if (action === 'show-scan-findings') {
      state.page = 1;
      state.filters.scanId = element.dataset.id;
      window.location.hash = '#/findings';
      return;
    }

    if (action === 'open-source-scan') {
      const id = element.dataset.id;
      state.busy = true;
      state.sourceDetail = await api(`/api/source-scans/${encodeURIComponent(id)}`);
      state.busy = false;
      render();
      return;
    }

    if (action === 'export-scan') {
      const id = element.dataset.id;
      const format = element.dataset.format || 'html';
      state.busy = true;
      const report = await api(`/api/reports/${encodeURIComponent(id)}?format=${encodeURIComponent(format)}`, { method: 'POST' });
      state.busy = false;
      const dl = (report && report.download_url) || '';
      window.open(/^https?:\/\//i.test(dl) ? dl : (apiBaseCache || '') + dl, '_blank');
      toast('گزارش ساخته شد؛ دانلود شروع می‌شود');
      return;
    }

    if (action === 'save-api-key') {
      const input = $('#api-key-input');
      try { localStorage.setItem(API_KEY_STORAGE, (input ? input.value : '').trim()); } catch (_) { /* noop */ }
      const pop = $('#key-popover');
      if (pop) pop.hidden = true;
      toast('API key saved');
      await setView(state.view);
      return;
    }

    if (action === 'clear-api-key') {
      try { localStorage.removeItem(API_KEY_STORAGE); } catch (_) { /* noop */ }
      const input = $('#api-key-input');
      if (input) input.value = '';
      toast('API key cleared');
      await setView(state.view);
      return;
    }

    if (action === 'export-findings') {
      await exportFindingsCsv();
      return;
    }

    if (action === 'toggle-lang') {
      applyLang(currentLang() === 'fa' ? 'en' : 'fa');
      return;
    }

    if (action === 'toggle-theme') {
      const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
      applyTheme(next);
      return;
    }

    if (action === 'cancel-scan') {
      const id = element.dataset.id;
      state.busy = true;
      await api(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' });
      await loadScans();
      state.busy = false;
      render();
      toast(t('toast.cancelled'));
      return;
    }

    if (action === 'start-web-scan') {
      const targetId = $('#web-target').value;
      const profile = $('#web-profile').value;
      const authorizedBy = $('#web-authorized').value.trim();
      const confirmed = $('#web-confirmed').checked;

      if (!targetId) { flash('ابتدا یک هدف بسازید یا انتخاب کنید.'); return; }
      if (!authorizedBy) { flash('نام تأییدکننده مجوز لازم است.'); return; }
      if (!confirmed) { flash('بدون تیک تأیید مجوز، اسکن شروع نمی‌شود.'); return; }

      state.busy = true;
      flash(null);
      const created = await api('/api/scans/start', {
        method: 'POST',
        body: JSON.stringify({
          target_id: targetId,
          scan_type: 'full',
          config: { profile },
          authorized_by: authorizedBy,
          confirmed: true,
        }),
      });
      await loadScans();
      state.busy = false;
      render();
      toast('اسکن وب شروع شد');
      return;
    }

    if (action === 'start-source-scan') {
      const path = $('#source-path').value.trim();
      const authorizedBy = $('#source-authorized').value.trim();
      const confirmed = $('#source-confirmed').checked;
      const maxFiles = Number($('#source-max-files').value || 2000);

      if (!path) { flash('مسیر پروژه را وارد کنید.'); return; }
      if (!authorizedBy) { flash('نام تأییدکننده مجوز لازم است.'); return; }
      if (!confirmed) { flash('بدون تیک تأیید مجوز، اسکن شروع نمی‌شود.'); return; }

      state.busy = true;
      flash(null);
      const created = await api('/api/source-scans/start', {
        method: 'POST',
        body: JSON.stringify({
          path,
          authorized_by: authorizedBy,
          confirmed: true,
          config: { limits: { max_files: maxFiles } },
        }),
      });
      await loadScans();
      state.busy = false;
      render();
      toast('اسکن سورس شروع شد');
      return;
    }

    if (action === 'create-target') {
      const name = $('#target-name').value.trim();
      const baseUrl = $('#target-url').value.trim();
      const prefixRaw = $('#target-prefix').value.trim();
      const subdomains = $('#target-subdomains').checked;

      if (!name || !baseUrl) { flash('نام و آدرس پایه لازم است.'); return; }

      const prefixes = prefixRaw
        ? prefixRaw.split(',').map((part) => part.trim()).filter(Boolean)
        : ['/'];

      state.busy = true;
      flash(null);
      await api('/api/targets/', {
        method: 'POST',
        body: JSON.stringify({
          name,
          base_url: baseUrl,
          scope_config: { allowed_path_prefixes: prefixes, allow_subdomains: subdomains },
        }),
      });
      await loadTargets();
      state.busy = false;
      render();
      toast('هدف اضافه شد');
      return;
    }

    if (action === 'ask-assistant') {
      const input = $('#chat-input');
      await askAssistant(input ? input.value : '');
      return;
    }

    if (action === 'ask-suggestion') {
      await askAssistant(element.dataset.question || '');
      return;
    }

    if (action === 'clear-chat') {
      state.chat.messages = [];
      render();
      return;
    }

    if (action === 'delete-target') {
      const id = element.dataset.id;
      state.busy = true;
      await api(`/api/targets/${encodeURIComponent(id)}`, { method: 'DELETE' });
      await loadTargets();
      state.busy = false;
      render();
      toast('هدف حذف شد');
    }
  } catch (error) {
    state.busy = false;
    flash(error.message);
  }
}

// ──────────────────────────────────────────────
// EVENT DELEGATION
// ──────────────────────────────────────────────
document.addEventListener('click', (event) => {
  const actionEl = event.target.closest('[data-action]');
  if (actionEl) {
    event.preventDefault();
    handleAction(actionEl.dataset.action, actionEl);
    return;
  }

  const findingRow = event.target.closest('[data-finding]');
  if (findingRow) {
    openFinding(findingRow.dataset.finding);
  }
});

document.addEventListener('change', (event) => {
  const select = event.target.closest('[data-filter]');
  if (select) {
    state.filters[select.dataset.filter] = select.value;
    state.page = 1;
    setView('findings');
    return;
  }
  if (event.target.id === 'hero-preset') {
    state.heroPreset = event.target.value;
  }
});

document.addEventListener('keydown', (event) => {
  if (event.target && event.target.id === 'chat-input' && event.key === 'Enter' && !event.shiftKey) {
    event.preventDefault();
    askAssistant(event.target.value);
  }
});

$('#modal').addEventListener('click', (event) => {
  if (event.target.id === 'modal') closeModal();
});

window.addEventListener('hashchange', () => setView(currentViewFromHash()));

// polling سبک برای اسکن‌های در حال اجرا
let polling = false;
setInterval(async () => {
  if (state.modal || polling || document.hidden || state.busy) return;
  if (!['overview', 'scans', 'source'].includes(state.view)) return;

  const sequence = viewSequence;
  polling = true;
  try {
    if (state.dataError) return await setView(state.view);
    await Promise.all(state.view === 'overview' ? [loadScans(), loadTriage(), loadTargets()] : [loadScans()]);
    if (sequence !== viewSequence || state.modal || state.dataError) return;

    if (state.view === 'scans') {
      const list = $('#web-scan-list');
      if (list) list.innerHTML = renderWebScanList();
    } else if (state.view === 'source') {
      const list = $('#source-scan-list');
      if (list) list.innerHTML = renderSourceList();
    } else {
      render();
    }

    markRefresh();
  } catch (_) {
    if (sequence === viewSequence) {
      $('#last-refresh').textContent = currentLang() === 'fa' ? 'دادهٔ قبلی · خطای دریافت' : 'Stale · refresh failed';
    }
  } finally {
    polling = false;
  }
}, 5000);

// ── تم تیره/روشن ──
const THEME_KEY = 'shadowscanner-theme';

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem(THEME_KEY, theme); } catch (_) { /* noop */ }
  const button = $('#theme-toggle');
  if (button) button.textContent = theme === 'light' ? '🌙' : '☀️';
}

function initTheme() {
  let saved = '';
  try { saved = localStorage.getItem(THEME_KEY) || ''; } catch (_) { /* noop */ }
  applyTheme(saved === 'light' ? 'light' : 'dark');
}

// ── به‌روزرسانی زنده با WebSocket ──
function applyLive(snapshot) {
  if (!Array.isArray(snapshot?.scans) || state.dataError) return;
  const scans = snapshot.scans;
  const byId = new Map(scans.map((s) => [String(s.id), s]));
  let changed = false;

  state.scans = state.scans.map((scan) => {
    const live = byId.get(String(scan.id));
    if (live && typeof live.status === 'string' && live.status !== scan.status) {
      if (['completed', 'failed', 'cancelled'].includes(scan.status) &&
          ['pending', 'queued', 'running'].includes(live.status)) return scan;
      changed = true;
      recordStatus(live);
      scanSequence++;
      return { ...scan, status: live.status, completed_at: live.completed_at, error_message: live.error_message };
    }
    return scan;
  });

  state.livePhases = Object.fromEntries(scans.map((s) => [String(s.id), s.phases || []]));

  if (changed) {
    if (state.view === 'scans') {
      const list = $('#web-scan-list');
      if (list) list.innerHTML = renderWebScanList();
    } else if (state.view === 'overview' && !state.modal) {
      render();
    }
  }
}

function initLive() {
  if (!window.WebSocket) return;
  const connect = async () => {
    if (apiKey()) return; // authenticated sessions use HTTP polling, never keys in URLs
    let base = '';
    try { base = await resolveApiBase(); } catch (_) { base = ''; }
    const httpOrigin = base || (location.protocol.startsWith('http') ? location.origin : 'http://127.0.0.1:3000');
    const wsOrigin = httpOrigin.replace(/^http/i, 'ws');
    let socket;
    try { socket = new WebSocket(`${wsOrigin}/ws/scans`); } catch (_) { setTimeout(connect, 8000); return; }
    socket.onmessage = (event) => {
      try { applyLive(JSON.parse(event.data)); } catch (_) { /* noop */ }
    };
    socket.onclose = () => { setTimeout(connect, 5000); };
  };
  connect();
}

// جستجوی اینباکس
let searchTimer = null;
document.addEventListener('input', (event) => {
  const search = event.target.closest('#findings-search');
  if (!search) return;
  clearTimeout(searchTimer);
  searchTimer = setTimeout(async () => {
    if (state.view !== 'findings') return;
    state.filters.query = search.value;
    state.page = 1;
    await setView('findings');
    const again = $('#findings-search');
    if (again) { again.focus(); again.setSelectionRange(again.value.length, again.value.length); }
  }, SS6_SEARCH_DEBOUNCE_MS);
});

// میان‌برهای صفحه‌کلید: / جستجو، Esc بستن مودال، t تم، l زبان
document.addEventListener('keydown', (event) => {
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test((event.target && event.target.tagName) || '');
  if (event.key === 'Escape' && state.modal) { closeModal(); return; }
  if (typing || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.key === '/') {
    event.preventDefault();
    if (state.view !== 'findings') { window.location.hash = '#/findings'; return; }
    const search = $('#findings-search');
    if (search) search.focus();
  } else if (event.key === 't' || event.key === 'T') {
    applyTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light');
  } else if (event.key === 'l' || event.key === 'L') {
    applyLang(currentLang() === 'fa' ? 'en' : 'fa');
  }
});

// شروع
try { const keyInput = $('#api-key-input'); if (keyInput) keyInput.value = apiKey(); } catch (_) { /* noop */ }
applyLang(currentLang());
initTheme();
initLive();
syncDocsLink();
resolveApiBase().then(syncDocsLink).catch(() => {});
setView(currentViewFromHash());
