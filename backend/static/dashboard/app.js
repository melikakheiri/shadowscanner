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
  modal: null,
  busy: false,
  lastRefresh: null,
};


// ── i18n: فارسی / English (منو، عنوان‌ها، برچسب‌ها و دکمه‌ها؛ متن‌های تولیدشده توسط سرور فارسی می‌مانند) ──
const LANG_KEY = 'shadowscanner-lang';
const I18N = {
  fa: {
    'nav.overview': 'نمای کلی', 'nav.findings': 'یافته‌ها', 'nav.scans': 'اسکن‌های وب', 'nav.source': 'اسکن سورس‌کد',
    'nav.targets': 'هدف‌ها', 'nav.assistant': 'دستیار', 'nav.docs': 'مستندات API ↗',
    'app.sub': 'اسکن وب و سورس‌کد، کاملاً محلی و قاعده‌ای — بدون هیچ API یا مدل زبانی.',
    'top.refresh': 'به‌روزرسانی', 'top.theme': '☀️ روشن', 'top.lang': 'EN',
    'title.overview': 'نمای کلی', 'title.findings': 'یافته‌ها', 'title.scans': 'اسکن‌های وب',
    'title.source': 'اسکن سورس‌کد', 'title.targets': 'هدف‌ها', 'title.assistant': 'دستیار',
    'findings.search': 'جستجو در عنوان/محل/دسته…', 'findings.export': 'خروجی CSV',
    'sort.severity': 'مرتب‌سازی: شدت', 'sort.newest': 'مرتب‌سازی: جدیدترین',
    'sev.critical': 'بحرانی', 'sev.high': 'بالا', 'sev.medium': 'متوسط', 'sev.low': 'کم', 'sev.info': 'اطلاعاتی',
    'st.open': 'باز', 'st.resolved': 'حل‌شده', 'st.dismissed': 'ردشده',
    'scan.pending': 'در انتظار', 'scan.running': 'در حال اجرا', 'scan.completed': 'تمام‌شده', 'scan.failed': 'ناموفق', 'scan.cancelled': 'لغو‌شده',
    'th.title': 'عنوان', 'th.severity': 'شدت', 'th.validation': 'اعتبارسنجی', 'th.status': 'وضعیت', 'th.location': 'محل',
    'th.id': 'شناسه', 'th.target': 'هدف', 'th.profile': 'پروفایل', 'th.started': 'شروع',
    'btn.findings': 'یافته‌ها', 'btn.cancel': 'لغو', 'btn.report': 'گزارش',
    'toast.exported': 'خروجی CSV دانلود شد', 'toast.cancelled': 'اسکن لغو شد',
  },
  en: {
    'nav.overview': 'Overview', 'nav.findings': 'Findings', 'nav.scans': 'Web scans', 'nav.source': 'Source scans',
    'nav.targets': 'Targets', 'nav.assistant': 'Assistant', 'nav.docs': 'API docs ↗',
    'app.sub': 'Web & source-code scanning — fully local and rule-based, no API or LLM.',
    'top.refresh': 'Refresh', 'top.theme': '☀️ Light', 'top.lang': 'فا',
    'title.overview': 'Overview', 'title.findings': 'Findings', 'title.scans': 'Web scans',
    'title.source': 'Source scans', 'title.targets': 'Targets', 'title.assistant': 'Assistant',
    'findings.search': 'Search title / location / category…', 'findings.export': 'Export CSV',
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
  try { return localStorage.getItem(LANG_KEY) === 'en' ? 'en' : 'fa'; } catch (_) { return 'fa'; }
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
function scanStatusLabel(key) { return t('scan.' + key) || key; }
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
  return date.toLocaleString('fa-IR');
}

function shortId(id) {
  return id ? String(id).slice(0, 8) : '—';
}

function sevBadge(severity) {
  const key = String(severity || 'info').toLowerCase();
  return `<span class="badge sev-${esc(key)}">${esc(sevLabel(key) || key)}</span>`;
}

function statusPill(status) {
  const map = { completed: 'pill-ok', failed: 'pill-danger', cancelled: 'pill-warn' };
  return `<span class="badge ${map[status] || 'pill'}">${esc(scanStatusLabel(status) || status)}</span>`;
}

function triagePill(status) {
  const map = { open: 'pill-danger', resolved: 'pill-ok', dismissed: 'pill' };
  return `<span class="badge ${map[status] || 'pill'}">${esc(statusLabel(status) || status)}</span>`;
}

const API_KEY_STORAGE = 'shadowscanner-api-key';

function apiKey() {
  try { return localStorage.getItem(API_KEY_STORAGE) || ''; } catch (_) { return ''; }
}

async function api(path, options = {}) {
  const key = apiKey();
  const response = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(key ? { 'X-API-Key': key } : {}) },
    ...options,
  });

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
      detail = 'API key لازم است (یا کلید ذخیره‌شده اشتباه است). در بخش «API key» در ستون کناری کلید را وارد کنید.';
      const input = $('#api-key-input');
      if (input) input.focus();
    }

    if (data && typeof data === 'object' && data.detail) {
      detail = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail);
    }

    throw new Error(detail);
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
async function loadTriage() {
  state.triage = await api('/api/triage/');
}

async function loadScans() {
  const [scans, sourceScans] = await Promise.all([
    api('/api/scans/'),
    api('/api/source-scans/'),
  ]);
  state.scans = Array.isArray(scans) ? scans : [];
  state.sourceScans = Array.isArray(sourceScans) ? sourceScans : [];
}

async function loadTargets() {
  const targets = await api('/api/targets/');
  state.targets = Array.isArray(targets) ? targets : [];
}

async function loadRules() {
  if (state.rules) return;
  state.rules = await api('/api/source-scans/rules');
}

function markRefresh() {
  state.lastRefresh = new Date();
  const label = $('#last-refresh');
  if (label) label.textContent = `آخرین به‌روزرسانی: ${state.lastRefresh.toLocaleTimeString('fa-IR')}`;
}

// ──────────────────────────────────────────────
// ROUTER
// ──────────────────────────────────────────────
function currentViewFromHash() {
  const raw = (window.location.hash || '#/overview').replace(/^#\/?/, '').split('?')[0];
  return ['overview', 'findings', 'scans', 'source', 'targets', 'assistant'].includes(raw) ? raw : 'overview';
}

async function setView(view) {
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
    flash(error.message);
  }

  render();
}

// ──────────────────────────────────────────────
// RENDER: SHELL
// ──────────────────────────────────────────────
const TITLES = {
  overview: 'نمای کلی',
  findings: 'یافته‌ها',
  scans: 'اسکن‌های وب',
  source: 'اسکن سورس‌کد',
  targets: 'هدف‌ها',
  assistant: 'دستیار',
};

function render() {
  document.querySelectorAll('.nav-item[data-view]').forEach((item) => {
    item.classList.toggle('active', item.dataset.view === state.view);
  });

  $('#page-title').textContent = t('title.' + state.view);

  const openCount = (state.triage.items || []).filter((item) => item.status === 'open').length;
  $('#nav-findings-count').textContent = openCount.toLocaleString('fa-IR');

  const view = $('#view');

  if (state.view === 'overview') view.innerHTML = renderOverview();
  else if (state.view === 'findings') view.innerHTML = renderFindings();
  else if (state.view === 'scans') view.innerHTML = renderScans();
  else if (state.view === 'source') view.innerHTML = renderSource();
  else if (state.view === 'targets') view.innerHTML = renderTargets();
  else if (state.view === 'assistant') view.innerHTML = renderAssistant();

  markRefresh();
}

// ──────────────────────────────────────────────
// VIEW: OVERVIEW
// ──────────────────────────────────────────────
function renderOverview() {
  const items = state.triage.items || [];
  const counts = state.triage.counts || { total: 0, by_severity: {}, by_status: {} };
  const bySeverity = counts.by_severity || {};
  const byStatus = counts.by_status || {};
  const validated = items.filter((item) => item.validation === 'validated').length;
  const total = counts.total || 0;

  const cards = [
    { label: 'یافته‌های باز', value: byStatus.open || 0, sub: 'در انتظار تریاژ' },
    { label: 'کل یافته‌ها', value: total, sub: 'اسکن وب + سورس' },
    { label: 'تأییدشده', value: validated, sub: 'validation=validated' },
    { label: 'اسکن‌های وب', value: state.scans.length, sub: 'اجرا و تاریخچه' },
    { label: 'اسکن‌های سورس', value: state.sourceScans.length, sub: 'قاعده‌ای، بدون API' },
    { label: 'هدف‌ها', value: state.targets.length, sub: 'دامنه‌های مجاز' },
  ];

  const bars = SEVERITIES.map((sev) => {
    const value = bySeverity[sev] || 0;
    const percent = total ? Math.min(100, (value / total) * 100) : 0;
    const color = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e', info: '#64748b' }[sev];
    return `
      <div class="bar-row">
        ${sevBadge(sev)}
        <div class="bar-track"><div class="bar-fill" style="width:${percent}%;background:${color}"></div></div>
        <div class="bar-value">${Number(value).toLocaleString('fa-IR')}</div>
      </div>`;
  }).join('');

  const recent = [
    ...state.scans.map((scan) => ({ ...scan, kind: 'وب' })),
    ...state.sourceScans.map((scan) => ({ ...scan, kind: 'سورس' })),
  ]
    .sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')))
    .slice(0, 6);

  return `
    <div class="grid grid-3">
      ${cards.map((card) => `
        <div class="stat">
          <div class="stat-label">${esc(card.label)}</div>
          <div class="stat-value">${Number(card.value).toLocaleString('fa-IR')}</div>
          <div class="stat-sub">${esc(card.sub)}</div>
        </div>`).join('')}
    </div>

    <div class="grid grid-2">
      <div class="card">
        <div class="card-head"><h2>توزیع شدت</h2></div>
        <p class="card-note">درجه‌بندی بر پایه روبریك ثابت پروژه (بدون مدل زبانی).</p>
        ${total ? bars : '<div class="empty">هنوز یافته‌ای ثبت نشده است.</div>'}
      </div>

      <div class="card">
        <div class="card-head"><h2>اسکن‌های اخیر</h2></div>
        ${recent.length ? `
        <div class="table-wrap">
          <table>
            <thead><tr><th>نوع</th><th>شناسه</th><th>وضعیت</th><th>زمان</th></tr></thead>
            <tbody>
              ${recent.map((scan) => `
                <tr>
                  <td><span class="badge pill">${esc(scan.kind)}</span></td>
                  <td class="mono">${esc(shortId(scan.id))}</td>
                  <td>${statusPill(scan.status)}</td>
                  <td class="cell-sub">${esc(fmtDate(scan.started_at || scan.created_at))}</td>
                </tr>`).join('')}
            </tbody>
          </table>
        </div>` : '<div class="empty">هنوز اسکنی ثبت نشده است.</div>'}
      </div>
    </div>

    <div class="card">
      <div class="card-head"><h2>شروع سریع</h2></div>
      <p class="card-note">از منوی کنار یکی را انتخاب کنید. برای اسکن نیازی به هیچ کلید API نیست.</p>
      <div class="modal-actions">
        <a class="btn btn-primary" href="#/source">اسکن سورس‌کد</a>
        <a class="btn btn-ghost" href="#/scans">اسکن وب جدید</a>
        <a class="btn btn-ghost" href="#/findings">مرور یافته‌ها</a>
      </div>
    </div>
  `;
}

// ──────────────────────────────────────────────
// VIEW: FINDINGS
// ──────────────────────────────────────────────
function filteredFindings() {
  const filters = state.filters;
  const query = (filters.query || '').trim().toLowerCase();
  const list = (state.triage.items || []).filter((item) => {
    if (filters.severity && item.severity !== filters.severity) return false;
    if (filters.status && item.status !== filters.status) return false;
    if (filters.validation && item.validation !== filters.validation) return false;
    if (filters.scanId && item.scan_id !== filters.scanId) return false;
    if (query) {
      const haystack = `${item.title || ''} ${item.location || ''} ${item.category || ''} ${item.cwe_id || ''}`.toLowerCase();
      if (!haystack.includes(query)) return false;
    }
    return true;
  });

  if (filters.sort === 'newest') {
    list.sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0));
  } else {
    list.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  }
  return list;
}

function exportFindingsCsv() {
  const rows = filteredFindings();
  const columns = ['severity', 'status', 'validation', 'category', 'cwe_id', 'title', 'location', 'created_at'];
  const cell = (value) => `"${String(value == null ? '' : value).replace(/"/g, '""')}"`;
  const lines = ['\ufeff' + columns.join(',')];
  rows.forEach((item) => lines.push(columns.map((col) => cell(item[col])).join(',')));
  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `shadowscanner-findings-${new Date().toISOString().slice(0, 10)}.csv`;
  link.click();
  URL.revokeObjectURL(url);
  toast(`${t('toast.exported')} (${rows.length})`);
}

function renderFindings() {
  const items = filteredFindings();
  const filters = state.filters;

  const options = (map, selected, placeholder) => `
    <option value="">${esc(placeholder)}</option>
    ${Object.entries(map).map(([value, label]) =>
      `<option value="${esc(value)}" ${value === selected ? 'selected' : ''}>${esc(label)}</option>`
    ).join('')}`;

  return `
    <div class="card">
      <div class="row">
        <div class="shrink" style="flex:1 1 150px">
          <label for="filter-severity">شدت</label>
          <select id="filter-severity" data-filter="severity">${options(sevMap(), filters.severity, 'همه شدت‌ها')}</select>
        </div>
        <div class="shrink" style="flex:1 1 150px">
          <label for="filter-status">وضعیت</label>
          <select id="filter-status" data-filter="status">${options(statusMap(), filters.status, 'همه وضعیت‌ها')}</select>
        </div>
        <div class="shrink" style="flex:1 1 150px">
          <label for="filter-validation">اعتبارسنجی</label>
          <select id="filter-validation" data-filter="validation">${options(VALID_FA, filters.validation, 'همه')}</select>
        </div>
        <div class="shrink" style="flex:2 1 240px">
          <label for="findings-search">${t('th.title')}</label>
          <input id="findings-search" class="input" type="search" value="${esc(filters.query || '')}" placeholder="${esc(t('findings.search'))}" autocomplete="off" />
        </div>
        <div class="shrink">
          <label for="filter-sort">${t('th.severity')}</label>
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

      ${filters.scanId ? `
        <p class="card-note" style="margin-top:10px">
          فیلتر روی اسکن <span class="mono">${esc(shortId(filters.scanId))}</span> —
          <button type="button" class="btn btn-ghost btn-sm" data-action="clear-scan-filter">حذف فیلتر اسکن</button>
        </p>` : ''}

      <div class="table-wrap" style="margin-top:12px">
        ${items.length ? `
        <table>
          <thead>
            <tr><th>${t('th.title')}</th><th>${t('th.severity')}</th><th>${t('th.validation')}</th><th>${t('th.status')}</th><th>${t('th.location')}</th><th></th></tr>
          </thead>
          <tbody>
            ${items.map((item) => `
              <tr class="clickable" data-finding="${esc(item.finding_id)}">
                <td>
                  <div class="cell-title">${esc(item.title)}</div>
                  <div class="cell-sub">${esc(item.category || '')}${item.cwe_id ? ` · ${esc(item.cwe_id)}` : ''}</div>
                </td>
                <td>${sevBadge(item.severity)}</td>
                <td><span class="badge ${item.validation === 'validated' ? 'pill-ok' : item.validation === 'rejected' ? 'pill-danger' : 'pill'}">${esc(VALID_FA[item.validation] || item.validation)}</span></td>
                <td>${triagePill(item.status)}</td>
                <td class="mono cell-sub">${esc(item.location || '—')}</td>
                <td>
                  <button type="button" class="btn btn-ghost btn-sm" data-action="copy-finding" data-id="${esc(item.finding_id)}">کپی برای ایجنت</button>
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

  return `
    <div class="card">
      <div class="card-head"><h2>اسکن وب جدید</h2></div>
      <div class="alert">
        ⚠️ اسکن فعال فقط روی هدفی مجاز است که مالک آن هستید یا مجوز تست آن را دارید.
        بدون نام تأییدکننده و تیک تأیید، اسکن شروع نمی‌شود.
      </div>
      <div class="row">
        <div><label for="web-target">هدف</label><select id="web-target">${targetOptions}</select></div>
        <div><label for="web-profile">پروفایل</label>
          <select id="web-profile">
            <option value="safe">safe — فقط پسیو (پیش‌فرض)</option>
            <option value="assessment">assessment — تحلیل بدون تست فعال</option>
            <option value="lab-active">lab-active — با تست‌های فعال</option>
          </select>
        </div>
        <div><label for="web-authorized">نام تأییدکننده مجوز</label>
          <input id="web-authorized" class="input" placeholder="مثلاً: tester" />
          <label class="row" style="gap:8px; margin-top:8px; cursor:pointer">
            <input type="checkbox" id="web-smuggling" /> تست Request Smuggling (پرخطر — فقط با مجوز کتبی)
          </label>
        </div>
        <div class="shrink">
          <label class="check"><input type="checkbox" id="web-confirmed" /> تأیید می‌کنم مجوز تست را دارم</label>
        </div>
        <div class="shrink">
          <button type="button" class="btn btn-primary" data-action="start-web-scan">شروع اسکن</button>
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
                  <button type="button" class="btn btn-ghost btn-sm" data-action="show-scan-findings" data-id="${esc(scan.id)}">یافته‌ها</button>
                  ${scan.status === 'completed' ? `<button type="button" class="btn btn-ghost btn-sm" data-action="export-scan" data-id="${esc(scan.id)}" data-format="html" title="گزارش HTML">گزارش</button><button type="button" class="btn btn-ghost btn-sm" data-action="export-scan" data-id="${esc(scan.id)}" data-format="sarif" title="SARIF / JSON">SARIF</button>` : ''}
                  ${active ? `<button type="button" class="btn btn-danger btn-sm" data-action="cancel-scan" data-id="${esc(scan.id)}">لغو</button>` : ''}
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
      <div class="card-head"><h2>اسکن سورس‌کد جدید</h2></div>
      <p class="card-note">
        ${Number(rules.count || 0).toLocaleString('fa-IR')} قاعده ثابت روی ${esc(languages || 'چند زبان')} —
        کد فقط خوانده می‌شود و هرگز اجرا نمی‌شود.
      </p>
      <div class="row">
        <div style="flex:1 1 300px">
          <label for="source-path">مسیر پروژه (داخل محیط اجرای بک‌اند)</label>
          <input id="source-path" class="input mono" dir="ltr" placeholder="/app  یا  H:\\projects\\my-app" />
        </div>
        <div><label for="source-authorized">نام تأییدکننده مجوز</label>
          <input id="source-authorized" class="input" placeholder="مثلاً: tester" />
        </div>
        <div><label for="source-max-files">سقف فایل‌ها</label>
          <input id="source-max-files" class="input" type="number" value="2000" min="1" max="2000" />
        </div>
        <div class="shrink">
          <label class="check"><input type="checkbox" id="source-confirmed" /> مجوز اسکن این مسیر را دارم</label>
        </div>
        <div class="shrink">
          <button type="button" class="btn btn-primary" data-action="start-source-scan">شروع اسکن</button>
        </div>
      </div>
      <p class="card-note" style="margin-top:10px">
        اگر بک‌اند داخل Docker اجرا می‌شود، فایل‌ها باید داخل کانتینر قابل دسترسی باشند
        (مثلاً یک volume در <code>docker-compose.yml</code> مانت کنید).
      </p>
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
        <thead><tr><th>شناسه</th><th>مسیر</th><th>وضعیت</th><th>یافته</th><th>شروع</th><th></th></tr></thead>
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
                <td>${source.findings === undefined ? '—' : Number(source.findings).toLocaleString('fa-IR')}</td>
                <td class="cell-sub">${esc(fmtDate(scan.started_at || scan.created_at))}</td>
                <td>
                  <button type="button" class="btn btn-ghost btn-sm" data-action="open-source-scan" data-id="${esc(scan.id)}">جزئیات</button>
                  ${active ? `<button type="button" class="btn btn-danger btn-sm" data-action="cancel-scan" data-id="${esc(scan.id)}">لغو</button>` : ''}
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
        <button type="button" class="btn btn-ghost btn-sm" data-action="close-source-detail">بستن</button>
      </div>

      <div class="grid grid-3" style="margin-bottom:12px">
        <div class="stat"><div class="stat-label">فایل‌های بررسی‌شده</div><div class="stat-value">${Number(source.files_scanned || 0).toLocaleString('fa-IR')}</div></div>
        <div class="stat"><div class="stat-label">خطوط بررسی‌شده</div><div class="stat-value">${Number(source.lines_scanned || 0).toLocaleString('fa-IR')}</div></div>
        <div class="stat"><div class="stat-label">یافته‌ها</div><div class="stat-value">${Number(source.findings || 0).toLocaleString('fa-IR')}</div></div>
      </div>

      ${source.limited ? '<div class="alert">اسکن به سقف تعیین‌شده رسید؛ پوشش کامل نیست.</div>' : ''}

      ${findings.length ? `
        <div class="table-wrap">
          <table>
            <thead><tr><th>عنوان</th><th>شدت</th><th>دسته</th><th>محل</th></tr></thead>
            <tbody>
              ${findings.map((item) => `
                <tr class="clickable" data-finding="${esc(item.id)}">
                  <td>
                    <div class="cell-title">${esc(item.title)}</div>
                    <div class="cell-sub">${esc(item.evidence_summary || '')}</div>
                  </td>
                  <td>${sevBadge(item.severity)}</td>
                  <td class="cell-sub">${esc(item.category || '')}${item.cwe_id ? ` · ${esc(item.cwe_id)}` : ''}</td>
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
      <div class="card-head"><h2>هدف وب جدید</h2></div>
      <div class="row">
        <div><label for="target-name">نام</label><input id="target-name" class="input" placeholder="my-app" /></div>
        <div style="flex:1 1 260px"><label for="target-url">آدرس پایه</label><input id="target-url" class="input mono" dir="ltr" placeholder="http://localhost:18080" /></div>
        <div style="flex:1 1 220px"><label for="target-prefix">مسیرهای مجاز (با کاما)</label><input id="target-prefix" class="input mono" dir="ltr" placeholder="/" /></div>
        <div class="shrink"><label class="check"><input type="checkbox" id="target-subdomains" /> زیردامنه‌ها مجاز</label></div>
        <div class="shrink"><button type="button" class="btn btn-primary" data-action="create-target">افزودن</button></div>
      </div>
      <p class="card-note" style="margin-top:10px">
        دامنه هدف و مسیرهای مجاز در <code>ScopeGuard</code> استفاده می‌شوند؛ درخواست بیرون از این محدوده ارسال نمی‌شود.
      </p>
    </div>

    <div class="card">
      <div class="card-head"><h2>هدف‌های ثبت‌شده</h2></div>
      ${state.targets.length ? `
        <div class="table-wrap">
          <table>
            <thead><tr><th>نام</th><th>آدرس</th><th>محدوده</th><th>ایجاد</th><th></th></tr></thead>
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
                    <td><button type="button" class="btn btn-danger btn-sm" data-action="delete-target" data-id="${esc(target.id)}">حذف</button></td>
                  </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>` : '<div class="empty">هنوز هدفی ثبت نشده است.</div>'}
    </div>
  `;
}


// ──────────────────────────────────────────────
// VIEW: ASSISTANT (فاز ۶ — قاعده‌ای، بدون API)
// ──────────────────────────────────────────────
async function loadSuggestions() {
  if (state.chat.suggestions.length) return;

  try {
    const data = await api('/api/assistant/suggestions');
    state.chat.suggestions = Array.isArray(data.suggestions) ? data.suggestions : [];
  } catch (_) {
    state.chat.suggestions = [];
  }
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
        ${items ? `<div class="chat-items">${items}</div>` : ''}
        ${links ? `<div class="chat-suggest">${links}</div>` : ''}
      </div>`;
  };

  return `
    <div class="card">
      <div class="card-head"><h2>دستیار ShadowScanner</h2></div>
      <p class="card-note">
        پاسخ‌ها از داده‌های واقعی دیتابیس ساخته می‌شوند؛ هیچ مدل زبانی یا کلید API در کار نیست.
        دستیار فقط می‌خواند و وضعیتی را تغییر نمی‌دهد.
      </p>

      <div class="chat-log" id="chat-log">
        ${messages.length ? messages.map(bubble).join('') : `
          <div class="chat-msg bot">سلام! من دستیار محلی هستم. مثلاً بپرسید: «یافته‌های بحرانی چیست؟»</div>`}
      </div>

      ${suggestions.length ? `
        <div class="chat-suggest">
          ${suggestions.map((text) =>
            `<button type="button" class="btn btn-ghost btn-sm" data-action="ask-suggestion" data-question="${esc(text)}">${esc(text)}</button>`).join('')}
        </div>` : ''}

      <div class="chat-input-row">
        <textarea id="chat-input" placeholder="سؤال خود را بنویسید… (Enter برای ارسال)"></textarea>
        <button type="button" class="btn btn-primary" data-action="ask-assistant" ${state.chat.pending ? 'disabled' : ''}>ارسال</button>
        <button type="button" class="btn btn-ghost" data-action="clear-chat" title="پاک کردن گفتگو">پاک‌کردن</button>
      </div>
      <p class="chat-note">
        نمونه‌ها: «چند یافته باز دارم؟» · «سکرت‌ها را نشان بده» · «راه اصلاح بده» · «آخرین اسکن‌های سورس» · «چطور اسکن شروع کنم؟»
      </p>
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
  }
}

// ──────────────────────────────────────────────
// FINDING MODAL
// ──────────────────────────────────────────────
async function openFinding(findingId) {
  if (!findingId || state.busy) return;
  state.busy = true;

  try {
    const [detail, triage] = await Promise.all([
      api(`/api/findings/${encodeURIComponent(findingId)}`),
      api(`/api/triage/${encodeURIComponent(findingId)}`),
    ]);
    state.modal = { findingId, detail, triage };
    renderModal();
  } catch (error) {
    flash(error.message);
  } finally {
    state.busy = false;
  }
}

function renderEvidence() {
  const detail = (state.modal && state.modal.detail) || {};
  const evidences = detail.evidences || [];

  if (!evidences.length) return '<p class="cell-sub">شاهدی ثبت نشده است.</p>';

  return evidences.map((item) => `
    <div style="margin-bottom:12px">
      <div class="cell-title">${esc(item.title || item.ev_type)} <span class="badge pill">${esc(item.ev_type)}</span></div>
      ${item.request_data ? `<pre>${esc(item.request_data)}</pre>` : ''}
      ${item.response_data ? `<pre>${esc(item.response_data)}</pre>` : ''}
      ${item.raw_data ? `<pre>${esc(item.raw_data)}</pre>` : ''}
      ${item.payload ? `<div class="cell-sub">payload: <span class="mono">${esc(String(item.payload).slice(0, 200))}</span></div>` : ''}
    </div>`).join('');
}

function renderModal() {
  const modal = $('#modal');
  const body = $('#modal-body');

  if (!state.modal) {
    modal.hidden = true;
    body.innerHTML = '';
    return;
  }

  const detail = state.modal.detail || {};
  const triage = state.modal.triage || {};

  $('#modal-title').textContent = detail.title || 'جزئیات یافته';

  const action = (status, label, cls) => `
    <button type="button" class="btn ${cls} btn-sm" data-action="triage-status" data-status="${status}"
      ${triage.status === status ? 'disabled' : ''}>${label}</button>`;

  body.innerHTML = `
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px">
      ${sevBadge(detail.severity)}
      <span class="badge pill">${esc(detail.cwe_id || '—')}</span>
      <span class="badge pill">${esc(detail.category || '—')}</span>
      <span class="badge pill">اطمینان: ${esc(detail.confidence || '—')}</span>
      ${detail.is_exploited ? '<span class="badge pill-danger">استثمارشده (اجرا شده)</span>' : '<span class="badge pill">PoC اجرا نشده</span>'}
    </div>

    <p class="mono cell-sub">${esc(detail.location || '—')}${detail.parameter ? ` · پارامتر: ${esc(detail.parameter)}` : ''}</p>

    <p>${esc(detail.description || '')}</p>

    <h3>اثر (Impact)</h3>
    <p>${esc(detail.impact || '—')}</p>

    <h3>راه اصلاح (Remediation)</h3>
    <p>${esc(detail.remediation || '—')}</p>

    ${detail.evidence_summary ? `<h3>خلاصه شاهد</h3><p class="cell-sub">${esc(detail.evidence_summary)}</p>` : ''}

    <h3>شواهد</h3>
    ${renderEvidence()}

    <h3>تری‌اژ</h3>
    <div class="row" style="margin-bottom:10px">
      <div><label for="triage-validation">اعتبارسنجی</label>
        <select id="triage-validation">
          <option value="uncertain" ${triage.validation === 'uncertain' ? 'selected' : ''}>نامشخص</option>
          <option value="validated" ${triage.validation === 'validated' ? 'selected' : ''}>تأییدشده</option>
          <option value="rejected" ${triage.validation === 'rejected' ? 'selected' : ''}>ردشده</option>
        </select>
      </div>
    </div>
    <label for="triage-note">یادداشت</label>
    <textarea id="triage-note" placeholder="مثلاً: مرز مجوز بررسی شد…">${esc(triage.note || '')}</textarea>

    <div class="modal-actions">
      ${action('open', 'بازگشایی', 'btn-ghost')}
      ${action('resolved', 'حل‌شده', 'btn-primary')}
      ${action('dismissed', 'ردشده', 'btn-ghost')}
      <button type="button" class="btn btn-ghost btn-sm" data-action="save-triage">ذخیره یادداشت و اعتبارسنجی</button>
      <button type="button" class="btn btn-ghost btn-sm" data-action="copy-finding" data-id="${esc(state.modal.findingId)}">کپی برای ایجنت</button>
    </div>
  `;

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
    toast('در کلیپ‌بورد کپی شد');
  } catch (_) {
    const area = document.createElement('textarea');
    area.value = text;
    document.body.appendChild(area);
    area.select();
    try { document.execCommand('copy'); toast('در کلیپ‌بورد کپی شد'); }
    catch (error) { flash('کپی ناموفق بود؛ متن را دستی بردارید.'); }
    document.body.removeChild(area);
  }
}

async function handleAction(action, element) {
  if (state.busy) return;

  try {
    if (action === 'refresh') {
      await setView(state.view);
      return;
    }

    if (action === 'clear-scan-filter') {
      state.filters.scanId = '';
      render();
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

    if (action === 'title-noop') return;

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

    if (action === 'triage-status') {
      const status = element.dataset.status;
      state.busy = true;
      await api(`/api/triage/${encodeURIComponent(state.modal.findingId)}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      await loadTriage();
      state.modal.triage = await api(`/api/triage/${encodeURIComponent(state.modal.findingId)}`);
      renderModal();
      render();
      toast(`وضعیت → ${statusLabel(status) || status}`);
      state.busy = false;
      return;
    }

    if (action === 'save-triage') {
      const validation = $('#triage-validation').value;
      const note = $('#triage-note').value;
      state.busy = true;
      await api(`/api/triage/${encodeURIComponent(state.modal.findingId)}`, {
        method: 'PATCH',
        body: JSON.stringify({ validation, note }),
      });
      await loadTriage();
      state.modal.triage = await api(`/api/triage/${encodeURIComponent(state.modal.findingId)}`);
      renderModal();
      render();
      toast('ذخیره شد');
      state.busy = false;
      return;
    }

    if (action === 'show-scan-findings') {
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
      window.open(report.download_url, '_blank');
      toast('گزارش ساخته شد؛ دانلود شروع می‌شود');
      return;
    }

    if (action === 'save-api-key') {
      const input = $('#api-key-input');
      try { localStorage.setItem(API_KEY_STORAGE, (input ? input.value : '').trim()); } catch (_) { /* noop */ }
      toast('API key ذخیره شد');
      await setView(state.view);
      return;
    }

    if (action === 'clear-api-key') {
      try { localStorage.removeItem(API_KEY_STORAGE); } catch (_) { /* noop */ }
      const input = $('#api-key-input');
      if (input) input.value = '';
      toast('API key پاک شد');
      await setView(state.view);
      return;
    }

    if (action === 'export-findings') {
      exportFindingsCsv();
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
      const smuggling = $('#web-smuggling') ? $('#web-smuggling').checked : false;

      if (!targetId) { flash('ابتدا یک هدف بسازید یا انتخاب کنید.'); return; }
      if (!authorizedBy) { flash('نام تأییدکننده مجوز لازم است.'); return; }
      if (!confirmed) { flash('بدون تیک تأیید مجوز، اسکن شروع نمی‌شود.'); return; }

      state.busy = true;
      flash(null);
      await api('/api/scans/start', {
        method: 'POST',
        body: JSON.stringify({
          target_id: targetId,
          scan_type: 'full',
          config: { profile, ...(smuggling ? { request_smuggling: true } : {}) },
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
      await api('/api/source-scans/start', {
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
      return;
    }
  } catch (error) {
    state.busy = false;
    flash(error.message);
  }
}

// ──────────────────────────────────────────────
// EVENTS
// ──────────────────────────────────────────────
document.addEventListener('click', (event) => {
  const actionEl = event.target.closest('[data-action]');

  if (actionEl) {
    event.preventDefault();
    handleAction(actionEl.dataset.action, actionEl);
    return;
  }

  const row = event.target.closest('tr[data-finding]');

  if (row) {
    openFinding(row.dataset.finding);
  }
});

document.addEventListener('change', (event) => {
  const select = event.target.closest('[data-filter]');

  if (select) {
    state.filters[select.dataset.filter] = select.value;
    render();
  }
});

document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && state.modal) closeModal();

  if (
    event.key === 'Enter' &&
    !event.shiftKey &&
    event.target &&
    event.target.id === 'chat-input'
  ) {
    event.preventDefault();
    askAssistant(event.target.value);
  }
});

$('#modal').addEventListener('click', (event) => {
  if (event.target.id === 'modal') closeModal();
});

window.addEventListener('hashchange', () => setView(currentViewFromHash()));

// polling سبک برای اسکن‌های در حال اجرا (بدون دست‌زدن به فرم‌ها)
setInterval(async () => {
  if (state.modal) return;
  if (!['overview', 'scans', 'source'].includes(state.view)) return;

  try {
    await Promise.all([loadScans(), loadTriage()]);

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
    /* polling نباید صفحه را خراب کند */
  }
}, 5000);

// ── تم روشن/روشن (با حفظ انتخاب کاربر) ─────────────────
const THEME_KEY = 'shadowscanner-theme';

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem(THEME_KEY, theme); } catch (_) { /* localStorage در دسترس نیست */ }
  const button = $('#theme-toggle');
  if (button) button.textContent = theme === 'light' ? '🌙 تیره' : '☀️ روشن';
}

function initTheme() {
  let saved = '';
  try { saved = localStorage.getItem(THEME_KEY) || ''; } catch (_) { /* noop */ }
  const prefersLight = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches;
  applyTheme(saved || (prefersLight ? 'light' : 'dark'));
}

// ── به‌روزرسانی زنده با WebSocket (fallback: polling) ─────
function applyLive(snapshot) {
  const scans = (snapshot && snapshot.scans) || [];
  const byId = new Map(scans.map((s) => [String(s.id), s]));
  let changed = false;

  state.scans = state.scans.map((scan) => {
    const live = byId.get(String(scan.id));
    if (live && live.status !== scan.status) {
      changed = true;
      return { ...scan, status: live.status, completed_at: live.completed_at, error_message: live.error_message };
    }
    return scan;
  });

  state.livePhases = Object.fromEntries(scans.map((s) => [String(s.id), s.phases || []]));

  if (changed && state.view === 'scans') {
    const list = $('#web-scan-list');
    if (list) list.innerHTML = renderWebScanList();
    if (state.modal) return;
    markRefresh();
  }
}

function initLive() {
  if (!window.WebSocket) return;
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const connect = () => {
    let socket;
    try { socket = new WebSocket(`${proto}://${location.host}/ws/scans`); } catch (_) { return; }
    socket.onmessage = (event) => {
      try { applyLive(JSON.parse(event.data)); } catch (_) { /* پیام نامعتبر نادیده گرفته می‌شود */ }
    };
    socket.onclose = () => { setTimeout(connect, 5000); };
  };
  connect();
}

// جستجوی اینباکس: فقط نمای یافته‌ها دوباره رندر می‌شود و فوکوس در input می‌ماند
let searchTimer = null;
document.addEventListener('input', (event) => {
  const search = event.target.closest('#findings-search');
  if (!search) return;
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    state.filters.query = search.value;
    render();
    const again = $('#findings-search');
    if (again) { again.focus(); again.setSelectionRange(again.value.length, again.value.length); }
  }, 180);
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
setView(currentViewFromHash());
