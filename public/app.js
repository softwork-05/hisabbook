import { initializeApp } from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signInWithRedirect,
  getRedirectResult,
  signOut,
  onAuthStateChanged,
  setPersistence,
  browserLocalPersistence,
  browserSessionPersistence,
  inMemoryPersistence
} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js';
import {
  getFirestore,
  initializeFirestore,
  persistentLocalCache,
  persistentMultipleTabManager,
  memoryLocalCache,
  doc,
  collection,
  getDoc,
  getDocs,
  setDoc,
  updateDoc,
  deleteDoc,
  addDoc,
  query,
  where,
  orderBy,
  limit,
  onSnapshot,
  arrayUnion,
  arrayRemove,
  deleteField,
  serverTimestamp
} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js';
import { FIREBASE_CONFIG, resolveApiBase, isLocalOrSameOriginApiHost } from './firebase-config.js';
import {
  PROVIDER_ORDER,
  DEFAULT_PROVIDERS,
  roundPkr,
  stripSensitive,
  resolveHouseholdRole,
  maskAccount,
  validateSharePair,
  getOrderedProviders,
  buildFingerprint,
  findDuplicateMonth,
  normalizeMonthBills,
  computeHouseholdMonthSummary,
  validateNewReimbursement,
  buildOwnerViewerSummary
} from './ledger-logic.js';

const $ = (id) => document.getElementById(id);
const money = (n) => Number(n || 0).toLocaleString('en-PK', { maximumFractionDigits: 2 });

const PROVIDER_ICONS = {
  iesco: '⚡',
  sngpl: '🔥',
  nayatel: '🌐',
  rwasa: '💧',
  security: '🛡️'
};

const runtimeSecrets = { nayatelPassword: '' };
let deferredInstallPrompt = null;

function currentCalendarMonth() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
}

function todayIso() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

$('month').value = currentCalendarMonth();
$('pMonth').value = currentCalendarMonth();

function safeSessionGet(key) {
  try {
    return window.sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeSessionSet(key, val) {
  try {
    window.sessionStorage.setItem(key, val);
    return true;
  } catch {
    return false;
  }
}

function safeSessionRemove(key) {
  try {
    window.sessionStorage.removeItem(key);
  } catch {
    // Ignore storage access errors in restricted browsers
  }
}

const app = initializeApp(FIREBASE_CONFIG);
const auth = getAuth(app);
let authPersistenceNote = '';
const authPersistenceReady = (async () => {
  for (const [mode, label] of [
    [browserLocalPersistence, 'local'],
    [browserSessionPersistence, 'session'],
    [inMemoryPersistence, 'memory']
  ]) {
    try {
      await setPersistence(auth, mode);
      if (label !== 'local') {
        authPersistenceNote =
          label === 'session'
            ? 'Browser storage is restricted; sign-in will last for this tab session only.'
            : 'Browser cookies/storage are disabled; you may need to sign in again after refreshing.';
      }
      return label;
    } catch {
      // Try next persistence fallback for strict mobile browsers / Private mode
    }
  }
  return 'memory';
})();

let db;
const hasIndexedDb = typeof indexedDB !== 'undefined';
try {
  db = initializeFirestore(app, {
    localCache: hasIndexedDb
      ? persistentLocalCache({ tabManager: persistentMultipleTabManager() })
      : memoryLocalCache(),
    experimentalAutoDetectLongPolling: true
  });
} catch {
  try {
    db = initializeFirestore(app, {
      localCache: memoryLocalCache(),
      experimentalAutoDetectLongPolling: true
    });
  } catch {
    db = getFirestore(app);
  }
}

const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

const state = {
  user: null,
  householdId: '',
  household: null,
  role: 'unknown',
  householdReady: false,
  providers: structuredClone(DEFAULT_PROVIDERS),
  monthsByKey: {},
  viewerSummariesByKey: {},
  viewerMembers: [],
  reimbursements: [],
  invitations: [],
  pendingInvitesForMe: [],
  history: [],
  personalExpenses: [],
  showUnmaskedAccounts: false,
  settingsDirty: false,
  settingsRenderedRole: null,
  householdUnsubs: [],
  personalUnsubs: []
};

function isHouseholdReady() {
  return Boolean(
    state.user &&
      state.householdId &&
      state.household &&
      state.householdReady &&
      (state.role === 'owner' || state.role === 'cousin' || state.role === 'father')
  );
}

function isAuthorizedOwner() {
  return isHouseholdReady() && state.role === 'owner';
}

function isAuthorizedFather() {
  return isHouseholdReady() && state.role === 'father';
}

async function runFirestoreStep(step, path, fn, { optional = false } = {}) {
  console.info(`[HisabBook][Firestore] -> ${step}`, { path, uid: state.user?.uid || '' });
  try {
    const res = await fn();
    console.info(`[HisabBook][Firestore] OK ${step}`, { path });
    return res;
  } catch (err) {
    const code = err?.code || 'unknown';
    const message = err?.message || String(err);
    const logFn = optional ? console.warn : console.error;
    logFn(`[HisabBook][Firestore] ${optional ? 'SKIPPED' : 'FAILED'} ${step}`, { path, code, message, err });
    const wrapped = new Error(`${message} (step: ${step}, path: ${path}, code: ${code})`);
    wrapped.code = code;
    wrapped.step = step;
    wrapped.firestorePath = path;
    wrapped.originalMessage = message;
    wrapped.cause = err;
    throw wrapped;
  }
}

function el(tag, text, parent, cls = '') {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null && text !== '') e.textContent = text;
  if (cls) e.className = cls;
  if (parent) parent.append(e);
  return e;
}

function setSyncStatus(text, isOffline = false) {
  const pill = $('syncPill');
  pill.textContent = text;
  pill.classList.toggle('offline', isOffline);
}

async function sha256Hex(str) {
  const bytes = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function applyRoleTheme() {
  const ready = isHouseholdReady();
  const isCousin = ready && state.role === 'cousin';
  const isOwner = ready && state.role === 'owner';
  const isFather = ready && state.role === 'father';
  document.body.classList.toggle('theme-cousin', isCousin);
  document.body.classList.toggle('theme-father', isFather);

  const themeMeta = document.querySelector('meta[name="theme-color"]');
  if (themeMeta) {
    themeMeta.content = isFather ? '#4338ca' : isCousin ? '#1d4ed8' : '#065f46';
  }

  $('roleBadge').textContent = isFather
    ? 'Father (Viewer)'
    : isCousin
      ? 'Cousin (Receivable)'
      : isOwner
        ? 'Owner (Payable)'
        : state.householdId && !state.household
          ? 'Connecting…'
          : state.householdId
            ? 'Role Unverified'
            : 'Pending Setup';
  $('roleBadge').className = isFather || isCousin ? 'badge info' : isOwner ? 'badge ok' : 'badge warn';
  $('householdSubtitle').textContent = state.household?.name
    ? `${state.household.name} · ${isFather ? 'Read-only owner share summary' : 'Shared household ledger'}`
    : 'Shared household utility ledger';

  $('navTabs').hidden = isFather;
  if (isFather && $('dashboardPanel').hidden) {
    switchTab('dashboard');
  }
  $('monthLabel').textContent = isFather ? 'Billing month' : 'Reimbursement month';
  $('monthActionButtons').hidden = isFather;
  $('openPayModalBtn').hidden = !isOwner;
  $('openPayModalBtn').disabled = !isOwner;
  $('fetchAll').disabled = !ready || isFather;
  $('inviteOwnerControls').hidden = !isOwner;
  $('personalExpensesSection').hidden = isFather;
  $('fatherHistorySection').hidden = !isFather;
  if (isFather) $('pendingConfirmSection').hidden = true;
  $('appFooter').textContent = isFather
    ? 'Missing bills remain Pending and are never counted as zero. Real-time read-only share summary synced via Firebase.'
    : 'Missing bills remain pending and are never counted as zero. Real-time sync powered by Firebase Cloud Firestore.';
}

function switchTab(name) {
  const safeName = isAuthorizedFather() ? 'dashboard' : name;
  const tabs = ['dashboard', 'history', 'members', 'settings'];
  const panelMap = {
    dashboard: 'dashboardPanel',
    history: 'historyPanel',
    members: 'membersPanel',
    settings: 'settingsPanel'
  };
  const btnMap = {
    dashboard: 'tabDashboard',
    history: 'tabHistory',
    members: 'tabMembers',
    settings: 'tabSettings'
  };
  for (const t of tabs) {
    const active = t === safeName;
    $(panelMap[t]).hidden = !active;
    $(btnMap[t]).setAttribute('aria-selected', String(active));
  }
  if (safeName === 'settings') renderSettingsForm({ force: !state.settingsDirty });
}

$('tabDashboard').onclick = () => switchTab('dashboard');
$('tabHistory').onclick = () => switchTab('history');
$('tabMembers').onclick = () => switchTab('members');
$('tabSettings').onclick = () => switchTab('settings');

$('toggleMaskBtn').onclick = () => {
  state.showUnmaskedAccounts = !state.showUnmaskedAccounts;
  $('toggleMaskBtn').textContent = state.showUnmaskedAccounts ? 'Hide account numbers' : 'Show account numbers';
  renderDashboard();
};

$('month').onchange = () => renderAll();

function formatMemberLabel(uid) {
  if (!uid) return '—';
  const m = state.household?.members?.[uid];
  if (m?.displayName) return m.displayName;
  if (m?.email) return m.email.split('@')[0];
  return uid === state.user?.uid ? 'You' : 'Member';
}

function renderInviteBanner() {
  const banner = $('inviteBanner');
  banner.replaceChildren();
  const pending = state.pendingInvitesForMe.filter((inv) => inv.status === 'pending' && inv.householdId !== state.householdId);
  if (!pending.length) {
    banner.hidden = true;
    return;
  }
  banner.hidden = false;
  const inv = pending[0];
  const invRoleLabel = inv.role === 'father' ? 'Father (Read-Only Viewer)' : 'Cousin';
  const info = el('div', '', banner);
  el('strong', `Household Invitation from ${inv.ownerEmail || 'Owner'}`, info);
  el('div', `Join shared household "${inv.householdName || 'Shared Household'}" as ${invRoleLabel}`, info, 'subtitle');

  const actions = el('div', '', banner, 'card-actions');
  const accBtn = el('button', 'Accept Invitation', actions, 'sm');
  accBtn.type = 'button';
  accBtn.onclick = () => acceptHouseholdInvite(inv);

  const decBtn = el('button', 'Decline', actions, 'secondary sm');
  decBtn.type = 'button';
  decBtn.onclick = () => declineHouseholdInvite(inv);
}

function renderHeroAndPending(month, summary) {
  const isCousin = state.role === 'cousin';
  $('heroEyebrow').textContent = isCousin
    ? 'Receivable from owner · Remaining balance (PKR)'
    : 'Total I owe cousin · Remaining balance (PKR)';
  $('total').textContent = `Rs. ${money(summary.remainingOwedByOwner)}`;

  const statsEl = $('heroStats');
  statsEl.replaceChildren();
  const statPairs = isCousin
    ? [
        ['Shared utilities total', `Rs. ${money(summary.grossSharedExpenses)}`],
        ['My own share', `Rs. ${money(summary.cousinShareTotal)}`],
        ['Receivable share', `Rs. ${money(summary.ownerShareTotal)}`],
        ['Already received', `Rs. ${money(summary.confirmedPaidTotal)}`],
        ['Pending my confirm', `Rs. ${money(summary.pendingConfirmationTotal)}`]
      ]
    : [
        ['Shared utilities total', `Rs. ${money(summary.grossSharedExpenses)}`],
        ['My total share', `Rs. ${money(summary.ownerShareTotal)}`],
        ['Confirmed paid', `Rs. ${money(summary.confirmedPaidTotal)}`],
        ['Awaiting confirm', `Rs. ${money(summary.pendingConfirmationTotal)}`]
      ];

  for (const [label, val] of statPairs) {
    const box = el('div', '', statsEl);
    el('div', label, box, 'hero-stat-label');
    el('div', val, box, 'hero-stat-val');
  }

  const metaParts = [];
  if (summary.pendingBillCount > 0) {
    metaParts.push(`Partial total · ${summary.pendingBillCount} bill(s) missing`);
  } else {
    metaParts.push('All 5 monthly bills recorded ✓');
  }
  if (summary.duplicateCount > 0) metaParts.push(`${summary.duplicateCount} duplicate invoice excluded`);
  $('complete').textContent = metaParts.join(' · ');

  $('openPayModalBtn').disabled = !isAuthorizedOwner() || summary.remainingOwedByOwner <= 0.01;

  // Pending reimbursements confirmation panel
  const pendingConfirmations = state.reimbursements.filter(
    (r) => r.month === month && r.status === 'pending_confirmation'
  );
  const confirmBox = $('pendingConfirmSection');
  confirmBox.replaceChildren();
  if (!pendingConfirmations.length) {
    confirmBox.hidden = true;
    return;
  }

  confirmBox.hidden = false;
  el(
    'strong',
    isCousin
      ? `Action required: Confirm ${pendingConfirmations.length} reimbursement payment(s) received`
      : `Awaiting cousin confirmation (${pendingConfirmations.length} payment(s))`,
    confirmBox
  );

  for (const pay of pendingConfirmations) {
    const row = el('div', '', confirmBox, 'pending-item');
    const targetName = pay.billId === 'monthly_all' ? 'Monthly balance' : DEFAULT_PROVIDERS[pay.billId]?.name || pay.billId;
    const left = el('div', '', row);
    el('div', `Rs. ${money(pay.amount)} · ${targetName}`, left, 'bill-title');
    el(
      'div',
      `Submitted ${pay.paidDate || 'today'} by ${formatMemberLabel(pay.paidByUid)}${pay.note ? ` · ${pay.note}` : ''}`,
      left,
      'meta-line'
    );

    const btns = el('div', '', row, 'card-actions');
    if (pay.paidByUid !== state.user?.uid) {
      const okBtn = el('button', 'Confirm Received', btns, 'sm');
      okBtn.type = 'button';
      okBtn.onclick = () => respondToReimbursement(pay, 'confirmed');

      const rejBtn = el('button', 'Reject', btns, 'secondary sm');
      rejBtn.type = 'button';
      rejBtn.onclick = () => respondToReimbursement(pay, 'rejected');
    } else {
      const cancelBtn = el('button', 'Cancel', btns, 'secondary sm');
      cancelBtn.type = 'button';
      cancelBtn.onclick = () => cancelPendingReimbursement(pay);
    }
  }
}

function renderFatherDashboard(month) {
  const vs = state.viewerSummariesByKey[month] || null;
  const recordedCount = vs ? Number(vs.recordedBillCount || 0) : 0;
  const pendingCount = vs ? Number(vs.pendingBillCount || 0) : PROVIDER_ORDER.length;
  const duplicateCount = vs ? Number(vs.duplicateCount || 0) : 0;
  const ownerShareTotal = vs && Number.isFinite(vs.ownerShareTotal) ? vs.ownerShareTotal : 0;

  $('heroEyebrow').textContent = `Owner's monthly utility shares (${month}) · PKR`;
  $('total').textContent = `Rs. ${money(ownerShareTotal)}`;

  const statsEl = $('heroStats');
  statsEl.replaceChildren();
  const statPairs = [
    ['Billing month', month],
    ['Bills recorded', `${recordedCount} / ${PROVIDER_ORDER.length}`],
    ['Missing bills', String(pendingCount)]
  ];
  if (duplicateCount > 0) {
    statPairs.push(['Duplicates excluded', String(duplicateCount)]);
  }
  for (const [label, val] of statPairs) {
    const box = el('div', '', statsEl);
    el('div', label, box, 'hero-stat-label');
    el('div', val, box, 'hero-stat-val');
  }

  if (!vs) {
    $('complete').textContent = `No bill summary synced for ${month} yet · Pending`;
  } else {
    const parts = [];
    if (pendingCount > 0) {
      parts.push(`Partial total · ${pendingCount} bill(s) pending`);
    } else {
      parts.push('All 5 monthly utility shares recorded ✓');
    }
    if (duplicateCount > 0) parts.push(`${duplicateCount} duplicate invoice excluded`);
    $('complete').textContent = parts.join(' · ');
  }

  $('pendingConfirmSection').hidden = true;
  $('bills').replaceChildren();

  for (const id of PROVIDER_ORDER) {
    const def = DEFAULT_PROVIDERS[id];
    const item = vs?.items?.[id] || null;
    const available = Boolean(item?.available && Number.isFinite(item?.ownerShareAmount));
    const isDuplicate = Boolean(item?.isDuplicate);
    const sharePct = Number.isFinite(item?.ownerShare) ? item.ownerShare : null;

    const card = el('article', '', $('bills'), `bill-card${isDuplicate ? ' is-settled' : ''}`);
    const head = el('div', '', card, 'bill-head');

    const idWrap = el('div', '', head, 'bill-id');
    el('div', PROVIDER_ICONS[id] || '📄', idWrap, 'bill-icon');
    const titleWrap = el('div', '', idWrap);
    el('h3', item?.name || def.name, titleWrap, 'bill-title');
    el(
      'div',
      sharePct !== null ? `Owner's ${sharePct}% share` : "Owner's configured share",
      titleWrap,
      'meta-line'
    );

    el(
      'div',
      available ? `Rs. ${money(item.ownerShareAmount)}` : isDuplicate ? 'Duplicate' : 'Pending',
      head,
      `bill-share${!available ? (isDuplicate ? ' excluded' : ' pending') : ''}`
    );

    const badges = el('div', '', card, 'badges');
    if (available) {
      const invMonth = item.invoiceMonth || month;
      el('span', `Invoice: ${invMonth}`, badges, invMonth !== month ? 'badge info' : 'badge');
      if (item.due) el('span', `Due: ${item.due}`, badges, 'badge');
      if (sharePct !== null) el('span', `${sharePct}% share`, badges, 'badge ok');
    } else if (isDuplicate) {
      el('span', `Duplicate (counted in ${item.duplicateOf || 'previous month'})`, badges, 'badge danger');
    } else {
      el('span', 'Not Available / Pending', badges, 'badge warn');
      if (sharePct !== null) el('span', `Configured: ${sharePct}% share`, badges, 'badge');
    }
  }

  const fhBody = $('fatherHistoryBody');
  fhBody.replaceChildren();
  const keys = Object.keys(state.viewerSummariesByKey).sort((a, b) => b.localeCompare(a));
  if (!keys.length) {
    const tr = el('tr', '', fhBody);
    const td = el('td', 'No monthly share summaries synced yet.', tr);
    td.colSpan = 4;
  } else {
    for (const m of keys) {
      const s = state.viewerSummariesByKey[m];
      const tr = el('tr', '', fhBody);
      const tdMonth = el('td', '', tr);
      const linkBtn = el('button', m, tdMonth, 'ghost');
      linkBtn.type = 'button';
      linkBtn.onclick = () => {
        $('month').value = m;
        renderAll();
        window.scrollTo({ top: 0, behavior: 'smooth' });
      };
      el('td', `${Number(s?.recordedBillCount || 0)}/${PROVIDER_ORDER.length}`, tr);
      const statusTd = el('td', '', tr);
      const isComplete = Boolean(s?.complete);
      el(
        'span',
        isComplete ? 'Complete ✓' : `Partial (${Number(s?.pendingBillCount || 0)} pending)`,
        statusTd,
        isComplete ? 'badge ok' : 'badge warn'
      );
      el('td', `Rs. ${money(s?.ownerShareTotal || 0)}`, tr);
    }
  }
}

function renderDashboard() {
  const month = $('month').value || currentCalendarMonth();
  if (isAuthorizedFather()) {
    renderFatherDashboard(month);
    return;
  }
  const rawBills = state.monthsByKey[month]?.bills || {};
  const bills = normalizeMonthBills(month, rawBills, state.providers, state.monthsByKey);
  const summary = computeHouseholdMonthSummary(month, bills, state.reimbursements, state.providers);

  renderHeroAndPending(month, summary);

  const isCousin = state.role === 'cousin';
  $('bills').replaceChildren();

  for (const p of getOrderedProviders(state.providers)) {
    const b = bills[p.id];
    const known = Boolean(b && Number.isFinite(b.amount) && b.amount > 0);
    const bs = summary.billStatus[p.id];
    const roleShare = known ? (isCousin ? b.cousinShareAmount : b.ownerShareAmount) : 0;
    const sharePct = isCousin ? (b?.cousinShare ?? p.cousinShare) : (b?.ownerShare ?? p.ownerShare);
    const isExcluded = Boolean(b?.duplicateOf || (!isCousin && bs?.status === 'settled'));

    const card = el('article', '', $('bills'), `bill-card${isExcluded ? ' is-settled' : ''}`);
    const head = el('div', '', card, 'bill-head');

    const idWrap = el('div', '', head, 'bill-id');
    el('div', PROVIDER_ICONS[p.id] || '📄', idWrap, 'bill-icon');
    const titleWrap = el('div', '', idWrap);
    el('h3', p.name, titleWrap, 'bill-title');
    if (p.id !== 'security' && p.account) {
      const accDisplay = state.showUnmaskedAccounts ? p.account : maskAccount(p.account);
      el('div', `Account: ${accDisplay}`, titleWrap, 'meta-line');
    }

    el(
      'div',
      known ? `Rs. ${money(roleShare)}` : 'Pending',
      head,
      `bill-share${!known ? ' pending' : isExcluded ? ' excluded' : ''}`
    );

    const badges = el('div', '', card, 'badges');
    if (known) {
      el('span', `Invoice: ${b.invoiceMonth || month}`, badges, b.invoiceMonth && b.invoiceMonth !== month ? 'badge info' : 'badge');
      if (b.due) el('span', `Due: ${b.due}`, badges, 'badge');
      if (b.providerPaymentStatus) {
        const payOk = /paid/i.test(b.providerPaymentStatus) && !/unpaid/i.test(b.providerPaymentStatus);
        el('span', `Provider: ${b.providerPaymentStatus}`, badges, payOk ? 'badge ok' : 'badge warn');
      }
      if (b.duplicateOf) {
        el('span', `Duplicate (in ${b.duplicateOf})`, badges, 'badge danger');
      } else if (bs) {
        if (bs.status === 'settled') el('span', 'Reimbursement: Settled ✓', badges, 'badge ok');
        else if (bs.status === 'pending_confirmation') el('span', `Reimbursement: Rs. ${money(bs.pendingConfirmation)} awaiting confirm`, badges, 'badge warn');
        else if (bs.status === 'partial') el('span', `Reimbursement: Rs. ${money(bs.confirmedPaid)} confirmed`, badges, 'badge info');
        else if (bs.status === 'no_owner_share') el('span', 'Cousin 100% / Owner 0%', badges, 'badge');
        else el('span', `Reimbursement due: Rs. ${money(bs.remainingShare)}`, badges, 'badge warn');
      }
    } else {
      el('span', `My share ${sharePct}% · not fetched`, badges, 'badge warn');
    }

    el(
      'div',
      known
        ? `Total bill Rs. ${money(b.amount)} · Split ${b.ownerShare}% owner / ${b.cousinShare}% cousin · ${b.source || 'Saved'}`
        : `Split ${p.ownerShare}% owner / ${p.cousinShare}% cousin`,
      card,
      'meta-line'
    );

    const actions = el('div', '', card, 'card-actions');
    const ready = isHouseholdReady();
    if (known && isAuthorizedOwner() && !b.duplicateOf && bs && bs.remainingShare > 0.01 && summary.remainingOwedByOwner > 0.01) {
      const payThisBtn = el('button', `Mark as Paid (Rs. ${money(Math.min(bs.remainingShare, summary.remainingOwedByOwner))})`, actions, 'sm');
      payThisBtn.type = 'button';
      payThisBtn.onclick = () =>
        openPaymentModal({
          billId: p.id,
          suggestedAmount: Math.min(bs.remainingShare, summary.remainingOwedByOwner)
        });
    }

    if (p.id !== 'security' && p.account) {
      const refetchBtn = el('button', known ? '↻ Re-fetch' : '↻ Fetch bill', actions, 'secondary sm');
      refetchBtn.type = 'button';
      refetchBtn.disabled = !ready;
      refetchBtn.onclick = () => fetchProvidersFlow([p], { force: true });
    }

    if (p.id !== 'security') {
      const d = el('details', '', card);
      el('summary', 'Enter or correct bill manually', d);
      const form = el('div', '', d, 'manual-form');

      const amtInput = el('input', '', form);
      amtInput.type = 'number';
      amtInput.min = 0.01;
      amtInput.step = '0.01';
      amtInput.placeholder = 'Original monthly bill (PKR)';
      amtInput.value = known ? b.amount : '';
      amtInput.disabled = !ready;

      const dueInput = el('input', '', form);
      dueInput.type = 'date';
      dueInput.value = b?.due || '';
      dueInput.disabled = !ready;

      const invMonthInput = el('input', '', form);
      invMonthInput.type = 'month';
      invMonthInput.value = b?.invoiceMonth || month;
      invMonthInput.disabled = !ready;

      const provPayInput = el('input', '', form);
      provPayInput.type = 'text';
      provPayInput.placeholder = 'Provider status (e.g. Paid / Unpaid)';
      provPayInput.value = b?.providerPaymentStatus || '';
      provPayInput.disabled = !ready;

      const saveBtn = el('button', 'Save shared bill', form, 'full sm');
      saveBtn.type = 'button';
      saveBtn.disabled = !ready;
      saveBtn.onclick = async () => {
        if (!isHouseholdReady()) return;
        const val = +amtInput.value;
        if (!Number.isFinite(val) || val <= 0) return;
        await saveBillToHousehold(month, p, {
          amount: val,
          due: dueInput.value || '',
          invoiceMonth: invMonthInput.value || month,
          paymentStatus: provPayInput.value.trim(),
          source: `Manual entry (${formatMemberLabel(state.user?.uid)})`
        });
      };
    }
  }

  renderPersonalExpenses();
}

function renderPersonalExpenses() {
  const listEl = $('personalList');
  listEl.replaceChildren();
  const total = state.personalExpenses.reduce((sum, e) => sum + Number(e.amount || 0), 0);
  $('personalTotalBadge').textContent = `Private total: Rs. ${money(total)}`;

  if (!state.personalExpenses.length) {
    el('div', 'No private personal expenses added.', listEl, 'meta-line');
    return;
  }

  const sorted = [...state.personalExpenses].sort((a, b) => (b.month || '').localeCompare(a.month || ''));
  for (const exp of sorted) {
    const row = el('div', '', listEl, 'member-row');
    const info = el('div', '', row);
    el('strong', exp.title, info);
    el(
      'div',
      `Month: ${exp.month || '—'}${exp.due ? ` · Due: ${exp.due}` : ''} · ${exp.paid ? 'Paid ✓' : 'Unpaid'}`,
      info,
      'meta-line'
    );
    const right = el('div', '', row, 'card-actions');
    el('strong', `Rs. ${money(exp.amount)}`, right);
    const toggleBtn = el('button', exp.paid ? 'Mark unpaid' : 'Mark paid', right, 'secondary sm');
    toggleBtn.type = 'button';
    toggleBtn.onclick = async () => {
      await updateDoc(doc(db, 'users', state.user.uid, 'personalExpenses', exp.id), {
        paid: !exp.paid
      });
    };
    const delBtn = el('button', 'Delete', right, 'ghost');
    delBtn.type = 'button';
    delBtn.onclick = () => deleteDoc(doc(db, 'users', state.user.uid, 'personalExpenses', exp.id));
  }
}

function renderHistory() {
  const sumBody = $('monthlySummaryBody');
  sumBody.replaceChildren();
  const keys = Object.keys(state.monthsByKey).sort((a, b) => b.localeCompare(a));

  if (!keys.length) {
    const tr = el('tr', '', sumBody);
    const td = el('td', 'No monthly shared invoices stored yet.', tr);
    td.colSpan = 8;
  } else {
    for (const m of keys) {
      const bills = normalizeMonthBills(m, state.monthsByKey[m]?.bills || {}, state.providers, state.monthsByKey);
      const s = computeHouseholdMonthSummary(m, bills, state.reimbursements, state.providers);
      const tr = el('tr', '', sumBody);
      const tdMonth = el('td', '', tr);
      const linkBtn = el('button', m, tdMonth, 'ghost');
      linkBtn.type = 'button';
      linkBtn.onclick = () => {
        $('month').value = m;
        switchTab('dashboard');
        renderAll();
      };
      el('td', `Rs. ${money(s.grossSharedExpenses)}`, tr);
      el('td', `Rs. ${money(s.ownerShareTotal)}`, tr);
      el('td', `Rs. ${money(s.cousinShareTotal)}`, tr);
      el('td', `Rs. ${money(s.confirmedPaidTotal)}`, tr);
      el('td', `Rs. ${money(s.pendingConfirmationTotal)}`, tr);
      el('td', `Rs. ${money(s.remainingOwedByOwner)}`, tr);
      el('td', `${s.recordedBillCount}/${PROVIDER_ORDER.length}`, tr);
    }
  }

  const payBody = $('reimbursementBody');
  payBody.replaceChildren();
  const sortedPays = [...state.reimbursements].sort((a, b) => (b.paidDate || '').localeCompare(a.paidDate || ''));
  if (!sortedPays.length) {
    const tr = el('tr', '', payBody);
    const td = el('td', 'No reimbursements recorded yet.', tr);
    td.colSpan = 8;
  } else {
    for (const p of sortedPays) {
      const tr = el('tr', '', payBody);
      el('td', p.paidDate || '—', tr);
      el('td', p.month || '—', tr);
      el('td', p.billId === 'monthly_all' ? 'Monthly balance' : DEFAULT_PROVIDERS[p.billId]?.name || p.billId, tr);
      el('td', `Rs. ${money(p.amount)}`, tr);
      el('td', formatMemberLabel(p.paidByUid), tr);
      el('td', p.status === 'confirmed' ? `Confirmed ✓ (${formatMemberLabel(p.confirmedByUid)})` : p.status, tr);
      el('td', p.note || '—', tr);
      const actTd = el('td', '', tr);
      if (p.status === 'pending_confirmation' && p.paidByUid !== state.user?.uid) {
        const okBtn = el('button', 'Confirm Received', actTd, 'sm');
        okBtn.type = 'button';
        okBtn.onclick = () => respondToReimbursement(p, 'confirmed');
      } else if (p.status === 'pending_confirmation' && p.paidByUid === state.user?.uid) {
        const cBtn = el('button', 'Cancel', actTd, 'secondary sm');
        cBtn.type = 'button';
        cBtn.onclick = () => cancelPendingReimbursement(p);
      } else {
        el('span', '—', actTd);
      }
    }
  }

  const histBody = $('historyBody');
  histBody.replaceChildren();
  if (!state.history.length) {
    const tr = el('tr', '', histBody);
    const td = el('td', 'Bill fetch & update history will appear here.', tr);
    td.colSpan = 7;
  } else {
    for (const h of state.history) {
      const tr = el('tr', '', histBody);
      el('td', h.reimbursementMonth || '—', tr);
      el('td', DEFAULT_PROVIDERS[h.provider]?.name || h.provider || '—', tr);
      el('td', h.invoiceMonth || '—', tr);
      el('td', `Rs. ${money(h.amount)}`, tr);
      el('td', `Rs. ${money(h.ownerShareAmount)}`, tr);
      el('td', `Rs. ${money(h.cousinShareAmount)}`, tr);
      el('td', h.actorLabel || 'Member', tr);
    }
  }
}

function renderMembers() {
  if (isAuthorizedFather()) return;
  const list = $('membersList');
  list.replaceChildren();
  const hh = state.household;
  if (!hh) return;
  $('householdMeta').textContent = `Household ID: ${state.householdId}`;

  const roleLabels = {
    owner: 'Owner (Payable)',
    cousin: 'Cousin (Receivable)',
    father: 'Father (Viewer · Read-Only)'
  };
  const memberMap = new Map();
  for (const m of Object.values(hh.members || {})) {
    if (m?.uid) memberMap.set(m.uid, m);
  }
  for (const v of state.viewerMembers || []) {
    if (!v?.viewerUid) continue;
    memberMap.set(v.viewerUid, {
      uid: v.viewerUid,
      email: v.viewerEmail || '',
      displayName: v.displayName || '',
      photoURL: v.photoURL || '',
      role: v.role || 'father',
      isViewerAccess: true
    });
  }

  const entries = [...memberMap.values()];
  for (const m of entries) {
    const row = el('div', '', list, 'member-row');
    const left = el('div', '', row, 'bill-id');
    if (m.photoURL) {
      const img = el('img', '', left, 'avatar');
      img.src = m.photoURL;
      img.alt = m.displayName || m.email || 'Member';
    }
    const info = el('div', '', left);
    el('strong', m.displayName || m.email || m.uid, info);
    el('div', `${m.email || ''} · Role: ${roleLabels[m.role] || m.role || 'Member'}`, info, 'meta-line');

    if (isAuthorizedOwner() && m.uid !== hh.ownerUid) {
      const revBtn = el('button', 'Revoke Access', row, 'danger sm');
      revBtn.type = 'button';
      revBtn.onclick = () => revokeHouseholdMember(m);
    }
  }

  const invEl = $('invitationsList');
  invEl.replaceChildren();
  if (isAuthorizedOwner() && state.invitations.length) {
    el('h4', 'Sent Invitations', invEl, 'field-label');
    for (const inv of state.invitations) {
      const row = el('div', '', invEl, 'member-row');
      const left = el('div', '', row);
      el('strong', inv.inviteeEmail, left);
      const rLabel = inv.role === 'father' ? 'Father (Viewer)' : 'Cousin';
      el('div', `Role: ${rLabel} · Status: ${inv.status}`, left, 'meta-line');
      if (inv.status === 'pending') {
        const delBtn = el('button', 'Cancel Invite', row, 'secondary sm');
        delBtn.type = 'button';
        delBtn.onclick = () => cancelInvitation(inv);
      }
    }
  }
}

const PROVIDER_PLACEHOLDERS = {
  iesco: '14-digit reference no. (e.g. 12345678901234)',
  sngpl: '11-digit consumer no. (e.g. 10000000001)',
  nayatel: 'Nayatel User ID or Email',
  rwasa: 'Consumer no. (e.g. A123456789)'
};

function markSettingsDirty() {
  if (!isAuthorizedOwner()) return;
  state.settingsDirty = true;
  const msgEl = $('settingsError');
  msgEl.style.color = 'var(--warn)';
  msgEl.textContent = 'Unsaved changes — click Save Changes to sync to Firebase.';
}

function attachToggleField(parent, inputEl, initialHidden = false) {
  const wrap = el('div', '', parent, 'input-with-toggle');
  wrap.append(inputEl);
  const toggleBtn = el('button', initialHidden ? 'Show' : 'Hide', wrap, 'secondary sm');
  toggleBtn.type = 'button';
  toggleBtn.setAttribute('aria-label', 'Toggle visibility');
  toggleBtn.onclick = () => {
    const isHidden = inputEl.type === 'password';
    inputEl.type = isHidden ? 'text' : 'password';
    toggleBtn.textContent = isHidden ? 'Hide' : 'Show';
  };
  return wrap;
}

function renderSettingsForm({ force = false } = {}) {
  const isOwner = isAuthorizedOwner();
  const rolePill = $('settingsRolePill');
  rolePill.textContent = !state.householdId || !state.household
    ? 'Waiting for household'
    : isOwner
      ? 'Owner · Editable'
      : state.role === 'cousin'
        ? 'Cousin · Read-only'
        : 'Role Unverified';
  rolePill.className = isOwner ? 'badge ok' : 'badge info';

  const hhNameEl = $('householdNameInput');
  if (document.activeElement !== hhNameEl && !state.settingsDirty) {
    hhNameEl.value = state.household?.name || 'Shared Household';
  }
  hhNameEl.disabled = !isOwner;
  hhNameEl.oninput = markSettingsDirty;

  $('save').disabled = !isOwner;
  $('resetSettingsBtn').disabled = !isOwner;

  if (!isOwner) {
    $('settingsError').style.color = 'var(--ink-muted)';
    $('settingsError').textContent = !state.householdId
      ? 'Accept or decline your pending invitation first before editing settings.'
      : 'Read-only view: only the Household Owner can edit utility accounts and share percentages.';
  } else if (!state.settingsDirty) {
    $('settingsError').textContent = '';
  }

  const container = $('fields');
  const ordered = getOrderedProviders(state.providers);

  // Preserve live DOM & focus if structure for current role is already built
  if (!force && container.children.length > 0 && state.settingsRenderedRole === state.role) {
    if (state.settingsDirty) return;
    for (const p of ordered) {
      for (const inp of container.querySelectorAll(`input[data-id="${p.id}"]`)) {
        if (document.activeElement === inp) continue;
        const prop = inp.dataset.prop;
        if (prop === 'password') continue;
        inp.value = p[prop] ?? '';
      }
      const badge = container.querySelector(`[data-split-badge="${p.id}"]`);
      if (badge) badge.textContent = `${p.ownerShare}% / ${p.cousinShare}%`;
    }
    return;
  }

  state.settingsRenderedRole = state.role;
  container.replaceChildren();

  for (const p of ordered) {
    const group = el('div', '', container, 'settings-group');
    const cardHead = el('div', '', group, 'settings-card-head');
    el('h4', `${PROVIDER_ICONS[p.id] || ''} ${p.name}`, cardHead);
    const splitBadge = el('span', `${p.ownerShare}% / ${p.cousinShare}%`, cardHead, 'badge');
    splitBadge.dataset.splitBadge = p.id;

    if (p.id === 'security') {
      el('label', 'Monthly fixed amount (PKR)', group, 'field-label');
      const fixedInp = el('input', '', group);
      fixedInp.type = 'number';
      fixedInp.min = 0;
      fixedInp.step = 'any';
      fixedInp.placeholder = '500';
      fixedInp.value = p.fixed ?? 500;
      fixedInp.dataset.id = p.id;
      fixedInp.dataset.prop = 'fixed';
      fixedInp.disabled = !isOwner;
      fixedInp.oninput = markSettingsDirty;
    } else {
      el('label', p.id === 'nayatel' ? 'Nayatel User ID / Email' : 'Account / Consumer / Reference No', group, 'field-label');
      const accInp = el('input', '', group);
      accInp.type = 'text';
      accInp.autocomplete = 'off';
      accInp.placeholder = PROVIDER_PLACEHOLDERS[p.id] || 'Enter account number';
      accInp.value = p.account ?? '';
      accInp.dataset.id = p.id;
      accInp.dataset.prop = 'account';
      accInp.disabled = !isOwner;
      accInp.oninput = markSettingsDirty;

      if (p.id === 'nayatel') {
        el('label', 'NTL Number (optional)', group, 'field-label');
        const ntlInp = el('input', '', group);
        ntlInp.type = 'text';
        ntlInp.autocomplete = 'off';
        ntlInp.placeholder = 'Enter NTL number';
        ntlInp.value = p.ntlno ?? '';
        ntlInp.dataset.id = p.id;
        ntlInp.dataset.prop = 'ntlno';
        ntlInp.disabled = !isOwner;
        ntlInp.oninput = markSettingsDirty;

        el('label', 'Portal Password (session memory only, never saved to cloud)', group, 'field-label');
        const passInp = el('input', '', null);
        passInp.type = 'password';
        passInp.autocomplete = 'new-password';
        passInp.placeholder = 'Optional portal password for paid invoices';
        passInp.value = runtimeSecrets.nayatelPassword || '';
        passInp.dataset.id = p.id;
        passInp.dataset.prop = 'password';
        passInp.oninput = () => {
          runtimeSecrets.nayatelPassword = passInp.value;
          markSettingsDirty();
        };
        attachToggleField(group, passInp, true);
      }
    }

    const pair = el('div', '', group, 'share-pair');
    const oWrap = el('div', '', pair);
    el('label', 'My (Owner) share %', oWrap, 'field-label');
    const oInp = el('input', '', oWrap);
    oInp.type = 'number';
    oInp.min = 0;
    oInp.max = 100;
    oInp.step = 'any';
    oInp.placeholder = '0–100';
    oInp.value = p.ownerShare;
    oInp.dataset.id = p.id;
    oInp.dataset.prop = 'ownerShare';
    oInp.disabled = !isOwner;

    const cWrap = el('div', '', pair);
    el('label', 'Cousin share %', cWrap, 'field-label');
    const cInp = el('input', '', cWrap);
    cInp.type = 'number';
    cInp.min = 0;
    cInp.max = 100;
    cInp.step = 'any';
    cInp.placeholder = '0–100';
    cInp.value = p.cousinShare;
    cInp.dataset.id = p.id;
    cInp.dataset.prop = 'cousinShare';
    cInp.disabled = !isOwner;

    const syncSplitBadge = () => {
      const check = validateSharePair(oInp.value, cInp.value);
      splitBadge.textContent = check.ok ? `${check.ownerShare}% / ${check.cousinShare}%` : 'Must sum to 100%';
      splitBadge.className = check.ok ? 'badge' : 'badge danger';
    };

    oInp.oninput = () => {
      const val = Number(oInp.value);
      if (Number.isFinite(val) && val >= 0 && val <= 100) cInp.value = roundPkr(100 - val);
      syncSplitBadge();
      markSettingsDirty();
    };
    cInp.oninput = () => {
      const val = Number(cInp.value);
      if (Number.isFinite(val) && val >= 0 && val <= 100) oInp.value = roundPkr(100 - val);
      syncSplitBadge();
      markSettingsDirty();
    };
  }
}

function renderAll() {
  applyRoleTheme();
  renderInviteBanner();
  renderDashboard();
  renderHistory();
  renderMembers();
  if (!$('settingsPanel').hidden && !state.settingsDirty && !$('settingsPanel').contains(document.activeElement)) {
    renderSettingsForm();
  }
}

$('resetSettingsBtn').onclick = () => {
  state.settingsDirty = false;
  $('settingsError').textContent = '';
  renderSettingsForm({ force: true });
};

function stableViewerSummaryKey(vs) {
  if (!vs || typeof vs !== 'object') return '';
  const { updatedAt: _ignored, ...rest } = vs;
  return JSON.stringify(rest);
}

async function syncViewerSummaryDoc(hid, month, rawBills, providersMap, allMonthsMap = state.monthsByKey) {
  if (!hid || !/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) return null;
  const viewerSummary = buildOwnerViewerSummary(month, rawBills, providersMap, allMonthsMap);
  try {
    await runFirestoreStep(
      'sync-viewer-summary',
      `households/${hid}/viewerSummaries/${month}`,
      () =>
        setDoc(doc(db, 'households', hid, 'viewerSummaries', month), {
          ...viewerSummary,
          updatedAt: serverTimestamp()
        }),
      { optional: true }
    );
    return { ok: true, viewerSummary };
  } catch (err) {
    if (err?.code === 'permission-denied') {
      console.warn(
        `[HisabBook][Firestore] viewerSummaries sync skipped for ${month} (deploy updated firestore.rules to enable Father viewer sync).`
      );
      return { ok: false, permissionDenied: true, viewerSummary };
    }
    throw err;
  }
}

$('save').onclick = async () => {
  const errEl = $('settingsError');
  if (!isHouseholdReady()) {
    errEl.style.color = 'var(--danger)';
    errEl.textContent = 'Household sync is not ready yet. Please resolve any setup error first.';
    return;
  }
  if (!isAuthorizedOwner()) {
    errEl.style.color = 'var(--danger)';
    errEl.textContent = 'Only the verified household owner can save settings.';
    return;
  }

  errEl.textContent = '';
  const inputs = [...$('fields').querySelectorAll('input')];
  if (inputs.some((i) => !i.disabled && (!i.checkValidity() || (i.type === 'number' && i.value === '')))) {
    errEl.style.color = 'var(--danger)';
    errEl.textContent = 'Please check all highlighted numeric and required fields.';
    return;
  }

  const next = structuredClone(state.providers);
  for (const i of inputs) {
    const { id, prop } = i.dataset;
    if (prop === 'password') {
      runtimeSecrets.nayatelPassword = i.value;
      continue;
    }
    if (!next[id]) next[id] = { ...DEFAULT_PROVIDERS[id] };
    next[id][prop] = i.type === 'number' ? +i.value : i.value.trim();
  }

  for (const id of PROVIDER_ORDER) {
    const check = validateSharePair(next[id].ownerShare, next[id].cousinShare);
    if (!check.ok) {
      errEl.style.color = 'var(--danger)';
      errEl.textContent = `${DEFAULT_PROVIDERS[id].name}: ${check.message}`;
      return;
    }
    next[id] = stripSensitive({
      ...DEFAULT_PROVIDERS[id],
      ...next[id],
      id,
      ownerShare: check.ownerShare,
      cousinShare: check.cousinShare
    });
  }

  const newName = $('householdNameInput').value.trim() || 'Shared Household';
  const saveBtn = $('save');
  saveBtn.disabled = true;
  saveBtn.textContent = 'Saving…';
  setSyncStatus('Saving…');
  try {
    const monthsToRefresh = new Set([
      currentCalendarMonth(),
      $('month').value || currentCalendarMonth(),
      ...Object.keys(state.monthsByKey)
    ]);
    await runFirestoreStep('save-household-settings', `households/${state.householdId}/settings/config`, () =>
      Promise.all([
        setDoc(
          doc(db, 'households', state.householdId, 'settings', 'config'),
          { providers: next, updatedAt: serverTimestamp() },
          { merge: true }
        ),
        updateDoc(doc(db, 'households', state.householdId), {
          name: newName,
          updatedAt: serverTimestamp()
        })
      ])
    );
    for (const m of [...monthsToRefresh].filter((k) => /^\d{4}-(0[1-9]|1[0-2])$/.test(k))) {
      const syncOut = await syncViewerSummaryDoc(
        state.householdId,
        m,
        state.monthsByKey[m]?.bills || {},
        next,
        state.monthsByKey
      );
      if (syncOut?.permissionDenied) break;
    }
    state.providers = next;
    if (state.household) state.household.name = newName;
    state.settingsDirty = false;
    errEl.style.color = 'var(--ok)';
    errEl.textContent = 'Saved to Firebase ✓';
    setSyncStatus('Synced live');
    $('notice').textContent = 'Household settings saved and synced.';
    renderAll();
  } catch (err) {
    errEl.style.color = 'var(--danger)';
    errEl.textContent = `Save failed: ${err.message}`;
    setSyncStatus('Save failed', true);
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = 'Save Changes';
  }
};

async function persistSharedMonth(month, billsMap) {
  if (!isHouseholdReady() || isAuthorizedFather()) {
    throw new Error('Cannot save month data without financial household membership.');
  }
  const normalized = normalizeMonthBills(month, billsMap, state.providers, state.monthsByKey);
  const summary = computeHouseholdMonthSummary(month, normalized, state.reimbursements, state.providers);
  const nextMonthsByKey = {
    ...state.monthsByKey,
    [month]: { month, bills: normalized, totals: summary }
  };

  setSyncStatus('Saving…');
  await runFirestoreStep('persist-shared-month', `households/${state.householdId}/months/${month}`, () =>
    setDoc(
      doc(db, 'households', state.householdId, 'months', month),
      {
        month,
        bills: stripSensitive(normalized),
        totals: summary,
        updatedAt: serverTimestamp()
      },
      { merge: true }
    )
  );
  const primarySync = await syncViewerSummaryDoc(state.householdId, month, normalized, state.providers, nextMonthsByKey);
  if (!primarySync?.permissionDenied) {
    const laterMonths = Object.keys(nextMonthsByKey)
      .filter((m) => m !== month && /^\d{4}-(0[1-9]|1[0-2])$/.test(m))
      .sort();
    for (const otherMonth of laterMonths) {
      const existingVs = state.viewerSummariesByKey[otherMonth];
      const freshVs = buildOwnerViewerSummary(
        otherMonth,
        nextMonthsByKey[otherMonth]?.bills || {},
        state.providers,
        nextMonthsByKey
      );
      if (!existingVs || stableViewerSummaryKey(existingVs) !== stableViewerSummaryKey(freshVs)) {
        const syncOut = await syncViewerSummaryDoc(
          state.householdId,
          otherMonth,
          nextMonthsByKey[otherMonth]?.bills || {},
          state.providers,
          nextMonthsByKey
        );
        if (syncOut?.permissionDenied) break;
      }
    }
  }
  state.monthsByKey = nextMonthsByKey;
  renderAll();
  setSyncStatus('Synced live');
}

async function saveBillToHousehold(month, providerObj, data) {
  if (!isHouseholdReady()) {
    throw new Error('Cannot record bill before household synchronization completes.');
  }
  const currentBills = { ...(state.monthsByKey[month]?.bills || {}) };
  const ownerShare = providerObj.ownerShare;
  const cousinShare = providerObj.cousinShare;
  const invoiceMonth = data.invoiceMonth || month;

  const billEntry = {
    account: providerObj.account || '',
    amount: data.amount,
    ownerShare,
    cousinShare,
    ownerShareAmount: roundPkr((data.amount * ownerShare) / 100),
    cousinShareAmount: roundPkr((data.amount * cousinShare) / 100),
    invoiceMonth,
    due: data.due || '',
    providerPaymentStatus: data.paymentStatus || '',
    invoiceNo: data.invoiceNo || '',
    source: data.source || 'Verified provider response',
    fetchedByUid: state.user?.uid || '',
    fetchedAt: new Date().toISOString()
  };
  billEntry.fingerprint = buildFingerprint(providerObj.id, billEntry);
  billEntry.duplicateOf = findDuplicateMonth(providerObj.id, billEntry, month, state.monthsByKey);

  currentBills[providerObj.id] = billEntry;
  await persistSharedMonth(month, currentBills);

  await runFirestoreStep('append-bill-history', `households/${state.householdId}/history`, () =>
    addDoc(collection(db, 'households', state.householdId, 'history'), {
      provider: providerObj.id,
      reimbursementMonth: month,
      invoiceMonth,
      amount: billEntry.amount,
      ownerShareAmount: billEntry.ownerShareAmount,
      cousinShareAmount: billEntry.cousinShareAmount,
      due: billEntry.due,
      providerPaymentStatus: billEntry.providerPaymentStatus,
      duplicateOf: billEntry.duplicateOf,
      fingerprint: billEntry.fingerprint,
      source: billEntry.source,
      actorUid: state.user?.uid || '',
      actorLabel: formatMemberLabel(state.user?.uid),
      recordedAt: serverTimestamp()
    })
  );

  return billEntry;
}

function openPaymentModal({ billId = 'monthly_all', suggestedAmount } = {}) {
  if (!isAuthorizedOwner()) {
    $('notice').textContent = 'Only the verified household owner can record a reimbursement after household sync.';
    return;
  }
  const month = $('month').value || currentCalendarMonth();
  const bills = normalizeMonthBills(month, state.monthsByKey[month]?.bills || {}, state.providers, state.monthsByKey);
  const summary = computeHouseholdMonthSummary(month, bills, state.reimbursements, state.providers);

  const select = $('payTarget');
  select.replaceChildren();
  const optAll = el('option', `Entire Month Remaining Balance (Rs. ${money(summary.remainingOwedByOwner)})`, select);
  optAll.value = 'monthly_all';

  for (const p of getOrderedProviders(state.providers)) {
    const bs = summary.billStatus[p.id];
    if (bs && bs.remainingShare > 0.01) {
      const opt = el('option', `${p.name} (Remaining Rs. ${money(Math.min(bs.remainingShare, summary.remainingOwedByOwner))})`, select);
      opt.value = p.id;
    }
  }
  select.value = [...select.options].some((o) => o.value === billId) ? billId : 'monthly_all';

  const syncAmount = () => {
    if (suggestedAmount !== undefined && select.value === billId) {
      $('payAmount').value = roundPkr(suggestedAmount);
    } else if (select.value === 'monthly_all') {
      $('payAmount').value = roundPkr(summary.remainingOwedByOwner);
    } else {
      const rem = summary.billStatus[select.value]?.remainingShare ?? summary.remainingOwedByOwner;
      $('payAmount').value = roundPkr(Math.min(rem, summary.remainingOwedByOwner));
    }
  };
  syncAmount();
  select.onchange = syncAmount;

  $('payDate').value = todayIso();
  $('payNote').value = '';
  $('payStatus').textContent = '';
  $('payModalHint').textContent = `Reimbursement period ${month} · Cousin must click "Confirm Received" before balance updates.`;

  const modal = $('paymentModal');
  $('payCancel').onclick = () => modal.close();

  $('paymentForm').onsubmit = async (e) => {
    e.preventDefault();
    if (!isAuthorizedOwner()) return;
    $('payStatus').textContent = '';
    const target = select.value;
    const maxAllowed =
      target === 'monthly_all'
        ? summary.remainingOwedByOwner
        : Math.min(summary.billStatus[target]?.remainingShare ?? 0, summary.remainingOwedByOwner);

    const check = validateNewReimbursement({
      billId: target,
      amount: $('payAmount').value,
      month,
      maxRemaining: maxAllowed,
      existingPayments: state.reimbursements
    });
    if (!check.ok) {
      $('payStatus').textContent = check.message;
      return;
    }

    const submitBtn = $('paySubmit');
    submitBtn.disabled = true;
    try {
      await runFirestoreStep('create-reimbursement', `households/${state.householdId}/reimbursements`, () =>
        addDoc(collection(db, 'households', state.householdId, 'reimbursements'), {
          month,
          billId: target,
          amount: check.amount,
          paidDate: $('payDate').value || todayIso(),
          note: $('payNote').value.trim(),
          paidByUid: state.user.uid,
          status: 'pending_confirmation',
          clientNonce: crypto.randomUUID(),
          createdAt: serverTimestamp()
        })
      );
      modal.close();
      $('notice').textContent = `Submitted Rs. ${money(check.amount)} payment — awaiting cousin confirmation.`;
    } catch (err) {
      $('payStatus').textContent = err.message;
    } finally {
      submitBtn.disabled = false;
    }
  };

  modal.showModal();
}

$('openPayModalBtn').onclick = () => openPaymentModal();

async function respondToReimbursement(pay, nextStatus) {
  if (!isHouseholdReady() || pay.paidByUid === state.user?.uid) return;
  setSyncStatus('Updating…');
  await runFirestoreStep('respond-reimbursement', `households/${state.householdId}/reimbursements/${pay.id}`, () =>
    updateDoc(doc(db, 'households', state.householdId, 'reimbursements', pay.id), {
      status: nextStatus,
      confirmedByUid: state.user.uid,
      confirmedAt: new Date().toISOString()
    })
  );
  setSyncStatus('Synced live');
  $('notice').textContent =
    nextStatus === 'confirmed'
      ? `Confirmed receipt of Rs. ${money(pay.amount)} — outstanding balances updated.`
      : `Marked Rs. ${money(pay.amount)} reimbursement entry as rejected.`;
}

async function cancelPendingReimbursement(pay) {
  if (!isHouseholdReady() || pay.paidByUid !== state.user?.uid) return;
  await runFirestoreStep('cancel-reimbursement', `households/${state.householdId}/reimbursements/${pay.id}`, () =>
    updateDoc(doc(db, 'households', state.householdId, 'reimbursements', pay.id), {
      status: 'cancelled'
    })
  );
}

if ($('inviteRoleSelect')) {
  $('inviteRoleSelect').onchange = () => {
    const isFather = $('inviteRoleSelect').value === 'father';
    $('inviteEmailLabel').textContent = isFather ? "Father's Google Email" : "Cousin's Google Email";
    $('inviteEmailInput').placeholder = isFather ? 'father@gmail.com' : 'cousin@gmail.com';
  };
}

$('sendInviteBtn').onclick = async () => {
  if (!isAuthorizedOwner()) return;
  const email = $('inviteEmailInput').value.trim().toLowerCase();
  const inviteRole = $('inviteRoleSelect')?.value === 'father' ? 'father' : 'cousin';
  $('inviteStatus').textContent = '';
  if (!/^[^/\s@]+@[^/\s@]+\.[^/\s@]+$/.test(email)) {
    $('inviteStatus').textContent = 'Enter a valid Google email address.';
    return;
  }
  if (email === (state.user?.email || '').toLowerCase()) {
    $('inviteStatus').textContent = 'You are already the household owner.';
    return;
  }

  $('sendInviteBtn').disabled = true;
  try {
    const codeHash = await sha256Hex(`${state.householdId}:${email}:${inviteRole}`);
    const payload = {
      householdId: state.householdId,
      householdName: state.household?.name || 'Shared Household',
      ownerUid: state.user.uid,
      ownerEmail: state.user.email || '',
      inviteeEmail: email,
      codeHash,
      role: inviteRole,
      status: 'pending',
      createdAt: serverTimestamp()
    };
    await Promise.all([
      runFirestoreStep('create-household-invitation', `households/${state.householdId}/invitations/${email}`, () =>
        setDoc(doc(db, 'households', state.householdId, 'invitations', email), payload)
      ),
      runFirestoreStep('create-user-invite', `userInvites/${email}/pending/${state.householdId}`, () =>
        setDoc(doc(db, 'userInvites', email, 'pending', state.householdId), payload)
      )
    ]);
    $('inviteEmailInput').value = '';
    const roleDesc = inviteRole === 'father' ? 'Father (Read-only Viewer)' : 'Cousin';
    $('inviteStatus').textContent = `Invitation sent to ${email} as ${roleDesc}. Have them sign in with Google on ${location.origin + location.pathname}.`;
  } catch (err) {
    $('inviteStatus').textContent = err.message;
  } finally {
    $('sendInviteBtn').disabled = false;
  }
};

async function cancelInvitation(inv) {
  await Promise.all([
    updateDoc(doc(db, 'households', state.householdId, 'invitations', inv.inviteeEmail), { status: 'revoked' }),
    deleteDoc(doc(db, 'userInvites', inv.inviteeEmail, 'pending', state.householdId)).catch(() => {})
  ]);
}

async function revokeHouseholdMember(member) {
  if (!isAuthorizedOwner() || member.uid === state.user?.uid) return;
  const ops = [
    deleteDoc(doc(db, 'households', state.householdId, 'viewerAccess', member.uid)).catch(() => {}),
    runFirestoreStep('revoke-household-member', `households/${state.householdId}`, () =>
      updateDoc(doc(db, 'households', state.householdId), {
        memberIds: arrayRemove(member.uid),
        viewerIds: arrayRemove(member.uid),
        [`members.${member.uid}`]: deleteField(),
        updatedAt: serverTimestamp()
      })
    )
  ];
  await Promise.all(ops);
  if (member.email) {
    const email = member.email.toLowerCase();
    await updateDoc(doc(db, 'households', state.householdId, 'invitations', email), { status: 'revoked' }).catch(() => {});
    await deleteDoc(doc(db, 'userInvites', email, 'pending', state.householdId)).catch(() => {});
  }
  $('notice').textContent = `Removed ${member.email || member.displayName} from household and revoked access immediately.`;
}

async function acceptHouseholdInvite(inv) {
  const user = state.user;
  if (!user || !user.emailVerified) {
    $('notice').textContent = 'A verified Google account email is required to accept an invitation.';
    return;
  }
  const email = user.email.toLowerCase();
  const hid = inv.householdId;
  const inviteRole = inv.role === 'father' ? 'father' : 'cousin';

  setSyncStatus('Joining household…');
  try {
    if (inviteRole === 'father') {
      // Father joins ONLY the isolated minimal viewerAccess document (never touches the main household doc)
      await runFirestoreStep('accept-father-invite', `households/${hid}/viewerAccess/${user.uid}`, () =>
        setDoc(doc(db, 'households', hid, 'viewerAccess', user.uid), {
          householdId: hid,
          householdName: inv.householdName || 'Shared Household',
          viewerUid: user.uid,
          viewerEmail: user.email || '',
          displayName: user.displayName || '',
          photoURL: user.photoURL || '',
          role: 'father',
          status: 'active',
          joinedAt: new Date().toISOString(),
          updatedAt: serverTimestamp()
        })
      );
    } else {
      await runFirestoreStep('accept-cousin-invite', `households/${hid}`, () =>
        updateDoc(doc(db, 'households', hid), {
          memberIds: arrayUnion(user.uid),
          [`members.${user.uid}`]: {
            uid: user.uid,
            email: user.email || '',
            displayName: user.displayName || '',
            photoURL: user.photoURL || '',
            role: 'cousin',
            joinedAt: new Date().toISOString()
          },
          updatedAt: serverTimestamp()
        })
      );
    }

    // 2. Flip invite status to accepted and point user profile to shared household
    await Promise.all([
      updateDoc(doc(db, 'households', hid, 'invitations', email), {
        status: 'accepted',
        acceptedUid: user.uid,
        acceptedAt: serverTimestamp()
      }),
      deleteDoc(doc(db, 'userInvites', email, 'pending', hid)).catch(() => {}),
      setDoc(
        doc(db, 'users', user.uid),
        { activeHouseholdId: hid, activeRole: inviteRole, updatedAt: serverTimestamp() },
        { merge: true }
      )
    ]);

    state.householdId = hid;
    attachHouseholdListeners(hid, inviteRole === 'father' ? 'viewer' : 'member');
    $('notice').textContent =
      inviteRole === 'father'
        ? `Joined "${inv.householdName || 'Shared Household'}" as Father (Read-only Viewer)!`
        : `Joined "${inv.householdName || 'Shared Household'}" cleanly!`;
  } catch (err) {
    setSyncStatus('Join failed', true);
    $('notice').textContent = `Could not accept invitation: ${err.message}`;
  }
}

async function declineHouseholdInvite(inv) {
  const email = state.user?.email?.toLowerCase();
  if (!email) return;
  await Promise.all([
    updateDoc(doc(db, 'households', inv.householdId, 'invitations', email), { status: 'declined' }),
    deleteDoc(doc(db, 'userInvites', email, 'pending', inv.householdId)).catch(() => {})
  ]);
  if (!state.householdId && state.user) {
    const remainingPending = state.pendingInvitesForMe.some(
      (i) => i.householdId !== inv.householdId && i.status === 'pending'
    );
    if (!remainingPending) {
      const hid = await backupAndBootstrapOwnerHousehold(state.user);
      state.householdId = hid;
      attachHouseholdListeners(hid);
    }
  }
}

$('personalForm').onsubmit = async (e) => {
  e.preventDefault();
  if (!state.user) return;
  const title = $('pTitle').value.trim();
  const amount = roundPkr($('pAmount').value);
  const month = $('pMonth').value || currentCalendarMonth();
  const due = $('pDue').value || '';
  if (!title || !Number.isFinite(amount) || amount <= 0) return;

  await addDoc(collection(db, 'users', state.user.uid, 'personalExpenses'), {
    title,
    amount,
    month,
    due,
    paid: false,
    privateOnly: true,
    createdAt: serverTimestamp()
  });
  $('pTitle').value = '';
  $('pAmount').value = '';
  $('pDue').value = '';
};

async function callWorkerApi(payload, opts = {}) {
  const user = auth.currentUser;
  if (!user) throw new Error('Please sign in with Google first');
  if (!isHouseholdReady() || isAuthorizedFather()) {
    throw new Error('Only verified Owner or Cousin household members can fetch utility bills.');
  }
  const base = resolveApiBase();
  const host = window.location.hostname;
  if (!base && !isLocalOrSameOriginApiHost(host)) {
    throw new Error('Cloudflare Worker API URL is not connected in firebase-config.js yet.');
  }

  let token = await user.getIdToken();
  const endpoint = `${base}/api/fetch`;
  const requestBody = { ...payload, householdId: state.householdId };

  const doPost = (bearer) =>
    fetch(endpoint, {
      method: 'POST',
      keepalive: Boolean(opts.keepalive),
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearer}`
      },
      body: JSON.stringify(requestBody)
    });

  let res = await doPost(token);
  if (res.status === 401 && !opts.keepalive) {
    token = await user.getIdToken(true);
    res = await doPost(token);
  }
  const ct = (res.headers.get('content-type') || '').toLowerCase();
  if (!ct.includes('application/json')) {
    throw new Error(`Backend API returned non-JSON (${ct || 'HTML'}, HTTP ${res.status}). Check Worker URL deployment.`);
  }
  return res;
}

function promptCaptchaModal(accountObj, month, allowLatest, initialChallenge) {
  const modal = $('captchaModal');
  const form = $('captchaForm');
  const img = $('captchaImg');
  const input = $('captchaInput');
  const statusEl = $('captchaStatus');
  const verifyBtn = $('captchaVerify');
  const refreshBtn = $('captchaRefresh');
  const skipBtn = $('captchaSkip');
  const cancelBtn = $('captchaCancel');

  let sessionToken = initialChallenge.sessionToken;
  let lastError = '';
  $('captchaProvider').textContent = accountObj.name;
  $('captchaAccount').textContent =
    `Account: ${maskAccount(accountObj.account)} · Reimbursement: ${month}` +
    (accountObj.id === 'sngpl' ? ' · Case-sensitive' : '');
  const official = $('captchaOfficial');
  official.href = initialChallenge.officialUrl || '#';
  official.hidden = !initialChallenge.officialUrl;
  img.src = initialChallenge.captchaDataUrl;
  input.value = '';
  statusEl.textContent = initialChallenge.message || '';

  const setBusy = (busy) => {
    verifyBtn.disabled = busy;
    refreshBtn.disabled = busy;
    input.disabled = busy;
    verifyBtn.textContent = busy ? 'Verifying…' : 'Verify & Fetch Bill';
  };
  setBusy(false);

  return new Promise((resolve) => {
    const finish = (outcome) => {
      form.onsubmit = null;
      refreshBtn.onclick = null;
      skipBtn.onclick = null;
      cancelBtn.onclick = null;
      modal.oncancel = null;
      if (modal.open) modal.close();
      resolve(outcome);
    };

    refreshBtn.onclick = async () => {
      setBusy(true);
      statusEl.textContent = 'Refreshing CAPTCHA…';
      try {
        const res = await callWorkerApi({
          provider: accountObj.id,
          account: accountObj.account,
          month,
          allowLatest,
          action: 'refreshCaptcha',
          sessionToken
        });
        const data = await res.json();
        if (data.captchaDataUrl) {
          sessionToken = data.sessionToken || sessionToken;
          img.src = data.captchaDataUrl;
          input.value = '';
          statusEl.textContent = '';
          input.focus();
        } else {
          statusEl.textContent = data.message || 'Could not refresh CAPTCHA';
        }
      } catch (e) {
        statusEl.textContent = e.message;
      } finally {
        setBusy(false);
      }
    };

    const closeSession = () => {
      if (!sessionToken) return;
      callWorkerApi(
        {
          provider: accountObj.id,
          account: accountObj.account,
          month,
          action: 'cancelCaptcha',
          sessionToken
        },
        { keepalive: true }
      ).catch(() => {});
    };

    skipBtn.onclick = () => {
      closeSession();
      finish({ action: 'skip', lastError });
    };
    cancelBtn.onclick = () => {
      closeSession();
      finish({ action: 'cancel', lastError });
    };
    modal.oncancel = (e) => {
      e.preventDefault();
      closeSession();
      finish({ action: 'skip', lastError });
    };

    form.onsubmit = async (e) => {
      e.preventDefault();
      const code = input.value.trim();
      if (!code) {
        statusEl.textContent = 'Please enter the CAPTCHA characters.';
        input.focus();
        return;
      }
      setBusy(true);
      statusEl.textContent = 'Verifying with official portal…';
      try {
        const res = await callWorkerApi({
          provider: accountObj.id,
          account: accountObj.account,
          month,
          allowLatest,
          sessionToken,
          captcha: code
        });
        const data = await res.json();
        if (data.needsCaptcha) {
          sessionToken = data.sessionToken || sessionToken;
          if (data.captchaDataUrl) img.src = data.captchaDataUrl;
          input.value = '';
          lastError = data.message || 'Incorrect CAPTCHA. Please try again.';
          statusEl.textContent = lastError;
          setBusy(false);
          input.focus();
          return;
        }
        if (!res.ok || !data.ok) {
          lastError = data.message || 'Verification failed';
          if (res.status === 409) {
            finish({ action: 'skip', lastError });
            return;
          }
          statusEl.textContent = lastError;
          setBusy(false);
          return;
        }
        finish({ action: 'ok', data });
      } catch (err) {
        lastError = err.message;
        statusEl.textContent = lastError;
        setBusy(false);
      }
    };

    modal.showModal();
    input.focus();
  });
}

async function fetchProvidersFlow(targetProviders, { force = false } = {}) {
  if (!isHouseholdReady()) return;
  const btn = $('fetchAll');
  btn.disabled = true;
  const month = $('month').value || currentCalendarMonth();
  const allowLatest = month === currentCalendarMonth();
  const existingBills = state.monthsByKey[month]?.bills || {};
  $('notice').textContent = 'Checking providers…';

  const captchaProviders = new Set(['iesco', 'sngpl']);
  const captchaQueue = [];

  const handleSuccess = async (p, data) => {
    const validMonth = data.month === month || (allowLatest && Boolean(data.invoiceMonth));
    if (!validMonth || !Number.isFinite(data.amount) || data.amount <= 0) {
      throw new Error('Original monthly invoice amount unavailable');
    }
    const saved = await saveBillToHousehold(month, p, data);
    const invLabel = saved.invoiceMonth && saved.invoiceMonth !== month ? ` [Invoice ${saved.invoiceMonth}]` : '';
    const dupNote = saved.duplicateOf ? ` (duplicate of ${saved.duplicateOf}, excluded)` : '';
    const payNote = saved.providerPaymentStatus ? ` (${saved.providerPaymentStatus})` : '';
    return `${p.name}: Rs. ${money(data.amount)} updated${invLabel}${payNote}${dupNote}`;
  };

  const results = await Promise.all(
    targetProviders.map(async (p) => {
      if (!p.account) return `${p.name}: add account in Settings`;
      // Quota conservation: skip if already recorded in shared household doc unless force refresh
      if (!force && existingBills[p.id] && Number.isFinite(existingBills[p.id].amount) && existingBills[p.id].amount > 0) {
        return `${p.name}: already synced (Rs. ${money(existingBills[p.id].amount)}) — skipped to save quota`;
      }
      if (captchaProviders.has(p.id)) {
        captchaQueue.push(p);
        return `${p.name}: waiting for CAPTCHA`;
      }
      try {
        const res = await callWorkerApi({
          provider: p.id,
          account: p.account,
          ntlno: p.ntlno || '',
          ...(p.id === 'nayatel' && runtimeSecrets.nayatelPassword
            ? { password: runtimeSecrets.nayatelPassword }
            : {}),
          month,
          allowLatest
        });
        const data = await res.json();
        if (data.needsCaptcha && data.captchaDataUrl && data.sessionToken) {
          captchaQueue.push(p);
          return `${p.name}: waiting for CAPTCHA`;
        }
        if (!res.ok || !data.ok) throw new Error(data.message || 'Unavailable');
        return await handleSuccess(p, data);
      } catch (err) {
        return `${p.name}: ${err.message}`;
      }
    })
  );

  $('notice').textContent = results.join('\n');
  renderAll();

  let cancelledAll = false;
  for (let i = 0; i < captchaQueue.length; i++) {
    const p = captchaQueue[i];
    const idx = targetProviders.findIndex((x) => x.id === p.id);
    if (cancelledAll) {
      results[idx] = `${p.name}: cancelled (pending)`;
      continue;
    }

    let challenge;
    try {
      results[idx] = `${p.name}: loading CAPTCHA…`;
      $('notice').textContent = results.join('\n');
      const initRes = await callWorkerApi({ provider: p.id, account: p.account, month, allowLatest });
      challenge = await initRes.json();
      if (!challenge.needsCaptcha || !challenge.captchaDataUrl || !challenge.sessionToken) {
        if (initRes.ok && challenge.ok) {
          results[idx] = await handleSuccess(p, challenge);
          renderAll();
          continue;
        }
        throw new Error(challenge.message || 'Could not load CAPTCHA');
      }
    } catch (err) {
      results[idx] = `${p.name}: ${err.message}`;
      $('notice').textContent = results.join('\n');
      continue;
    }

    const outcome = await promptCaptchaModal(p, month, allowLatest, challenge);
    if (outcome.action === 'ok') {
      try {
        results[idx] = await handleSuccess(p, outcome.data);
      } catch (err) {
        results[idx] = `${p.name}: ${err.message}`;
      }
      renderAll();
    } else if (outcome.action === 'cancel') {
      cancelledAll = true;
      results[idx] = `${p.name}: ${outcome.lastError || 'cancelled (retry later)'}`;
    } else {
      results[idx] = `${p.name}: ${outcome.lastError || 'skipped CAPTCHA (pending)'}`;
    }
    $('notice').textContent = results.join('\n');
  }

  btn.disabled = false;
  renderAll();
}

$('fetchAll').onclick = () =>
  fetchProvidersFlow(getOrderedProviders(state.providers).filter((p) => p.id !== 'security'), { force: false });

function readLegacyLocalData() {
  let localAccounts = null;
  let localRecords = null;
  try {
    localAccounts = JSON.parse(localStorage.getItem('hb.accounts') || 'null');
  } catch {
    localAccounts = null;
  }
  try {
    localRecords = JSON.parse(localStorage.getItem('hb.records') || 'null');
  } catch {
    localRecords = null;
  }
  return { localAccounts, localRecords };
}

function updateLocalMigrationHint() {
  const { localAccounts, localRecords } = readLegacyLocalData();
  const hasAccounts =
    Array.isArray(localAccounts) && localAccounts.some((a) => typeof a?.account === 'string' && a.account.trim());
  const hasRecords =
    localRecords &&
    typeof localRecords === 'object' &&
    Object.values(localRecords).some((r) => Number.isFinite(r?.amount) && r.amount > 0);
  const hint = $('localMigrationHint');
  if (hasAccounts || hasRecords) {
    hint.textContent = 'Saved local bills/accounts found — sign in to migrate securely into your shared household.';
    hint.style.display = 'inline-flex';
  } else {
    hint.style.display = 'none';
  }
}

function buildProvidersFromLegacySources(remoteProviders = {}, localAccounts = null, androidAccounts = []) {
  const providers = structuredClone(DEFAULT_PROVIDERS);
  for (const id of PROVIDER_ORDER) {
    const src = stripSensitive(remoteProviders[id] || {});
    const ownerShare = Number.isFinite(src.ownerShare)
      ? src.ownerShare
      : Number.isFinite(src.share)
        ? src.share
        : DEFAULT_PROVIDERS[id].ownerShare;
    providers[id] = {
      ...DEFAULT_PROVIDERS[id],
      ...src,
      id,
      ownerShare,
      cousinShare: roundPkr(100 - ownerShare)
    };
  }
  if (Array.isArray(localAccounts)) {
    for (const acc of localAccounts) {
      if (!acc?.id || !providers[acc.id]) continue;
      const clean = stripSensitive(acc);
      if (!providers[acc.id].account && clean.account) providers[acc.id].account = clean.account;
      if (acc.id === 'nayatel' && !providers.nayatel.ntlno && clean.ntlno) providers.nayatel.ntlno = clean.ntlno;
    }
  }
  if (Array.isArray(androidAccounts)) {
    for (const acc of androidAccounts) {
      const id = String(acc?.provider || acc?.providerId || acc?.id || '').toLowerCase();
      if (!providers[id] || id === 'security') continue;
      const accountNo = String(acc?.account || acc?.accountNumber || acc?.consumerNo || acc?.refNo || '').trim();
      if (!providers[id].account && accountNo) providers[id].account = accountNo;
      if (id === 'nayatel' && !providers.nayatel.ntlno && acc?.ntlno) providers.nayatel.ntlno = String(acc.ntlno).trim();
    }
  }
  return providers;
}

function collectLegacyMonths(personalMonths = {}, localRecords = null, providers = DEFAULT_PROVIDERS) {
  const mergedMonths = {};
  for (const [m, mData] of Object.entries(personalMonths || {})) {
    if (/^\d{4}-(0[1-9]|1[0-2])$/.test(m)) {
      mergedMonths[m] = { ...(mData?.bills || {}) };
    }
  }
  if (localRecords && typeof localRecords === 'object') {
    for (const [k, r] of Object.entries(localRecords)) {
      const match = k.match(/^(\d{4}-\d{2}):([a-z]+):(.*)$/);
      if (!match || !r || !Number.isFinite(r.amount) || r.amount <= 0) continue;
      const [, m, provId, acc] = match;
      if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(m) || !DEFAULT_PROVIDERS[provId]) continue;
      mergedMonths[m] = mergedMonths[m] || {};
      if (!mergedMonths[m][provId]) {
        mergedMonths[m][provId] = stripSensitive({
          ...r,
          account: acc || providers[provId]?.account || '',
          invoiceMonth: r.invoiceMonth || m
        });
      }
    }
  }
  return mergedMonths;
}

async function backupAndBootstrapOwnerHousehold(user) {
  const uid = user.uid;
  const { localAccounts, localRecords } = readLegacyLocalData();

  const [oldCfgSnap, oldMonthsSnap] = await Promise.all([
    runFirestoreStep('read-legacy-user-settings', `users/${uid}/settings/config`, () =>
      getDoc(doc(db, 'users', uid, 'settings', 'config'))
    ),
    runFirestoreStep('read-legacy-user-months', `users/${uid}/months`, () =>
      getDocs(collection(db, 'users', uid, 'months'))
    )
  ]);

  const personalMonths = {};
  oldMonthsSnap.forEach((d) => {
    personalMonths[d.id] = d.data();
  });

  const hasPriorData =
    oldCfgSnap.exists() ||
    Object.keys(personalMonths).length > 0 ||
    localAccounts !== null ||
    localRecords !== null;

  if (hasPriorData) {
    const backupPath = `users/${uid}/backups/pre_household_v1`;
    const backupRef = doc(db, 'users', uid, 'backups', 'pre_household_v1');
    const existingBackup = await runFirestoreStep('read-migration-backup', backupPath, () => getDoc(backupRef));
    if (!existingBackup.exists()) {
      await runFirestoreStep('write-migration-backup', backupPath, () =>
        setDoc(backupRef, {
          createdAt: new Date().toISOString(),
          settingsSnapshot: stripSensitive(oldCfgSnap.exists() ? oldCfgSnap.data() : null),
          monthsSnapshot: stripSensitive(personalMonths),
          legacyLocalAccounts: stripSensitive(localAccounts),
          legacyLocalRecords: stripSensitive(localRecords)
        })
      );
    }
  }

  const remoteProviders = oldCfgSnap.exists() ? oldCfgSnap.data()?.providers || {} : {};
  const providers = buildProvidersFromLegacySources(remoteProviders, localAccounts);

  const hid = `hh_${uid}`;
  await runFirestoreStep('create-household', `households/${hid}`, () =>
    setDoc(doc(db, 'households', hid), {
      name: 'Shared Household',
      ownerUid: uid,
      memberIds: [uid],
      members: {
        [uid]: {
          uid,
          email: user.email || '',
          displayName: user.displayName || '',
          photoURL: user.photoURL || '',
          role: 'owner',
          joinedAt: new Date().toISOString()
        }
      },
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp()
    })
  );

  await runFirestoreStep('create-household-settings', `households/${hid}/settings/config`, () =>
    setDoc(doc(db, 'households', hid, 'settings', 'config'), {
      providers,
      updatedAt: serverTimestamp()
    })
  );

  const mergedMonths = collectLegacyMonths(personalMonths, localRecords, providers);
  const normalizedMonthsByKey = {};

  for (const m of Object.keys(mergedMonths).sort()) {
    const rawBills = mergedMonths[m];
    const normalized = normalizeMonthBills(m, rawBills, providers, normalizedMonthsByKey);
    const summary = computeHouseholdMonthSummary(m, normalized, [], providers);
    normalizedMonthsByKey[m] = { month: m, bills: normalized, totals: summary };
    await runFirestoreStep('migrate-household-month', `households/${hid}/months/${m}`, () =>
      setDoc(doc(db, 'households', hid, 'months', m), {
        month: m,
        bills: normalized,
        totals: summary,
        updatedAt: serverTimestamp()
      })
    );
    await syncViewerSummaryDoc(hid, m, normalized, providers, normalizedMonthsByKey);
  }

  const curMonth = currentCalendarMonth();
  if (!normalizedMonthsByKey[curMonth]) {
    await syncViewerSummaryDoc(hid, curMonth, {}, providers, normalizedMonthsByKey);
  }

  await runFirestoreStep('set-active-household', `users/${uid}`, () =>
    setDoc(
      doc(db, 'users', uid),
      { activeHouseholdId: hid, activeRole: 'owner', updatedAt: serverTimestamp() },
      { merge: true }
    )
  );

  if (localAccounts !== null || localRecords !== null) {
    localStorage.removeItem('hb.accounts');
    localStorage.removeItem('hb.records');
    localStorage.setItem(`hb.migrated.${uid}`, new Date().toISOString());
  }

  return hid;
}

function handleListenerError(label, path, err) {
  const code = err?.code || 'unknown';
  const msg = err?.message || String(err);
  console.error(`[HisabBook][Listener] ${label} (${path})`, { code, msg, err });
  setSyncStatus(`Sync error (${label}): ${code}`, true);
  $('notice').textContent = `Firestore listener failed on ${path} (${code}): ${msg}`;
}

function attachHouseholdListeners(hid, mode = 'member') {
  for (const unsub of state.householdUnsubs) unsub();
  state.householdUnsubs = [];
  state.householdReady = false;
  state.viewerSummariesByKey = {};
  state.viewerMembers = [];

  if (mode === 'viewer') {
    const uid = state.user?.uid;
    if (!uid) return;
    let vsUnsub = null;
    const clearViewerSummaryListener = () => {
      if (vsUnsub) {
        vsUnsub();
        vsUnsub = null;
      }
      state.viewerSummariesByKey = {};
    };

    const accessPath = `households/${hid}/viewerAccess/${uid}`;
    const accessUnsub = onSnapshot(
      doc(db, 'households', hid, 'viewerAccess', uid),
      (snap) => {
        const data = snap.exists() ? snap.data() : null;
        if (!data || data.role !== 'father' || data.status !== 'active') {
          clearViewerSummaryListener();
          state.household = null;
          state.householdId = '';
          state.role = 'unknown';
          state.householdReady = false;
          setSyncStatus('Access revoked or unverified', true);
          $('notice').textContent = 'Your viewer access to this household is unavailable or was revoked by the owner.';
          renderAll();
          return;
        }

        state.household = { name: data.householdName || 'Shared Household' };
        state.role = 'father';
        state.householdReady = true;
        state.providers = structuredClone(DEFAULT_PROVIDERS);
        state.monthsByKey = {};
        state.reimbursements = [];
        state.history = [];
        state.invitations = [];

        if (!vsUnsub) {
          const vsPath = `households/${hid}/viewerSummaries`;
          vsUnsub = onSnapshot(
            collection(db, 'households', hid, 'viewerSummaries'),
            (vsSnap) => {
              const next = {};
              vsSnap.forEach((d) => {
                next[d.id] = d.data();
              });
              state.viewerSummariesByKey = next;
              renderAll();
              setSyncStatus('Synced live');
            },
            (err) => {
              if (err?.code === 'permission-denied') {
                state.householdReady = false;
                state.role = 'unknown';
                state.viewerSummariesByKey = {};
              }
              handleListenerError('viewerSummaries', vsPath, err);
              renderAll();
            }
          );
        }

        renderAll();
        setSyncStatus('Synced live');
      },
      (err) => {
        clearViewerSummaryListener();
        state.household = null;
        state.householdReady = false;
        state.role = 'unknown';
        handleListenerError('viewerAccess', accessPath, err);
        renderAll();
      }
    );

    state.householdUnsubs.push(() => {
      clearViewerSummaryListener();
      accessUnsub();
    });
    return;
  }

  let activeSubMode = null;
  let subUnsubs = [];
  let invUnsub = null;

  const clearRoleSubListeners = () => {
    for (const unsub of subUnsubs) unsub();
    subUnsubs = [];
    if (invUnsub) {
      invUnsub();
      invUnsub = null;
    }
    state.invitations = [];
    state.viewerMembers = [];
    activeSubMode = null;
  };

  const attachMemberSubListeners = () => {
    if (activeSubMode === 'member') return;
    clearRoleSubListeners();
    activeSubMode = 'member';

    const cfgPath = `households/${hid}/settings/config`;
    const cfgUnsub = onSnapshot(
      doc(db, 'households', hid, 'settings', 'config'),
      (snap) => {
        if (snap.exists()) {
          state.providers = snap.data()?.providers || structuredClone(DEFAULT_PROVIDERS);
          renderAll();
        }
      },
      (err) => handleListenerError('settings', cfgPath, err)
    );

    const monthsPath = `households/${hid}/months`;
    const monthsUnsub = onSnapshot(
      collection(db, 'households', hid, 'months'),
      (snap) => {
        const next = {};
        snap.forEach((d) => {
          next[d.id] = d.data();
        });
        state.monthsByKey = next;
        renderAll();
      },
      (err) => handleListenerError('months', monthsPath, err)
    );

    const reimbPath = `households/${hid}/reimbursements`;
    const reimbUnsub = onSnapshot(
      collection(db, 'households', hid, 'reimbursements'),
      (snap) => {
        const list = [];
        snap.forEach((d) => list.push({ id: d.id, ...d.data() }));
        state.reimbursements = list;
        renderAll();
      },
      (err) => handleListenerError('reimbursements', reimbPath, err)
    );

    const histPath = `households/${hid}/history`;
    const histUnsub = onSnapshot(
      query(collection(db, 'households', hid, 'history'), orderBy('recordedAt', 'desc'), limit(40)),
      (snap) => {
        const list = [];
        snap.forEach((d) => list.push({ id: d.id, ...d.data() }));
        state.history = list;
        renderHistory();
      },
      (err) => handleListenerError('history', histPath, err)
    );

    const viewersPath = `households/${hid}/viewerAccess`;
    const viewersUnsub = onSnapshot(
      collection(db, 'households', hid, 'viewerAccess'),
      (snap) => {
        const list = [];
        snap.forEach((d) => list.push({ id: d.id, ...d.data() }));
        state.viewerMembers = list;
        renderMembers();
      },
      (err) => console.warn(`[HisabBook][Listener] viewerAccess (${viewersPath}):`, err?.code, err?.message)
    );

    const vsMemberPath = `households/${hid}/viewerSummaries`;
    const vsMemberUnsub = onSnapshot(
      collection(db, 'households', hid, 'viewerSummaries'),
      (snap) => {
        const next = {};
        snap.forEach((d) => {
          next[d.id] = d.data();
        });
        state.viewerSummariesByKey = next;
      },
      (err) => console.warn(`[HisabBook][Listener] viewerSummaries (${vsMemberPath}):`, err?.code, err?.message)
    );

    subUnsubs.push(cfgUnsub, monthsUnsub, reimbUnsub, histUnsub, viewersUnsub, vsMemberUnsub);
  };

  const hhPath = `households/${hid}`;
  const hhUnsub = onSnapshot(
    doc(db, 'households', hid),
    (snap) => {
      if (!snap.exists()) {
        clearRoleSubListeners();
        state.household = null;
        state.householdId = '';
        state.role = 'unknown';
        state.householdReady = false;
        state.viewerSummariesByKey = {};
        setSyncStatus('Household missing', true);
        renderAll();
        return;
      }
      const data = snap.data();
      const uid = state.user?.uid;
      const resolvedRole = resolveHouseholdRole(data, uid, state.user?.email);
      const isMember = (data?.memberIds || []).includes(uid) || data?.ownerUid === uid;

      if (!isMember || (resolvedRole !== 'owner' && resolvedRole !== 'cousin')) {
        clearRoleSubListeners();
        state.household = null;
        state.householdId = '';
        state.role = 'unknown';
        state.householdReady = false;
        state.viewerSummariesByKey = {};
        setSyncStatus('Access revoked or unverified', true);
        $('notice').textContent = 'Your access to this household is unavailable or was revoked by the owner.';
        renderAll();
        return;
      }

      state.household = data;
      state.role = resolvedRole;
      state.householdReady = true;

      attachMemberSubListeners();
      if (resolvedRole === 'owner' && !invUnsub) {
        const invPath = `households/${hid}/invitations`;
        invUnsub = onSnapshot(
          collection(db, 'households', hid, 'invitations'),
          (invSnap) => {
            const list = [];
            invSnap.forEach((d) => list.push({ id: d.id, ...d.data() }));
            state.invitations = list;
            renderMembers();
          },
          (err) => console.warn(`[HisabBook][Listener] invitations (${invPath}):`, err?.code, err?.message)
        );
      } else if (resolvedRole !== 'owner' && invUnsub) {
        invUnsub();
        invUnsub = null;
        state.invitations = [];
      }

      renderAll();
      setSyncStatus('Synced live');
    },
    (err) => {
      clearRoleSubListeners();
      state.householdReady = false;
      state.role = 'unknown';
      state.viewerSummariesByKey = {};
      handleListenerError('household', hhPath, err);
      renderAll();
    }
  );

  state.householdUnsubs.push(() => {
    clearRoleSubListeners();
    hhUnsub();
  });
}

function attachPersonalListeners(user) {
  for (const unsub of state.personalUnsubs) unsub();
  state.personalUnsubs = [];

  const personalPath = `users/${user.uid}/personalExpenses`;
  const personalUnsub = onSnapshot(
    collection(db, 'users', user.uid, 'personalExpenses'),
    (snap) => {
      const list = [];
      snap.forEach((d) => list.push({ id: d.id, ...d.data() }));
      state.personalExpenses = list;
      renderPersonalExpenses();
    },
    (err) => console.warn(`[HisabBook][Listener] personalExpenses (${personalPath}):`, err?.code, err?.message)
  );
  state.personalUnsubs.push(personalUnsub);

  if (user.email && user.emailVerified) {
    const invPath = `userInvites/${user.email.toLowerCase()}/pending`;
    const emailInvUnsub = onSnapshot(
      collection(db, 'userInvites', user.email.toLowerCase(), 'pending'),
      (snap) => {
        const list = [];
        snap.forEach((d) => list.push({ id: d.id, ...d.data() }));
        state.pendingInvitesForMe = list;
        renderInviteBanner();
      },
      (err) => console.warn(`[HisabBook][Listener] userInvites (${invPath}):`, err?.code, err?.message)
    );
    state.personalUnsubs.push(emailInvUnsub);
  }
}

async function repairOwnerHouseholdIfNeeded(user, hhDoc) {
  const uid = user.uid;
  const hid = hhDoc.id;
  const data = hhDoc.data() || {};
  const needsOwnerUid = !data.ownerUid || data.ownerUid !== uid;
  const needsMemberEntry = !data.members?.[uid] || data.members[uid].role !== 'owner';
  const needsMemberId = !Array.isArray(data.memberIds) || !data.memberIds.includes(uid);

  if (needsOwnerUid || needsMemberEntry || needsMemberId) {
    const backupPath = `users/${uid}/backups/pre_household_repair_${hid}`;
    const backupRef = doc(db, 'users', uid, 'backups', `pre_household_repair_${hid}`);
    const existingBackup = await runFirestoreStep('read-repair-backup', backupPath, () => getDoc(backupRef));
    if (!existingBackup.exists()) {
      await runFirestoreStep('write-repair-backup', backupPath, () =>
        setDoc(backupRef, {
          createdAt: new Date().toISOString(),
          householdId: hid,
          householdSnapshot: stripSensitive(data)
        })
      );
    }

    const repairPayload = {
      ownerUid: uid,
      [`members.${uid}`]: {
        uid,
        email: user.email || data.members?.[uid]?.email || '',
        displayName: user.displayName || data.members?.[uid]?.displayName || '',
        photoURL: user.photoURL || data.members?.[uid]?.photoURL || '',
        role: 'owner',
        joinedAt: data.members?.[uid]?.joinedAt || new Date().toISOString()
      },
      updatedAt: serverTimestamp()
    };
    if (needsMemberId) {
      repairPayload.memberIds = Array.isArray(data.memberIds) ? arrayUnion(uid) : [uid];
    }

    await runFirestoreStep('repair-household-owner', `households/${hid}`, () =>
      updateDoc(doc(db, 'households', hid), repairPayload)
    );
  }

  const cfgPath = `households/${hid}/settings/config`;
  const cfgRef = doc(db, 'households', hid, 'settings', 'config');
  const cfgSnap = await runFirestoreStep('read-household-settings', cfgPath, () => getDoc(cfgRef));
  const currentProviders = cfgSnap.exists() ? cfgSnap.data()?.providers || {} : {};
  const hasAnySavedAccount = PROVIDER_ORDER.some(
    (id) => id !== 'security' && typeof currentProviders[id]?.account === 'string' && currentProviders[id].account.trim()
  );

  const { localAccounts, localRecords } = readLegacyLocalData();
  let effectiveProviders = buildProvidersFromLegacySources(currentProviders);

  if (!cfgSnap.exists() || !hasAnySavedAccount) {
    const [oldCfgSnap, androidAccSnap] = await Promise.all([
      runFirestoreStep(
        'read-legacy-settings-for-restore',
        `users/${uid}/settings/config`,
        () => getDoc(doc(db, 'users', uid, 'settings', 'config')),
        { optional: true }
      ).catch(() => null),
      runFirestoreStep(
        'read-android-utility-accounts',
        `households/${hid}/utilityAccounts`,
        () => getDocs(collection(db, 'households', hid, 'utilityAccounts')),
        { optional: true }
      ).catch(() => null)
    ]);

    const legacyProviders = oldCfgSnap?.exists?.() ? oldCfgSnap.data()?.providers || {} : {};
    const androidAccounts = androidAccSnap ? androidAccSnap.docs.map((d) => ({ id: d.id, ...d.data() })) : [];
    const mergedSource = { ...legacyProviders };
    for (const id of PROVIDER_ORDER) {
      if (currentProviders[id]?.account) {
        mergedSource[id] = { ...legacyProviders[id], ...currentProviders[id] };
      } else if (currentProviders[id]) {
        mergedSource[id] = { ...currentProviders[id], ...legacyProviders[id] };
      }
    }
    const restoredProviders = buildProvidersFromLegacySources(mergedSource, localAccounts, androidAccounts);
    const restoredHasAccounts = PROVIDER_ORDER.some(
      (id) => id !== 'security' && typeof restoredProviders[id]?.account === 'string' && restoredProviders[id].account.trim()
    );

    if (!cfgSnap.exists() || restoredHasAccounts) {
      await runFirestoreStep('write-household-settings', cfgPath, () =>
        setDoc(cfgRef, { providers: restoredProviders, updatedAt: serverTimestamp() }, { merge: true })
      );
      effectiveProviders = restoredProviders;
    }
  }

  // Non-destructively restore legacy billing months if local records exist or household months collection is empty
  const existingMonthsSnap = await runFirestoreStep('read-household-months-for-restore', `households/${hid}/months`, () =>
    getDocs(collection(db, 'households', hid, 'months'))
  );
  const existingMonthsByKey = {};
  existingMonthsSnap.docs.forEach((d) => {
    existingMonthsByKey[d.id] = d.data();
  });

  if (Object.keys(existingMonthsByKey).length === 0 || localRecords !== null) {
    const oldMonthsSnap = await runFirestoreStep(
      'read-legacy-user-months-for-restore',
      `users/${uid}/months`,
      () => getDocs(collection(db, 'users', uid, 'months')),
      { optional: true }
    ).catch(() => null);
    const personalMonths = {};
    if (oldMonthsSnap) {
      oldMonthsSnap.forEach((d) => {
        personalMonths[d.id] = d.data();
      });
    }
    const legacyMonths = collectLegacyMonths(personalMonths, localRecords, effectiveProviders);
    for (const [m, rawBills] of Object.entries(legacyMonths)) {
      if (existingMonthsByKey[m]) continue;
      const normalized = normalizeMonthBills(m, rawBills, effectiveProviders, existingMonthsByKey);
      const summary = computeHouseholdMonthSummary(m, normalized, [], effectiveProviders);
      existingMonthsByKey[m] = { month: m, bills: normalized, totals: summary };
      await runFirestoreStep('restore-household-month', `households/${hid}/months/${m}`, () =>
        setDoc(doc(db, 'households', hid, 'months', m), {
          month: m,
          bills: normalized,
          totals: summary,
          updatedAt: serverTimestamp()
        })
      );
    }
  }

  // Backfill or refresh restricted Father viewer summaries for recorded months + current month
  const vsSnap = await runFirestoreStep(
    'read-viewer-summaries-for-sync',
    `households/${hid}/viewerSummaries`,
    () => getDocs(collection(db, 'households', hid, 'viewerSummaries')),
    { optional: true }
  ).catch(() => null);
  const existingSummariesById = {};
  if (vsSnap) {
    vsSnap.docs.forEach((d) => {
      existingSummariesById[d.id] = d.data();
    });
    const syncTargets = new Set([currentCalendarMonth(), ...Object.keys(existingMonthsByKey)]);
    for (const m of [...syncTargets].sort()) {
      if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(m)) continue;
      const rawBills = existingMonthsByKey[m]?.bills || {};
      const freshVs = buildOwnerViewerSummary(m, rawBills, effectiveProviders, existingMonthsByKey);
      const prevVs = existingSummariesById[m];
      if (!prevVs || stableViewerSummaryKey(prevVs) !== stableViewerSummaryKey(freshVs)) {
        const syncOut = await syncViewerSummaryDoc(hid, m, rawBills, effectiveProviders, existingMonthsByKey);
        if (syncOut?.permissionDenied) break;
      }
    }
  }

  if (localAccounts !== null || localRecords !== null) {
    localStorage.removeItem('hb.accounts');
    localStorage.removeItem('hb.records');
    localStorage.setItem(`hb.migrated.${uid}`, new Date().toISOString());
  }
}

async function resolveUserHousehold(user) {
  const uid = user.uid;
  const userPath = `users/${uid}`;
  const userRef = doc(db, 'users', uid);

  const userSnap = await runFirestoreStep('read-user-profile', userPath, () => getDoc(userRef));
  const preferredHid = userSnap.exists() ? userSnap.data()?.activeHouseholdId || '' : '';
  const preferredRole = userSnap.exists() ? userSnap.data()?.activeRole || '' : '';

  await runFirestoreStep('upsert-user-profile', userPath, () =>
    setDoc(
      userRef,
      {
        email: user.email || '',
        emailLower: (user.email || '').toLowerCase(),
        displayName: user.displayName || '',
        photoURL: user.photoURL || '',
        lastSeenAt: serverTimestamp()
      },
      { merge: true }
    )
  );

  let docs = [];
  const hhSnap = await runFirestoreStep('query-households-by-member', `households[memberIds contains ${uid}]`, () =>
    getDocs(query(collection(db, 'households'), where('memberIds', 'array-contains', uid)))
  );
  docs = hhSnap.docs;

  if (!docs.length) {
    const byOwnerSnap = await runFirestoreStep(
      'query-households-by-owner',
      `households[ownerUid == ${uid}]`,
      () => getDocs(query(collection(db, 'households'), where('ownerUid', '==', uid))),
      { optional: true }
    ).catch((err) => {
      if (err?.code === 'permission-denied') {
        console.warn('[HisabBook][Firestore] Fallback ownerUid query skipped (permission-denied)');
        return null;
      }
      throw err;
    });
    if (byOwnerSnap?.docs?.length) {
      docs = byOwnerSnap.docs;
    }
  }

  if (!docs.length) {
    const detSnap = await runFirestoreStep(
      'read-deterministic-household',
      `households/hh_${uid}`,
      () => getDoc(doc(db, 'households', `hh_${uid}`)),
      { optional: true }
    ).catch((err) => {
      if (err?.code === 'permission-denied') {
        console.warn('[HisabBook][Firestore] Deterministic household probe skipped (permission-denied)');
        return null;
      }
      throw err;
    });
    if (detSnap?.exists?.()) {
      docs = [detSnap];
    }
  }

  if (docs.length > 0) {
    const ownerDocs = docs.filter((d) => resolveHouseholdRole(d.data(), uid, user.email) === 'owner');
    if (ownerDocs.length > 0) {
      const chosen =
        ownerDocs.find((d) => d.id === `hh_${uid}`) ||
        ownerDocs.find((d) => d.id === preferredHid) ||
        ownerDocs[0];
      await repairOwnerHouseholdIfNeeded(user, chosen);
      if (preferredHid !== chosen.id || preferredRole !== 'owner') {
        await runFirestoreStep('set-active-household', userPath, () =>
          setDoc(userRef, { activeHouseholdId: chosen.id, activeRole: 'owner', updatedAt: serverTimestamp() }, { merge: true })
        );
      }
      return { hid: chosen.id, mode: 'member' };
    }

    const cousinDocs = docs.filter((d) => resolveHouseholdRole(d.data(), uid, user.email) === 'cousin');
    if (cousinDocs.length > 0) {
      const chosen = cousinDocs.find((d) => d.id === preferredHid) || cousinDocs[0];
      return { hid: chosen.id, mode: 'member' };
    }

    return { hid: docs[0].id, mode: 'member' };
  }

  // Father (Viewer) uses isolated viewerAccess/{uid} doc rather than reading the main household doc
  if (preferredHid) {
    const accessSnap = await runFirestoreStep(
      'read-viewer-access',
      `households/${preferredHid}/viewerAccess/${uid}`,
      () => getDoc(doc(db, 'households', preferredHid, 'viewerAccess', uid)),
      { optional: true }
    ).catch((err) => {
      if (err?.code === 'permission-denied') return null;
      throw err;
    });
    const accessData = accessSnap?.exists?.() ? accessSnap.data() : null;
    if (accessData && accessData.role === 'father' && accessData.status === 'active') {
      return { hid: preferredHid, mode: 'viewer' };
    }
  }

  if (user.email && user.emailVerified) {
    const invPath = `userInvites/${user.email.toLowerCase()}/pending`;
    const invSnap = await runFirestoreStep('check-pending-invites', invPath, () =>
      getDocs(collection(db, 'userInvites', user.email.toLowerCase(), 'pending'))
    );
    const hasPending = invSnap.docs.some((d) => d.data()?.status === 'pending');
    if (hasPending) {
      return { hid: '', mode: 'none' };
    }
  }

  if (preferredRole === 'father' && preferredHid) {
    return { hid: '', mode: 'none', revokedViewer: true };
  }

  const newHid = await backupAndBootstrapOwnerHousehold(user);
  return { hid: newHid, mode: 'member' };
}

async function initializeUserHousehold(user, attempt = 1) {
  state.householdReady = false;
  state.role = 'unknown';
  setSyncStatus('Connecting household…');
  applyRoleTheme();
  try {
    const resolved = await resolveUserHousehold(user);
    state.householdId = resolved.hid || '';
    if (resolved.hid) {
      attachHouseholdListeners(resolved.hid, resolved.mode || 'member');
    } else if (resolved.revokedViewer) {
      state.household = null;
      setSyncStatus('Viewer access revoked', true);
      $('notice').textContent = 'Your Father (Viewer) access to the shared household was revoked or is no longer active.';
      renderAll();
    } else {
      state.household = null;
      setSyncStatus('Pending invitation');
      renderAll();
    }
  } catch (err) {
    if (attempt < 2 && /unavailable|network|deadline/i.test(err?.code || err?.message || '')) {
      await new Promise((r) => setTimeout(r, 800));
      return initializeUserHousehold(user, attempt + 1);
    }
    state.householdReady = false;
    state.household = null;
    state.householdId = '';
    state.role = 'unknown';
    const shortMsg = err?.originalMessage || err?.message || 'Missing or insufficient permissions.';
    setSyncStatus(`Sync error: ${shortMsg}`, true);
    $('notice').textContent = `Firestore setup failed: ${err.message}. Sign out and sign back in or refresh to retry.`;
    renderAll();
  }
}

window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  deferredInstallPrompt = e;
  $('installBtn').hidden = false;
});

$('installBtn').onclick = async () => {
  if (!deferredInstallPrompt) return;
  deferredInstallPrompt.prompt();
  await deferredInstallPrompt.userChoice;
  deferredInstallPrompt = null;
  $('installBtn').hidden = true;
};

function formatAuthError(err) {
  if (!err) return '';
  const code = err.code || '';
  if (code === 'auth/unauthorized-domain') {
    return `Domain not authorized in Firebase Auth. Add "${window.location.hostname}" to Firebase Authorized Domains (Origin: ${window.location.origin}).`;
  }
  if (code === 'auth/web-storage-unsupported') {
    return 'Browser cookies or web storage are blocked. Enable cookies/site data for this site (or exit Private mode) and try Google Sign-In again.';
  }
  if (code === 'auth/popup-blocked') {
    return 'Sign-in popup was blocked by your browser. Allow popups for this site or retry to use redirect sign-in.';
  }
  if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
    return 'Google Sign-In popup closed before finishing. If your mobile browser blocks cross-site popups, disable strict tracking prevention or open in Chrome.';
  }
  if (code === 'auth/internal-error') {
    return 'Browser privacy/cookie settings prevented Google Sign-In from completing (auth/internal-error). Allow cross-site cookies/popups for this site or open in Chrome/installed PWA.';
  }
  if (code === 'auth/network-request-failed') {
    return 'Network error while contacting Google/Firebase Auth. Check your connection and disable content blockers on firebaseapp.com / googleapis.com.';
  }
  return err.message || String(err);
}

(function showPreviewDomainHint() {
  const hint = $('authDomainHint');
  if (!hint) return;
  const host = window.location.hostname;
  if (host && host.endsWith('.run.app')) {
    hint.textContent = `Preview hostname for Firebase Authorized Domains: ${host}`;
    hint.hidden = false;
  }
})();

$('signInBtn').onclick = async () => {
  $('authError').textContent = '';
  const btn = $('signInBtn');
  btn.disabled = true;
  btn.textContent = 'Signing in…';
  try {
    await authPersistenceReady;
    if (navigator.cookieEnabled === false) {
      $('authError').textContent = 'Cookies appear disabled in this browser. Enable cookies/site data to keep your Google session signed in.';
    }
    await signInWithPopup(auth, googleProvider);
  } catch (err) {
    if (err?.code === 'auth/popup-blocked' || err?.code === 'auth/operation-not-supported-in-this-environment') {
      safeSessionSet('hb.authRedirectPending', '1');
      await signInWithRedirect(auth, googleProvider).catch((e) => {
        safeSessionRemove('hb.authRedirectPending');
        $('authError').textContent = formatAuthError(e);
      });
    } else {
      $('authError').textContent = formatAuthError(err);
    }
  } finally {
    btn.disabled = false;
    btn.textContent = 'Continue with Google';
  }
};

$('signOutBtn').onclick = () => signOut(auth);

authPersistenceReady
  .then(() => getRedirectResult(auth))
  .then((res) => {
    const hadPendingRedirect = safeSessionGet('hb.authRedirectPending') === '1';
    safeSessionRemove('hb.authRedirectPending');
    if (!res?.user && hadPendingRedirect && !auth.currentUser) {
      $('authError').textContent =
        'Google redirect sign-in could not restore session storage in this browser (common when third-party cookies or tracking protection block firebaseapp.com). Allow cookies/popups for this site or open in Chrome.';
    }
  })
  .catch((err) => {
    safeSessionRemove('hb.authRedirectPending');
    if (err?.message) $('authError').textContent = formatAuthError(err);
  });

onAuthStateChanged(auth, async (user) => {
  for (const unsub of state.householdUnsubs) unsub();
  for (const unsub of state.personalUnsubs) unsub();
  state.householdUnsubs = [];
  state.personalUnsubs = [];
  state.user = user || null;

  if (!user) {
    state.householdId = '';
    state.household = null;
    state.role = 'unknown';
    state.householdReady = false;
    state.providers = structuredClone(DEFAULT_PROVIDERS);
    state.monthsByKey = {};
    state.viewerSummariesByKey = {};
    state.viewerMembers = [];
    state.reimbursements = [];
    state.invitations = [];
    state.pendingInvitesForMe = [];
    state.history = [];
    state.personalExpenses = [];
    document.body.classList.remove('theme-cousin', 'theme-father');
    $('authView').hidden = false;
    $('appView').hidden = true;
    $('userBar').hidden = true;
    if (authPersistenceNote && !$('authError').textContent) {
      $('authError').textContent = authPersistenceNote;
    }
    updateLocalMigrationHint();
    return;
  }

  safeSessionRemove('hb.authRedirectPending');
  $('authView').hidden = true;
  $('appView').hidden = false;
  $('userBar').hidden = false;
  $('userEmail').textContent = user.email || user.displayName || 'Signed in';
  if (user.photoURL) {
    $('userAvatar').src = user.photoURL;
    $('userAvatar').hidden = false;
  } else {
    $('userAvatar').hidden = true;
  }

  attachPersonalListeners(user);
  await initializeUserHousehold(user);
});

if ('serviceWorker' in navigator && window.isSecureContext) {
  navigator.serviceWorker.register('./sw.js').catch(() => {});
}
