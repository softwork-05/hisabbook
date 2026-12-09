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
  browserLocalPersistence
} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js';
import {
  getFirestore,
  initializeFirestore,
  persistentLocalCache,
  persistentMultipleTabManager,
  doc,
  collection,
  getDoc,
  setDoc,
  addDoc,
  query,
  orderBy,
  limit,
  onSnapshot,
  serverTimestamp
} from 'https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js';
import { FIREBASE_CONFIG, resolveApiBase } from './firebase-config.js';

const $ = (id) => document.getElementById(id);
const money = (n) => Number(n || 0).toLocaleString('en-PK', { maximumFractionDigits: 2 });

const PROVIDER_ORDER = ['iesco', 'sngpl', 'nayatel', 'rwasa', 'security'];
const DEFAULT_PROVIDERS = {
  iesco: { id: 'iesco', name: 'IESCO Electricity', share: 100, account: '' },
  sngpl: { id: 'sngpl', name: 'SNGPL Gas', share: 40, account: '' },
  nayatel: { id: 'nayatel', name: 'Nayatel Internet', share: 50, account: '', ntlno: '' },
  rwasa: { id: 'rwasa', name: 'RWASA Water', share: 50, account: '' },
  security: { id: 'security', name: 'Security Fund', share: 50, fixed: 500 }
};

const FORBIDDEN_KEYS = new Set(['password', 'sessionToken', 'captcha', 'captchaDataUrl', 'portalSession']);
const runtimeSecrets = { nayatelPassword: '' };

function currentCalendarMonth() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
}

$('month').value = currentCalendarMonth();

const app = initializeApp(FIREBASE_CONFIG);
const auth = getAuth(app);
setPersistence(auth, browserLocalPersistence).catch(() => {});

let db;
try {
  db = initializeFirestore(app, {
    localCache: persistentLocalCache({ tabManager: persistentMultipleTabManager() })
  });
} catch {
  db = getFirestore(app);
}

const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

const state = {
  user: null,
  providers: structuredClone(DEFAULT_PROVIDERS),
  monthsByKey: {},
  history: [],
  unsubs: []
};

function stripSensitive(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(stripSensitive);
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_KEYS.has(k)) continue;
    out[k] = v && typeof v === 'object' ? stripSensitive(v) : v;
  }
  return out;
}

function getOrderedProviders() {
  return PROVIDER_ORDER.map((id) => ({ ...DEFAULT_PROVIDERS[id], ...(state.providers[id] || {}), id }));
}

function buildFingerprint(providerId, bill) {
  if (bill.invoiceNo) return `inv:${providerId}:${String(bill.invoiceNo).trim()}`;
  const invMonth = bill.invoiceMonth || '';
  const due = bill.due || '';
  return `${providerId}:${invMonth}:${bill.amount}:${due}`;
}

function findDuplicateMonth(providerId, bill, targetMonth) {
  if (!bill || !Number.isFinite(bill.amount) || bill.amount <= 0) return '';
  const fp = bill.fingerprint || buildFingerprint(providerId, bill);

  const monthKeys = Object.keys(state.monthsByKey).sort();
  for (const otherMonth of monthKeys) {
    if (otherMonth === targetMonth) continue;
    const otherBill = state.monthsByKey[otherMonth]?.bills?.[providerId];
    if (!otherBill || !Number.isFinite(otherBill.amount) || otherBill.amount <= 0) continue;
    if (otherBill.duplicateOf) continue;

    const otherFp = otherBill.fingerprint || buildFingerprint(providerId, otherBill);
    const sameInvoice =
      (bill.invoiceNo && otherBill.invoiceNo && String(bill.invoiceNo) === String(otherBill.invoiceNo)) ||
      (fp && otherFp && fp === otherFp);

    if (!sameInvoice) continue;
    if (otherBill.settled || (otherMonth < targetMonth && !bill.settled)) {
      return otherMonth;
    }
  }
  return '';
}

function normalizeMonthBills(month, rawBills = {}) {
  const bills = {};
  const providers = getOrderedProviders();

  for (const p of providers) {
    const existing = rawBills[p.id];
    if (p.id === 'security') {
      const amount = Number.isFinite(existing?.amount) ? existing.amount : Number(p.fixed || 500);
      const shareRate = Number(p.share || 0) / 100;
      const settled = Boolean(existing?.settled);
      bills.security = {
        account: 'monthly',
        amount,
        shareRate,
        shareAmount: Math.round(amount * shareRate * 100) / 100,
        invoiceMonth: existing?.invoiceMonth || month,
        due: existing?.due || '',
        paymentStatus: existing?.paymentStatus || '',
        source: existing?.source || 'Monthly Security Fund',
        settled,
        settledAt: existing?.settledAt || null,
        duplicateOf: '',
        fingerprint: `security:${month}:${amount}`
      };
      continue;
    }

    if (!existing || !Number.isFinite(existing.amount) || existing.amount <= 0) continue;
    if (existing.amount === 0 && /zero outstanding balance/i.test(existing.source || '')) continue;

    const shareRate = Number(p.share || 0) / 100;
    const item = {
      ...stripSensitive(existing),
      account: existing.account || p.account || '',
      amount: existing.amount,
      shareRate,
      shareAmount: Math.round(existing.amount * shareRate * 100) / 100,
      invoiceMonth: existing.invoiceMonth || month,
      due: existing.due || '',
      paymentStatus: existing.paymentStatus || '',
      source: existing.source || 'Verified provider response',
      settled: Boolean(existing.settled),
      settledAt: existing.settledAt || null
    };
    item.fingerprint = existing.fingerprint || buildFingerprint(p.id, item);
    item.duplicateOf = existing.settled ? '' : findDuplicateMonth(p.id, item, month);
    bills[p.id] = item;
  }

  return bills;
}

function computeTotals(month, bills) {
  let payableShareTotal = 0;
  let settledShareTotal = 0;
  let grossBillTotal = 0;
  let pendingProvidersCount = 0;
  let duplicateCount = 0;
  let billCount = 0;

  for (const p of getOrderedProviders()) {
    const b = bills[p.id];
    if (!b || !Number.isFinite(b.amount) || b.amount <= 0) {
      pendingProvidersCount++;
      continue;
    }
    billCount++;
    const shareAmt = (b.amount * Number(p.share || 0)) / 100;
    if (b.duplicateOf) {
      duplicateCount++;
    } else if (b.settled) {
      settledShareTotal += shareAmt;
      grossBillTotal += b.amount;
    } else {
      payableShareTotal += shareAmt;
      grossBillTotal += b.amount;
    }
  }

  return {
    payableShareTotal: Math.round(payableShareTotal * 100) / 100,
    settledShareTotal: Math.round(settledShareTotal * 100) / 100,
    grossBillTotal: Math.round(grossBillTotal * 100) / 100,
    duplicateCount,
    pendingProvidersCount,
    billCount,
    complete: pendingProvidersCount === 0
  };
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

function renderDashboard() {
  const month = $('month').value || currentCalendarMonth();
  const rawBills = state.monthsByKey[month]?.bills || {};
  const bills = normalizeMonthBills(month, rawBills);
  const totals = computeTotals(month, bills);

  $('bills').replaceChildren();

  for (const p of getOrderedProviders()) {
    const b = bills[p.id];
    const known = b && Number.isFinite(b.amount) && b.amount > 0;
    const shareAmt = known ? (b.amount * Number(p.share || 0)) / 100 : 0;
    const isExcluded = Boolean(b?.settled || b?.duplicateOf);

    const card = el('article', '', $('bills'), `bill-card${isExcluded ? ' is-settled' : ''}`);
    const head = el('div', '', card, 'bill-head');
    const titleBox = el('div', '', head);
    el('h3', p.name, titleBox, 'bill-title');
    if (p.id !== 'security' && p.account) {
      el('div', `Account: ${p.account}`, titleBox, 'meta-line');
    }

    const shareEl = el(
      'div',
      known ? `Rs. ${money(shareAmt)}` : 'Pending',
      head,
      `bill-share${!known ? ' pending' : isExcluded ? ' excluded' : ''}`
    );
    if (known && b.settled) shareEl.title = 'Settled and excluded from due total';

    const badges = el('div', '', card, 'badges');
    if (known) {
      el('span', `Invoice: ${b.invoiceMonth || month}`, badges, b.invoiceMonth && b.invoiceMonth !== month ? 'badge info' : 'badge');
      if (b.due) el('span', `Due: ${b.due}`, badges, 'badge');
      if (b.paymentStatus) {
        const payCls = /paid/i.test(b.paymentStatus) && !/unpaid/i.test(b.paymentStatus) ? 'badge ok' : 'badge warn';
        el('span', `Portal: ${b.paymentStatus}`, badges, payCls);
      }
      if (b.settled) el('span', 'Settled ✓', badges, 'badge ok');
      if (b.duplicateOf) el('span', `Duplicate (in ${b.duplicateOf})`, badges, 'badge danger');
    } else {
      el('span', `${p.share}% share · pending`, badges, 'badge warn');
    }

    el(
      'div',
      known ? `Original bill Rs. ${money(b.amount)} × ${p.share}% · ${b.source || 'Saved'}` : 'Bill not fetched yet for this cycle',
      card,
      'meta-line'
    );

    if (known) {
      const actions = el('div', '', card, 'card-actions');
      const settleBtn = el('button', b.settled ? 'Undo settled' : 'Mark as settled', actions, 'secondary sm');
      settleBtn.type = 'button';
      settleBtn.onclick = () => toggleSettled(month, p.id, !b.settled);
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

      const dueInput = el('input', '', form);
      dueInput.type = 'date';
      dueInput.value = b?.due || '';

      const invMonthInput = el('input', '', form);
      invMonthInput.type = 'month';
      invMonthInput.value = b?.invoiceMonth || month;

      const saveBtn = el('button', 'Save manual bill', form, 'full');
      saveBtn.type = 'button';
      saveBtn.onclick = async () => {
        const val = +amtInput.value;
        if (!Number.isFinite(val) || val <= 0) return;
        await saveBillToFirestore(month, p, {
          amount: val,
          due: dueInput.value || '',
          invoiceMonth: invMonthInput.value || month,
          paymentStatus: b?.paymentStatus || '',
          source: 'Manual entry'
        });
      };
    }
  }

  $('total').textContent = `Rs. ${money(totals.payableShareTotal)}`;
  const summaryParts = [];
  if (totals.settledShareTotal > 0) summaryParts.push(`Rs. ${money(totals.settledShareTotal)} settled`);
  if (totals.duplicateCount > 0) summaryParts.push(`${totals.duplicateCount} duplicate excluded`);
  if (totals.pendingProvidersCount > 0) summaryParts.push(`${totals.pendingProvidersCount} missing`);
  $('complete').textContent = summaryParts.length ? summaryParts.join(' · ') : 'All bills accounted for ✓';
}

function renderHistory() {
  const summaryBody = $('monthlySummaryBody');
  summaryBody.replaceChildren();
  const keys = Object.keys(state.monthsByKey).sort((a, b) => b.localeCompare(a));

  if (!keys.length) {
    const tr = el('tr', '', summaryBody);
    const td = el('td', 'No monthly records stored in Firestore yet.', tr);
    td.colSpan = 5;
  } else {
    for (const m of keys) {
      const docData = state.monthsByKey[m] || {};
      const bills = normalizeMonthBills(m, docData.bills || {});
      const totals = computeTotals(m, bills);
      const tr = el('tr', '', summaryBody);
      const mCell = el('td', '', tr);
      const btn = el('button', m, mCell, 'ghost');
      btn.type = 'button';
      btn.onclick = () => {
        $('month').value = m;
        switchTab('dashboard');
        renderAll();
      };
      el('td', `Rs. ${money(totals.payableShareTotal)}`, tr);
      el('td', `Rs. ${money(totals.settledShareTotal)}`, tr);
      el('td', `${totals.billCount} / ${PROVIDER_ORDER.length}`, tr);
      el('td', totals.complete ? 'Complete' : `${totals.pendingProvidersCount} pending`, tr);
    }
  }

  const histBody = $('historyBody');
  histBody.replaceChildren();
  if (!state.history.length) {
    const tr = el('tr', '', histBody);
    const td = el('td', 'Billing history will populate as bills are fetched or updated.', tr);
    td.colSpan = 8;
  } else {
    for (const item of state.history) {
      const tr = el('tr', '', histBody);
      el('td', item.reimbursementMonth || '—', tr);
      el('td', DEFAULT_PROVIDERS[item.provider]?.name || item.provider || '—', tr);
      el('td', item.invoiceMonth || '—', tr);
      el('td', `Rs. ${money(item.amount)}`, tr);
      el('td', `Rs. ${money(item.shareAmount)}`, tr);
      el('td', item.due || '—', tr);
      el('td', item.paymentStatus || '—', tr);
      el('td', item.settled ? 'Yes' : 'No', tr);
    }
  }
}

function renderAll() {
  renderDashboard();
  renderHistory();
}

function renderSettingsForm() {
  const container = $('fields');
  container.replaceChildren();

  for (const p of getOrderedProviders()) {
    const group = el('div', '', container, 'settings-group');
    el('h4', p.name, group);

    const fieldSpecs =
      p.id === 'security'
        ? [
            ['fixed', 'Monthly fixed amount (PKR)'],
            ['share', 'Your share %']
          ]
        : p.id === 'nayatel'
          ? [
              ['account', 'User ID'],
              ['ntlno', 'NTL number'],
              ['password', 'Portal password (session memory only, not saved)'],
              ['share', 'Your share %']
            ]
          : [
              ['account', 'Account / consumer / reference number'],
              ['share', 'Your share %']
            ];

    for (const [prop, label] of fieldSpecs) {
      el('label', label, group);
      const input = el('input', '', group);
      input.dataset.id = p.id;
      input.dataset.prop = prop;
      if (prop === 'password') {
        input.type = 'password';
        input.autocomplete = 'off';
        input.value = runtimeSecrets.nayatelPassword || '';
      } else if (prop === 'account' || prop === 'ntlno') {
        input.type = 'text';
        input.value = p[prop] ?? '';
      } else {
        input.type = 'number';
        input.min = 0;
        input.step = 'any';
        if (prop === 'share') input.max = 100;
        input.value = p[prop] ?? '';
      }
    }
  }
}

function switchTab(name) {
  const isDash = name === 'dashboard';
  $('dashboardPanel').hidden = !isDash;
  $('historyPanel').hidden = isDash;
  $('tabDashboard').setAttribute('aria-selected', String(isDash));
  $('tabHistory').setAttribute('aria-selected', String(!isDash));
}

$('tabDashboard').onclick = () => switchTab('dashboard');
$('tabHistory').onclick = () => switchTab('history');

$('settingsBtn').onclick = () => {
  $('config').hidden = !$('config').hidden;
  if (!$('config').hidden) {
    renderSettingsForm();
    $('config').scrollIntoView({ behavior: 'smooth' });
  }
};

$('closeSettings').onclick = () => {
  $('config').hidden = true;
};

$('month').onchange = () => {
  renderAll();
};

async function persistMonthDoc(month, billsMap) {
  const uid = state.user?.uid;
  if (!uid) return;
  const normalized = normalizeMonthBills(month, billsMap);
  const totals = computeTotals(month, normalized);

  state.monthsByKey[month] = { month, bills: normalized, totals };
  renderAll();

  setSyncStatus('Saving…');
  await setDoc(
    doc(db, 'users', uid, 'months', month),
    {
      month,
      bills: stripSensitive(normalized),
      totals,
      updatedAt: serverTimestamp()
    },
    { merge: true }
  );
  setSyncStatus('Synced live');
}

async function saveBillToFirestore(month, providerObj, data) {
  const uid = state.user?.uid;
  if (!uid) return;
  const currentBills = { ...(state.monthsByKey[month]?.bills || {}) };
  const prev = currentBills[providerObj.id];
  const shareRate = Number(providerObj.share || 0) / 100;
  const invoiceMonth = data.invoiceMonth || month;

  const billEntry = {
    account: providerObj.account || '',
    amount: data.amount,
    shareRate,
    shareAmount: Math.round(data.amount * shareRate * 100) / 100,
    invoiceMonth,
    due: data.due || '',
    paymentStatus: data.paymentStatus || '',
    invoiceNo: data.invoiceNo || '',
    source: data.source || 'Verified provider response',
    settled: Boolean(prev?.settled && prev?.amount === data.amount && prev?.invoiceMonth === invoiceMonth),
    settledAt: prev?.settled ? prev.settledAt || null : null,
    fetchedAt: new Date().toISOString()
  };
  billEntry.fingerprint = buildFingerprint(providerObj.id, billEntry);
  billEntry.duplicateOf = billEntry.settled ? '' : findDuplicateMonth(providerObj.id, billEntry, month);

  currentBills[providerObj.id] = billEntry;
  await persistMonthDoc(month, currentBills);

  await addDoc(collection(db, 'users', uid, 'history'), {
    provider: providerObj.id,
    reimbursementMonth: month,
    invoiceMonth,
    amount: billEntry.amount,
    shareRate,
    shareAmount: billEntry.shareAmount,
    due: billEntry.due,
    paymentStatus: billEntry.paymentStatus,
    settled: billEntry.settled,
    duplicateOf: billEntry.duplicateOf,
    fingerprint: billEntry.fingerprint,
    source: billEntry.source,
    recordedAt: serverTimestamp()
  });

  return billEntry;
}

async function toggleSettled(month, providerId, nextSettled) {
  const rawBills = { ...(state.monthsByKey[month]?.bills || {}) };
  const normalized = normalizeMonthBills(month, rawBills);
  if (!normalized[providerId]) return;

  normalized[providerId] = {
    ...normalized[providerId],
    settled: nextSettled,
    settledAt: nextSettled ? new Date().toISOString() : null,
    duplicateOf: nextSettled ? '' : normalized[providerId].duplicateOf || ''
  };
  await persistMonthDoc(month, normalized);
}

$('save').onclick = async () => {
  const uid = state.user?.uid;
  if (!uid) return;
  const inputs = [...$('fields').querySelectorAll('input')];
  if (inputs.some((i) => !i.checkValidity() || (i.type === 'number' && i.value === ''))) {
    return alert('Check amounts and percentages');
  }

  const updated = structuredClone(state.providers);
  for (const i of inputs) {
    const id = i.dataset.id;
    const prop = i.dataset.prop;
    if (prop === 'password') {
      runtimeSecrets.nayatelPassword = i.value;
      continue;
    }
    if (!updated[id]) updated[id] = { ...DEFAULT_PROVIDERS[id] };
    updated[id][prop] = i.type === 'number' ? +i.value : i.value.trim();
  }

  const sanitized = {};
  for (const id of PROVIDER_ORDER) {
    sanitized[id] = stripSensitive({ ...DEFAULT_PROVIDERS[id], ...(updated[id] || {}), id });
  }

  state.providers = sanitized;
  $('config').hidden = true;
  renderAll();

  setSyncStatus('Saving…');
  await setDoc(
    doc(db, 'users', uid, 'settings', 'config'),
    {
      providers: sanitized,
      defaultReimbursementMonth: 'current',
      updatedAt: serverTimestamp()
    },
    { merge: true }
  );
  setSyncStatus('Synced live');
};

async function callWorkerApi(payload, opts = {}) {
  const user = auth.currentUser;
  if (!user) throw new Error('Please sign in with Google first');
  let token = await user.getIdToken();
  const endpoint = `${resolveApiBase()}/api/fetch`;

  const doPost = (bearer) =>
    fetch(endpoint, {
      method: 'POST',
      keepalive: Boolean(opts.keepalive),
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bearer}`
      },
      body: JSON.stringify(payload)
    });

  let res = await doPost(token);
  if (res.status === 401 && !opts.keepalive) {
    token = await user.getIdToken(true);
    res = await doPost(token);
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
    `Account: ${accountObj.account} · Reimbursement: ${month}` +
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

$('fetchAll').onclick = async () => {
  if (!state.user) return;
  const btn = $('fetchAll');
  btn.disabled = true;
  const month = $('month').value || currentCalendarMonth();
  const allowLatest = month === currentCalendarMonth();
  const snapshot = getOrderedProviders().filter((a) => a.id !== 'security');
  $('notice').textContent = 'Checking providers…';

  const captchaProviders = new Set(['iesco', 'sngpl']);
  const captchaQueue = [];

  const handleSuccess = async (p, data) => {
    const validMonth = data.month === month || (allowLatest && Boolean(data.invoiceMonth));
    if (!validMonth || !Number.isFinite(data.amount) || data.amount <= 0) {
      throw new Error('Original monthly invoice amount unavailable');
    }
    const saved = await saveBillToFirestore(month, p, data);
    const invLabel = saved.invoiceMonth && saved.invoiceMonth !== month ? ` [Invoice ${saved.invoiceMonth}]` : '';
    const dupNote = saved.duplicateOf ? ` (duplicate of ${saved.duplicateOf}, excluded)` : '';
    const payNote = saved.paymentStatus ? ` (${saved.paymentStatus})` : '';
    return `${p.name}: Rs. ${money(data.amount)} updated${invLabel}${payNote}${dupNote}`;
  };

  const results = await Promise.all(
    snapshot.map(async (p) => {
      if (!p.account) return `${p.name}: add account in Settings`;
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
    const idx = snapshot.findIndex((x) => x.id === p.id);
    if (cancelledAll) {
      results[idx] = `${p.name}: cancelled (pending)`;
      continue;
    }

    let challenge;
    try {
      results[idx] = `${p.name}: loading CAPTCHA…`;
      $('notice').textContent = results.join('\n');
      const initRes = await callWorkerApi({
        provider: p.id,
        account: p.account,
        month,
        allowLatest
      });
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
};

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
    hint.textContent = 'Saved local bills/accounts found on this device — sign in to migrate to Cloud Firestore.';
    hint.style.display = 'inline-flex';
  } else {
    hint.style.display = 'none';
  }
}

async function migrateLocalStorageToFirestore(user) {
  const { localAccounts, localRecords } = readLegacyLocalData();
  const uid = user.uid;

  // Always write basic user metadata cleanly
  await setDoc(
    doc(db, 'users', uid),
    {
      email: user.email || '',
      displayName: user.displayName || '',
      lastSeenAt: serverTimestamp()
    },
    { merge: true }
  );

  // Merge settings cleanly without overwriting newer remote settings
  const cfgRef = doc(db, 'users', uid, 'settings', 'config');
  const cfgSnap = await getDoc(cfgRef);
  const remoteProviders = cfgSnap.exists() ? cfgSnap.data()?.providers || {} : {};
  const mergedProviders = structuredClone(DEFAULT_PROVIDERS);

  for (const id of PROVIDER_ORDER) {
    mergedProviders[id] = stripSensitive({ ...DEFAULT_PROVIDERS[id], ...(remoteProviders[id] || {}), id });
  }

  let settingsChanged = !cfgSnap.exists();
  if (Array.isArray(localAccounts)) {
    for (const acc of localAccounts) {
      if (!acc?.id || !mergedProviders[acc.id]) continue;
      const cleanLocal = stripSensitive(acc);
      if (!mergedProviders[acc.id].account && typeof cleanLocal.account === 'string' && cleanLocal.account.trim()) {
        mergedProviders[acc.id].account = cleanLocal.account.trim();
        settingsChanged = true;
      }
      if (acc.id === 'nayatel' && !mergedProviders.nayatel.ntlno && typeof cleanLocal.ntlno === 'string' && cleanLocal.ntlno.trim()) {
        mergedProviders.nayatel.ntlno = cleanLocal.ntlno.trim();
        settingsChanged = true;
      }
      if (!cfgSnap.exists() && Number.isFinite(cleanLocal.share)) {
        mergedProviders[acc.id].share = cleanLocal.share;
      }
      if (!cfgSnap.exists() && acc.id === 'security' && Number.isFinite(cleanLocal.fixed)) {
        mergedProviders.security.fixed = cleanLocal.fixed;
      }
    }
  }

  state.providers = mergedProviders;
  if (settingsChanged) {
    await setDoc(
      cfgRef,
      {
        providers: mergedProviders,
        defaultReimbursementMonth: 'current',
        ...(localAccounts ? { migratedLocalAt: new Date().toISOString() } : {}),
        updatedAt: serverTimestamp()
      },
      { merge: true }
    );
  }

  // Group legacy localStorage records (`YYYY-MM:provider:account`) by month
  if (localRecords && typeof localRecords === 'object') {
    const byMonth = {};
    for (const [k, r] of Object.entries(localRecords)) {
      const m = k.match(/^(\d{4}-\d{2}):([a-z]+):(.*)$/);
      if (!m || !r || !Number.isFinite(r.amount) || r.amount <= 0) continue;
      if (r.amount === 0 && /zero outstanding balance/i.test(r.source || '')) continue;
      const [, month, provId, acc] = m;
      if (!DEFAULT_PROVIDERS[provId]) continue;
      byMonth[month] = byMonth[month] || {};
      byMonth[month][provId] = stripSensitive({
        ...r,
        account: acc || mergedProviders[provId].account || '',
        invoiceMonth: r.invoiceMonth || month
      });
    }

    for (const [month, localMonthBills] of Object.entries(byMonth)) {
      const mRef = doc(db, 'users', uid, 'months', month);
      const mSnap = await getDoc(mRef);
      const remoteBills = mSnap.exists() ? mSnap.data()?.bills || {} : {};
      const nextBills = { ...remoteBills };
      let changed = false;

      for (const [provId, rec] of Object.entries(localMonthBills)) {
        if (!nextBills[provId]) {
          const shareRate = Number(mergedProviders[provId]?.share || 0) / 100;
          const entry = {
            ...rec,
            shareRate,
            shareAmount: Math.round(rec.amount * shareRate * 100) / 100,
            settled: Boolean(rec.settled),
            source: rec.source || 'Migrated from device'
          };
          entry.fingerprint = buildFingerprint(provId, entry);
          nextBills[provId] = entry;
          changed = true;
        }
      }

      if (changed) {
        const normalized = normalizeMonthBills(month, nextBills);
        const totals = computeTotals(month, normalized);
        await setDoc(
          mRef,
          {
            month,
            bills: stripSensitive(normalized),
            totals,
            updatedAt: serverTimestamp()
          },
          { merge: true }
        );
      }
    }
  }

  // Safely clear legacy localStorage once Firestore writes succeeded
  if (localAccounts !== null || localRecords !== null) {
    localStorage.removeItem('hb.accounts');
    localStorage.removeItem('hb.records');
    localStorage.setItem(`hb.migrated.${uid}`, new Date().toISOString());
    if (localRecords && Object.keys(localRecords).length > 0) {
      $('notice').textContent = 'Existing saved bills safely migrated to Cloud Firestore.';
    }
  }
}

function attachFirestoreListeners(uid) {
  for (const unsub of state.unsubs) unsub();
  state.unsubs = [];

  const cfgUnsub = onSnapshot(
    doc(db, 'users', uid, 'settings', 'config'),
    (snap) => {
      if (snap.exists()) {
        const remote = snap.data()?.providers || {};
        for (const id of PROVIDER_ORDER) {
          state.providers[id] = stripSensitive({ ...DEFAULT_PROVIDERS[id], ...(remote[id] || {}), id });
        }
        renderAll();
      }
      setSyncStatus('Synced live');
    },
    (err) => setSyncStatus(`Sync error: ${err.code || err.message}`, true)
  );

  const monthsUnsub = onSnapshot(
    collection(db, 'users', uid, 'months'),
    (snap) => {
      const next = {};
      snap.forEach((d) => {
        next[d.id] = d.data();
      });
      state.monthsByKey = next;
      renderAll();
      setSyncStatus('Synced live');
    },
    (err) => setSyncStatus(`Sync error: ${err.code || err.message}`, true)
  );

  const histUnsub = onSnapshot(
    query(collection(db, 'users', uid, 'history'), orderBy('recordedAt', 'desc'), limit(40)),
    (snap) => {
      const list = [];
      snap.forEach((d) => list.push({ id: d.id, ...d.data() }));
      state.history = list;
      renderHistory();
    },
    () => {}
  );

  state.unsubs.push(cfgUnsub, monthsUnsub, histUnsub);
}

$('signInBtn').onclick = async () => {
  $('authError').textContent = '';
  const btn = $('signInBtn');
  btn.disabled = true;
  btn.textContent = 'Signing in…';
  try {
    await signInWithPopup(auth, googleProvider);
  } catch (err) {
    if (err.code === 'auth/popup-blocked' || err.code === 'auth/operation-not-supported-in-this-environment') {
      await signInWithRedirect(auth, googleProvider).catch((e) => {
        $('authError').textContent = e.message;
      });
    } else {
      $('authError').textContent = err.message;
    }
  } finally {
    btn.disabled = false;
    btn.textContent = 'Continue with Google';
  }
};

$('signOutBtn').onclick = () => signOut(auth);

getRedirectResult(auth).catch((err) => {
  if (err?.message) $('authError').textContent = err.message;
});

onAuthStateChanged(auth, async (user) => {
  for (const unsub of state.unsubs) unsub();
  state.unsubs = [];
  state.user = user || null;

  if (!user) {
    state.providers = structuredClone(DEFAULT_PROVIDERS);
    state.monthsByKey = {};
    state.history = [];
    $('authView').hidden = false;
    $('appView').hidden = true;
    $('userBar').hidden = true;
    updateLocalMigrationHint();
    return;
  }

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

  setSyncStatus('Migrating & syncing…');
  try {
    await migrateLocalStorageToFirestore(user);
    attachFirestoreListeners(user.uid);
    renderAll();
  } catch (err) {
    setSyncStatus(`Sync error: ${err.message}`, true);
    $('notice').textContent = `Firestore sync failed: ${err.message}`;
  }
});

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('./sw.js').catch(() => {});
}
