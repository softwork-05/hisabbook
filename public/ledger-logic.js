export const PROVIDER_ORDER = ['iesco', 'sngpl', 'nayatel', 'rwasa', 'security'];

export const DEFAULT_PROVIDERS = {
  iesco: {
    id: 'iesco',
    name: 'IESCO Electricity',
    account: '',
    ownerShare: 100,
    cousinShare: 0
  },
  sngpl: {
    id: 'sngpl',
    name: 'SNGPL Gas',
    account: '',
    ownerShare: 40,
    cousinShare: 60
  },
  nayatel: {
    id: 'nayatel',
    name: 'Nayatel Internet',
    account: '',
    ntlno: '',
    ownerShare: 50,
    cousinShare: 50
  },
  rwasa: {
    id: 'rwasa',
    name: 'RWASA Water',
    account: '',
    ownerShare: 50,
    cousinShare: 50
  },
  security: {
    id: 'security',
    name: 'Security Fund',
    account: 'monthly',
    fixed: 500,
    ownerShare: 50,
    cousinShare: 50
  }
};

export const FORBIDDEN_KEYS = new Set(['password', 'sessionToken', 'captcha', 'captchaDataUrl', 'portalSession']);

export function roundPkr(n) {
  return Math.round((Number(n || 0) + Number.EPSILON) * 100) / 100;
}

export function stripSensitive(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(stripSensitive);
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_KEYS.has(k)) continue;
    out[k] = v && typeof v === 'object' ? stripSensitive(v) : v;
  }
  return out;
}

export function resolveHouseholdRole(hh, uid, email = '') {
  if (!hh || !uid) return 'unknown';
  if (hh.viewerUid === uid && hh.role === 'father' && hh.status === 'active') {
    return 'father';
  }
  if (hh.ownerUid && hh.ownerUid === uid) return 'owner';

  const memberRole = String(hh.members?.[uid]?.role || hh.memberRoles?.[uid] || '').toLowerCase();
  const cleanEmail = String(email || '').trim().toLowerCase();
  if (!hh.ownerUid) {
    if (hh.ownerId === uid || hh.createdBy === uid || hh.createdByUid === uid || hh.adminUid === uid) {
      return 'owner';
    }
    if (cleanEmail && String(hh.ownerEmail || '').trim().toLowerCase() === cleanEmail) return 'owner';

    const hasExplicitLegacyOwner = Boolean(
      (typeof hh.ownerId === 'string' && hh.ownerId) ||
        (typeof hh.createdBy === 'string' && hh.createdBy) ||
        (typeof hh.createdByUid === 'string' && hh.createdByUid) ||
        (typeof hh.adminUid === 'string' && hh.adminUid) ||
        (typeof hh.ownerEmail === 'string' && hh.ownerEmail.trim())
    );
    if (hasExplicitLegacyOwner) return 'unknown';

    if (memberRole === 'owner' || memberRole === 'admin') return 'owner';
    if (
      Array.isArray(hh.memberIds) &&
      hh.memberIds.length === 1 &&
      hh.memberIds[0] === uid &&
      (!hh.members || typeof hh.members !== 'object' || Object.keys(hh.members).length <= 1)
    ) {
      return 'owner';
    }
    return 'unknown';
  }

  const isFinancialMember = Array.isArray(hh.memberIds) && hh.memberIds.includes(uid);
  const isViewer = Array.isArray(hh.viewerIds) && hh.viewerIds.includes(uid);

  if (!isFinancialMember && (isViewer || memberRole === 'father')) {
    return 'father';
  }
  if (memberRole === 'cousin' || isFinancialMember) {
    return 'cousin';
  }
  return 'unknown';
}

export function maskAccount(account) {
  const s = String(account || '').trim();
  if (!s) return '';
  if (s.toLowerCase() === 'monthly') return 'Fixed monthly';
  if (s.length <= 4) return '••••';
  return '••••' + s.slice(-4);
}

export function validateSharePair(ownerShare, cousinShare) {
  const o = Number(ownerShare);
  const c = Number(cousinShare);
  if (!Number.isFinite(o) || !Number.isFinite(c) || o < 0 || o > 100 || c < 0 || c > 100) {
    return { ok: false, message: 'Share percentages must be between 0 and 100' };
  }
  if (Math.abs(o + c - 100) > 0.01) {
    return { ok: false, message: `Shares must add up to 100% (currently ${roundPkr(o + c)}%)` };
  }
  const cleanOwner = roundPkr(o);
  return { ok: true, ownerShare: cleanOwner, cousinShare: roundPkr(100 - cleanOwner) };
}

export function getOrderedProviders(providersMap = {}) {
  return PROVIDER_ORDER.map((id) => {
    const def = DEFAULT_PROVIDERS[id];
    const saved = providersMap[id] || {};
    let ownerShare = Number.isFinite(saved.ownerShare)
      ? saved.ownerShare
      : Number.isFinite(saved.share)
        ? saved.share
        : def.ownerShare;
    let cousinShare = Number.isFinite(saved.cousinShare)
      ? saved.cousinShare
      : roundPkr(100 - ownerShare);
    if (!validateSharePair(ownerShare, cousinShare).ok) {
      ownerShare = def.ownerShare;
      cousinShare = def.cousinShare;
    }
    return {
      ...def,
      ...stripSensitive(saved),
      id,
      ownerShare,
      cousinShare
    };
  });
}

export function buildFingerprint(providerId, bill) {
  if (bill?.invoiceNo) return `inv:${providerId}:${String(bill.invoiceNo).trim()}`;
  const invMonth = bill?.invoiceMonth || '';
  const due = bill?.due || '';
  return `${providerId}:${invMonth}:${bill?.amount ?? ''}:${due}`;
}

export function findDuplicateMonth(providerId, bill, targetMonth, monthsByKey = {}) {
  if (!bill || !Number.isFinite(bill.amount) || bill.amount <= 0) return '';
  const fp = bill.fingerprint || buildFingerprint(providerId, bill);

  const monthKeys = Object.keys(monthsByKey).sort();
  for (const otherMonth of monthKeys) {
    if (otherMonth === targetMonth) continue;
    const otherBill = monthsByKey[otherMonth]?.bills?.[providerId];
    if (!otherBill || !Number.isFinite(otherBill.amount) || otherBill.amount <= 0) continue;
    if (otherBill.duplicateOf) continue;

    const otherFp = otherBill.fingerprint || buildFingerprint(providerId, otherBill);
    const sameInvoice =
      (bill.invoiceNo && otherBill.invoiceNo && String(bill.invoiceNo) === String(otherBill.invoiceNo)) ||
      (fp && otherFp && fp === otherFp);

    if (!sameInvoice) continue;
    if (otherMonth < targetMonth || (otherBill.fetchedAt && bill.fetchedAt && otherBill.fetchedAt < bill.fetchedAt)) {
      return otherMonth;
    }
  }
  return '';
}

export function normalizeMonthBills(month, rawBills = {}, providersMap = {}, monthsByKey = {}) {
  const bills = {};
  const providers = getOrderedProviders(providersMap);

  for (const p of providers) {
    const existing = rawBills[p.id];
    if (p.id === 'security') {
      const amount = Number.isFinite(existing?.amount) ? existing.amount : Number(p.fixed || 500);
      const ownerShare = p.ownerShare;
      const cousinShare = p.cousinShare;
      bills.security = {
        account: 'monthly',
        amount,
        ownerShare,
        cousinShare,
        ownerShareAmount: roundPkr((amount * ownerShare) / 100),
        cousinShareAmount: roundPkr((amount * cousinShare) / 100),
        invoiceMonth: existing?.invoiceMonth || month,
        due: existing?.due || '',
        providerPaymentStatus: existing?.providerPaymentStatus || 'Shared monthly contribution',
        source: existing?.source || 'Monthly Security Fund',
        duplicateOf: '',
        fingerprint: `security:${month}:${amount}`
      };
      continue;
    }

    if (!existing || !Number.isFinite(existing.amount) || existing.amount <= 0) continue;
    if (existing.amount === 0 && /zero outstanding balance/i.test(existing.source || '')) continue;

    const ownerShare = Number.isFinite(existing.ownerShare) && Number.isFinite(existing.cousinShare) &&
      validateSharePair(existing.ownerShare, existing.cousinShare).ok
      ? existing.ownerShare
      : p.ownerShare;
    const cousinShare = roundPkr(100 - ownerShare);

    const item = {
      ...stripSensitive(existing),
      account: existing.account || p.account || '',
      amount: existing.amount,
      ownerShare,
      cousinShare,
      ownerShareAmount: roundPkr((existing.amount * ownerShare) / 100),
      cousinShareAmount: roundPkr((existing.amount * cousinShare) / 100),
      invoiceMonth: existing.invoiceMonth || month,
      due: existing.due || '',
      providerPaymentStatus: existing.providerPaymentStatus ?? existing.paymentStatus ?? '',
      source: existing.source || 'Verified provider response'
    };
    item.fingerprint = existing.fingerprint || buildFingerprint(p.id, item);
    item.duplicateOf = findDuplicateMonth(p.id, item, month, monthsByKey);
    bills[p.id] = item;
  }

  return bills;
}

export function computeHouseholdMonthSummary(month, bills = {}, reimbursements = [], providersMap = {}) {
  const providers = getOrderedProviders(providersMap);
  const monthPayments = reimbursements.filter((r) => r && r.month === month && r.status !== 'rejected' && r.status !== 'cancelled');

  let grossSharedExpenses = 0;
  let ownerShareTotal = 0;
  let cousinShareTotal = 0;
  let pendingBillCount = 0;
  let recordedBillCount = 0;
  let duplicateCount = 0;

  const billStatus = {};

  for (const p of providers) {
    const b = bills[p.id];
    if (!b || !Number.isFinite(b.amount) || b.amount <= 0) {
      pendingBillCount++;
      continue;
    }
    recordedBillCount++;

    if (b.duplicateOf) {
      duplicateCount++;
      billStatus[p.id] = {
        confirmedPaid: 0,
        pendingConfirmation: 0,
        remainingShare: 0,
        status: 'duplicate'
      };
      continue;
    }

    grossSharedExpenses += b.amount;
    ownerShareTotal += b.ownerShareAmount;
    cousinShareTotal += b.cousinShareAmount;

    const targeted = monthPayments.filter((pay) => pay.billId === p.id);
    const confirmedForBill = targeted
      .filter((pay) => pay.status === 'confirmed')
      .reduce((sum, pay) => sum + Number(pay.amount || 0), 0);
    const pendingForBill = targeted
      .filter((pay) => pay.status === 'pending_confirmation')
      .reduce((sum, pay) => sum + Number(pay.amount || 0), 0);
    const remainingForBill = Math.max(0, roundPkr(b.ownerShareAmount - confirmedForBill));

    billStatus[p.id] = {
      confirmedPaid: roundPkr(confirmedForBill),
      pendingConfirmation: roundPkr(pendingForBill),
      remainingShare: remainingForBill,
      status:
        b.ownerShareAmount === 0
          ? 'no_owner_share'
          : remainingForBill <= 0.01
            ? 'settled'
            : pendingForBill > 0
              ? 'pending_confirmation'
              : confirmedForBill > 0
                ? 'partial'
                : 'unpaid'
    };
  }

  // Confirmed and pending totals include both per-bill payments and monthly lump-sum payments ('monthly_all')
  const confirmedPaidTotal = monthPayments
    .filter((pay) => pay.status === 'confirmed')
    .reduce((sum, pay) => sum + Number(pay.amount || 0), 0);
  const pendingConfirmationTotal = monthPayments
    .filter((pay) => pay.status === 'pending_confirmation')
    .reduce((sum, pay) => sum + Number(pay.amount || 0), 0);

  const ownerRounded = roundPkr(ownerShareTotal);
  const confirmedRounded = roundPkr(confirmedPaidTotal);
  const pendingRounded = roundPkr(pendingConfirmationTotal);
  const remainingOwedByOwner = Math.max(0, roundPkr(ownerRounded - confirmedRounded));

  // If lump-sum monthly payments covered all remaining balance, reflect settled on unpaid bills cleanly
  if (remainingOwedByOwner <= 0.01 && ownerRounded > 0) {
    for (const p of providers) {
      if (billStatus[p.id] && billStatus[p.id].status !== 'duplicate' && billStatus[p.id].status !== 'no_owner_share') {
        billStatus[p.id].status = 'settled';
        billStatus[p.id].remainingShare = 0;
      }
    }
  }

  return {
    month,
    grossSharedExpenses: roundPkr(grossSharedExpenses),
    ownerShareTotal: ownerRounded,
    cousinShareTotal: roundPkr(cousinShareTotal),
    confirmedPaidTotal: confirmedRounded,
    pendingConfirmationTotal: pendingRounded,
    remainingOwedByOwner,
    pendingBillCount,
    recordedBillCount,
    duplicateCount,
    complete: pendingBillCount === 0,
    billStatus
  };
}

export function validateNewReimbursement({
  billId,
  amount,
  month,
  maxRemaining,
  existingPayments = [],
  clientNonce = ''
}) {
  const num = roundPkr(amount);
  if (!Number.isFinite(num) || num <= 0) {
    return { ok: false, message: 'Enter a reimbursement amount greater than Rs. 0' };
  }
  if (clientNonce && existingPayments.some((p) => p.clientNonce && p.clientNonce === clientNonce)) {
    return { ok: false, message: 'Duplicate payment submission prevented' };
  }
  const pendingForMonth = existingPayments.filter(
    (p) => p.month === month && p.status === 'pending_confirmation'
  );
  const pendingTargetSum = pendingForMonth
    .filter((p) => (billId === 'monthly_all' ? true : p.billId === billId || p.billId === 'monthly_all'))
    .reduce((sum, p) => sum + Number(p.amount || 0), 0);

  const availableAfterPending = Math.max(0, roundPkr(maxRemaining - pendingTargetSum));
  if (num > availableAfterPending + 0.01) {
    return {
      ok: false,
      message:
        pendingTargetSum > 0
          ? `Rs. ${pendingTargetSum} is already awaiting confirmation (max remaining new payment: Rs. ${availableAfterPending})`
          : `Amount Rs. ${num} exceeds remaining payable balance (Rs. ${roundPkr(maxRemaining)})`
    };
  }
  return { ok: true, amount: num };
}

export function buildOwnerViewerSummary(month, rawBills = {}, providersMap = {}, monthsByKey = {}) {
  const providers = getOrderedProviders(providersMap);
  const bills = normalizeMonthBills(month, rawBills, providersMap, monthsByKey);
  // Always compute with empty reimbursements so payment/confirmation state never alters Father's view
  const summary = computeHouseholdMonthSummary(month, bills, [], providersMap);

  const items = {};
  const missingProviders = [];

  for (const p of providers) {
    const b = bills[p.id];
    const hasBill = Boolean(b && Number.isFinite(b.amount) && b.amount > 0);
    const isDuplicate = Boolean(hasBill && b.duplicateOf);
    const available = Boolean(hasBill && !isDuplicate);

    if (!hasBill) {
      missingProviders.push(p.id);
    }

    const rawInvMonth = hasBill ? String(b.invoiceMonth || month) : '';
    const cleanInvMonth = /^\d{4}-(0[1-9]|1[0-2])$/.test(rawInvMonth) ? rawInvMonth : hasBill ? month : '';
    const rawDupOf = isDuplicate ? String(b.duplicateOf) : '';
    const cleanDupOf = /^\d{4}-(0[1-9]|1[0-2])$/.test(rawDupOf) ? rawDupOf : '';
    const cleanDue = hasBill ? String(b.due || '').slice(0, 32) : '';

    items[p.id] = {
      id: p.id,
      name: p.name,
      available,
      isDuplicate,
      duplicateOf: cleanDupOf,
      ownerShare: hasBill ? b.ownerShare : p.ownerShare,
      ownerShareAmount: available ? roundPkr(b.ownerShareAmount) : null,
      invoiceMonth: cleanInvMonth,
      due: cleanDue
    };
  }

  return {
    month,
    ownerShareTotal: summary.ownerShareTotal,
    recordedBillCount: summary.recordedBillCount,
    pendingBillCount: summary.pendingBillCount,
    duplicateCount: summary.duplicateCount,
    complete: summary.complete,
    missingProviders,
    items
  };
}

