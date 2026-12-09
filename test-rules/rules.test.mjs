import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { initializeTestEnvironment, assertFails, assertSucceeds } from '@firebase/rules-unit-testing';
import {
  doc,
  collection,
  getDoc,
  getDocs,
  setDoc,
  updateDoc,
  deleteDoc,
  query,
  where,
  arrayUnion
} from 'firebase/firestore';

const rules = fs.readFileSync(new URL('../firestore.rules', import.meta.url), 'utf8');

let testEnv;

test.before(async () => {
  testEnv = await initializeTestEnvironment({
    projectId: 'hisab-book-33f62',
    firestore: { rules }
  });
});

test.after(async () => {
  if (testEnv) await testEnv.cleanup();
});

test.beforeEach(async () => {
  await testEnv.clearFirestore();
});

function validSummaryPayload(overrides = {}) {
  return {
    month: '2026-12',
    ownerShareTotal: 3871,
    recordedBillCount: 2,
    pendingBillCount: 3,
    duplicateCount: 0,
    complete: false,
    missingProviders: ['sngpl', 'nayatel', 'rwasa'],
    items: {
      iesco: {
        id: 'iesco',
        name: 'IESCO Electricity',
        available: true,
        isDuplicate: false,
        duplicateOf: '',
        ownerShare: 100,
        ownerShareAmount: 3621,
        invoiceMonth: '2026-11',
        due: '2026-12-04'
      },
      sngpl: {
        id: 'sngpl',
        name: 'SNGPL Gas',
        available: false,
        isDuplicate: false,
        duplicateOf: '',
        ownerShare: 40,
        ownerShareAmount: null,
        invoiceMonth: '',
        due: ''
      },
      security: {
        id: 'security',
        name: 'Security Fund',
        available: true,
        isDuplicate: false,
        duplicateOf: '',
        ownerShare: 50,
        ownerShareAmount: 250,
        invoiceMonth: '2026-12',
        due: ''
      }
    },
    ...overrides
  };
}

test('Owner initializes household, checks userInvites, repairs legacy Android household, and blocks unauthorized legacy claims & fake legacy invites', async () => {
  const ownerCtx = testEnv.authenticatedContext('uid-owner', {
    email: 'hyjano040@gmail.com',
    email_verified: true
  });
  const strangerCtx = testEnv.authenticatedContext('uid-stranger', {
    email: 'stranger@gmail.com',
    email_verified: true
  });
  const ownerDb = ownerCtx.firestore();
  const strangerDb = strangerCtx.firestore();

  // 1. Unauthenticated access must fail
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(getDoc(doc(unauthDb, 'households', 'hh_uid-owner')));
  await assertFails(getDocs(collection(unauthDb, 'userInvites', 'hyjano040@gmail.com', 'pending')));

  // 2. Owner queries households & userInvites/pending
  await assertSucceeds(
    setDoc(doc(ownerDb, 'users', 'uid-owner'), { email: 'hyjano040@gmail.com', emailLower: 'hyjano040@gmail.com' })
  );
  await assertSucceeds(getDocs(query(collection(ownerDb, 'households'), where('memberIds', 'array-contains', 'uid-owner'))));
  await assertSucceeds(getDocs(query(collection(ownerDb, 'households'), where('ownerUid', '==', 'uid-owner'))));
  await assertSucceeds(getDoc(doc(ownerDb, 'households', 'hh_uid-owner')));
  await assertSucceeds(getDocs(collection(ownerDb, 'userInvites', 'hyjano040@gmail.com', 'pending')));

  // 3. Owner creates household + settings + month + history
  await assertSucceeds(
    setDoc(doc(ownerDb, 'households', 'hh_uid-owner'), {
      name: 'Shared Household',
      ownerUid: 'uid-owner',
      memberIds: ['uid-owner'],
      members: { 'uid-owner': { uid: 'uid-owner', email: 'hyjano040@gmail.com', role: 'owner' } }
    })
  );
  await assertSucceeds(
    setDoc(doc(ownerDb, 'households', 'hh_uid-owner', 'settings', 'config'), {
      providers: {
        iesco: { account: '11111111111111', ownerShare: 100, cousinShare: 0 },
        sngpl: { account: '10000000001', ownerShare: 40, cousinShare: 60 }
      }
    })
  );
  await assertSucceeds(
    setDoc(doc(ownerDb, 'households', 'hh_uid-owner', 'months', '2026-12'), {
      month: '2026-12',
      bills: { iesco: { amount: 3621, ownerShare: 100, cousinShare: 0 } }
    })
  );
  await assertSucceeds(getDocs(collection(ownerDb, 'households', 'hh_uid-owner', 'history')));

  // 4. Forbidden secret keys & invalid share sums (!= 100) must fail
  await assertFails(
    setDoc(doc(ownerDb, 'households', 'hh_uid-owner', 'settings', 'config'), {
      providers: { nayatel: { account: 'u1', password: 'secret', ownerShare: 50, cousinShare: 50 } }
    })
  );
  await assertFails(
    setDoc(doc(ownerDb, 'households', 'hh_uid-owner', 'settings', 'config'), {
      providers: { sngpl: { account: '10000000001', ownerShare: 40, cousinShare: 40 } }
    })
  );

  // 5. Legacy Android household hardening:
  // Even if stranger is listed alone in memberIds, explicit createdBy='uid-owner' blocks stranger from claiming ownership
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const adminDb = ctx.firestore();
    await setDoc(doc(adminDb, 'households', 'android_hh_conflict'), {
      name: 'Android Conflict Household',
      createdBy: 'uid-owner',
      memberIds: ['uid-stranger'],
      members: { 'uid-stranger': { uid: 'uid-stranger', role: 'cousin' } }
    });
    await setDoc(doc(adminDb, 'households', 'android_hh_1'), {
      name: 'Android Household',
      createdBy: 'uid-owner',
      memberIds: ['uid-owner', 'uid-cousin'],
      members: { 'uid-cousin': { uid: 'uid-cousin', role: 'cousin' } }
    });
  });

  await assertFails(
    updateDoc(doc(strangerDb, 'households', 'android_hh_conflict'), {
      ownerUid: 'uid-stranger',
      'members.uid-stranger': { uid: 'uid-stranger', role: 'owner' }
    })
  );

  // Legacy creator CANNOT overwrite existing cousin member entry or add third-party uid during repair
  await assertFails(
    updateDoc(doc(ownerDb, 'households', 'android_hh_1'), {
      ownerUid: 'uid-owner',
      'members.uid-owner': { uid: 'uid-owner', role: 'owner' },
      'members.uid-cousin': { uid: 'uid-cousin', role: 'owner' }
    })
  );
  await assertFails(
    updateDoc(doc(ownerDb, 'households', 'android_hh_1'), {
      ownerUid: 'uid-owner',
      memberIds: arrayUnion('uid-stranger'),
      'members.uid-owner': { uid: 'uid-owner', role: 'owner' }
    })
  );

  // Legitimate legacy creator CAN claim ownerUid while preserving existing members
  await assertSucceeds(
    updateDoc(doc(ownerDb, 'households', 'android_hh_1'), {
      ownerUid: 'uid-owner',
      'members.uid-owner': { uid: 'uid-owner', role: 'owner' }
    })
  );

  // Stranger CANNOT forge a legacy /householdInvites document targeting Owner's household
  await assertFails(
    setDoc(doc(strangerDb, 'householdInvites', 'fake_inv_1'), {
      householdId: 'hh_uid-owner',
      ownerUid: 'uid-stranger',
      inviteeEmail: 'cousin@gmail.com',
      role: 'cousin',
      status: 'pending'
    })
  );
  await assertSucceeds(
    setDoc(doc(ownerDb, 'householdInvites', 'legit_inv_1'), {
      householdId: 'hh_uid-owner',
      ownerUid: 'uid-owner',
      inviteeEmail: 'cousin@gmail.com',
      role: 'cousin',
      status: 'pending'
    })
  );
});

test('Cousin invitation acceptance prevents member tampering, role escalation, and enforces confirmation & privacy', async () => {
  const ownerCtx = testEnv.authenticatedContext('uid-owner', {
    email: 'hyjano040@gmail.com',
    email_verified: true
  });
  const cousinCtx = testEnv.authenticatedContext('uid-cousin', {
    email: 'cousin@gmail.com',
    email_verified: true
  });
  const strangerCtx = testEnv.authenticatedContext('uid-stranger', {
    email: 'stranger@gmail.com',
    email_verified: true
  });

  const ownerDb = ownerCtx.firestore();
  const cousinDb = cousinCtx.firestore();
  const strangerDb = strangerCtx.firestore();
  const hid = 'hh_uid-owner';

  await assertSucceeds(
    setDoc(doc(ownerDb, 'households', hid), {
      name: 'Shared Household',
      ownerUid: 'uid-owner',
      memberIds: ['uid-owner'],
      members: { 'uid-owner': { uid: 'uid-owner', email: 'hyjano040@gmail.com', role: 'owner' } }
    })
  );

  const invite = {
    householdId: hid,
    householdName: 'Shared Household',
    ownerUid: 'uid-owner',
    ownerEmail: 'hyjano040@gmail.com',
    inviteeEmail: 'cousin@gmail.com',
    role: 'cousin',
    status: 'pending'
  };
  await assertSucceeds(setDoc(doc(ownerDb, 'households', hid, 'invitations', 'cousin@gmail.com'), invite));
  await assertSucceeds(setDoc(doc(ownerDb, 'userInvites', 'cousin@gmail.com', 'pending', hid), invite));

  // Stranger cannot read cousin's pending invite or join household
  await assertFails(getDocs(collection(strangerDb, 'userInvites', 'cousin@gmail.com', 'pending')));
  await assertFails(
    updateDoc(doc(strangerDb, 'households', hid), {
      memberIds: arrayUnion('uid-stranger'),
      'members.uid-stranger': { uid: 'uid-stranger', role: 'cousin' }
    })
  );

  // Cousin CANNOT modify Owner's existing membership entry when joining
  await assertFails(
    updateDoc(doc(cousinDb, 'households', hid), {
      memberIds: arrayUnion('uid-cousin'),
      'members.uid-cousin': { uid: 'uid-cousin', email: 'cousin@gmail.com', role: 'cousin' },
      'members.uid-owner': { uid: 'uid-owner', email: 'hacked@evil.com', role: 'cousin' }
    })
  );

  // Cousin CANNOT add extra third-party UIDs to memberIds/members when joining
  await assertFails(
    updateDoc(doc(cousinDb, 'households', hid), {
      memberIds: ['uid-owner', 'uid-cousin', 'uid-stranger'],
      'members.uid-cousin': { uid: 'uid-cousin', email: 'cousin@gmail.com', role: 'cousin' }
    })
  );

  // Cousin CANNOT escalate to role 'owner'
  await assertFails(
    updateDoc(doc(cousinDb, 'households', hid), {
      memberIds: arrayUnion('uid-cousin'),
      'members.uid-cousin': { uid: 'uid-cousin', role: 'owner' }
    })
  );

  // Cousin legitimately reads invite and joins as 'cousin' without touching owner metadata
  const cInv = await assertSucceeds(getDocs(collection(cousinDb, 'userInvites', 'cousin@gmail.com', 'pending')));
  assert.equal(cInv.size, 1);

  await assertSucceeds(
    updateDoc(doc(cousinDb, 'households', hid), {
      memberIds: arrayUnion('uid-cousin'),
      'members.uid-cousin': { uid: 'uid-cousin', email: 'cousin@gmail.com', role: 'cousin' }
    })
  );

  // Invitee cannot inject unexpected fields into invitation doc on acceptance
  await assertFails(
    updateDoc(doc(cousinDb, 'households', hid, 'invitations', 'cousin@gmail.com'), {
      status: 'accepted',
      acceptedUid: 'uid-cousin',
      extraEvilField: true
    })
  );
  await assertSucceeds(
    updateDoc(doc(cousinDb, 'households', hid, 'invitations', 'cousin@gmail.com'), {
      status: 'accepted',
      acceptedUid: 'uid-cousin'
    })
  );
  await assertSucceeds(deleteDoc(doc(cousinDb, 'userInvites', 'cousin@gmail.com', 'pending', hid)));

  // Cousin can read settings/config & write months, but CANNOT modify settings/config
  await assertSucceeds(
    setDoc(doc(ownerDb, 'households', hid, 'settings', 'config'), {
      providers: { iesco: { account: '1111', ownerShare: 100, cousinShare: 0 } }
    })
  );
  await assertSucceeds(getDoc(doc(cousinDb, 'households', hid, 'settings', 'config')));
  await assertFails(
    setDoc(doc(cousinDb, 'households', hid, 'settings', 'config'), {
      providers: { iesco: { account: '1111', ownerShare: 0, cousinShare: 100 } }
    })
  );

  // Owner submits reimbursement; cannot self-confirm; Cousin confirms
  await assertSucceeds(
    setDoc(doc(ownerDb, 'households', hid, 'reimbursements', 'pay1'), {
      month: '2026-12',
      billId: 'iesco',
      amount: 3621,
      paidByUid: 'uid-owner',
      status: 'pending_confirmation'
    })
  );
  await assertFails(
    updateDoc(doc(ownerDb, 'households', hid, 'reimbursements', 'pay1'), {
      status: 'confirmed',
      confirmedByUid: 'uid-owner'
    })
  );
  await assertSucceeds(
    updateDoc(doc(cousinDb, 'households', hid, 'reimbursements', 'pay1'), {
      status: 'confirmed',
      confirmedByUid: 'uid-cousin'
    })
  );

  // Cousin personal expenses stay strictly private from Owner
  await assertSucceeds(
    setDoc(doc(cousinDb, 'users', 'uid-cousin', 'personalExpenses', 'exp1'), {
      title: 'Separate Electricity',
      amount: 4500,
      month: '2026-12'
    })
  );
  await assertFails(getDoc(doc(ownerDb, 'users', 'uid-cousin', 'personalExpenses', 'exp1')));
});

test('Father (Viewer) is isolated from main household doc, uses viewerAccess, enforces strict viewerSummaries hasOnly() allowlist, and revokes cleanly', async () => {
  const ownerCtx = testEnv.authenticatedContext('uid-owner', {
    email: 'hyjano040@gmail.com',
    email_verified: true
  });
  const fatherCtx = testEnv.authenticatedContext('uid-father', {
    email: 'father@gmail.com',
    email_verified: true
  });
  const otherViewerCtx = testEnv.authenticatedContext('uid-viewer2', {
    email: 'viewer2@gmail.com',
    email_verified: true
  });
  const strangerCtx = testEnv.authenticatedContext('uid-stranger', {
    email: 'stranger@gmail.com',
    email_verified: true
  });

  const ownerDb = ownerCtx.firestore();
  const fatherDb = fatherCtx.firestore();
  const otherViewerDb = otherViewerCtx.firestore();
  const strangerDb = strangerCtx.firestore();
  const hid = 'hh_uid-owner';

  await assertSucceeds(
    setDoc(doc(ownerDb, 'households', hid), {
      name: 'Shared Household',
      ownerUid: 'uid-owner',
      memberIds: ['uid-owner'],
      members: { 'uid-owner': { uid: 'uid-owner', email: 'hyjano040@gmail.com', role: 'owner' } }
    })
  );
  await assertSucceeds(
    setDoc(doc(ownerDb, 'households', hid, 'settings', 'config'), {
      providers: { iesco: { account: '11111111111111', ownerShare: 100, cousinShare: 0 } }
    })
  );
  await assertSucceeds(
    setDoc(doc(ownerDb, 'households', hid, 'months', '2026-12'), {
      month: '2026-12',
      bills: { iesco: { account: '11111111111111', amount: 3621, ownerShare: 100, cousinShare: 0 } }
    })
  );
  await assertSucceeds(
    setDoc(doc(ownerDb, 'households', hid, 'reimbursements', 'pay1'), {
      month: '2026-12',
      billId: 'iesco',
      amount: 3621,
      paidByUid: 'uid-owner',
      status: 'pending_confirmation'
    })
  );
  await assertSucceeds(
    setDoc(doc(ownerDb, 'users', 'uid-owner', 'personalExpenses', 'p1'), {
      title: 'Private Expense',
      amount: 1200,
      month: '2026-12'
    })
  );

  // Strict allowlist validation on viewerSummaries/{monthId}
  // 1) Unexpected top-level field rejected
  await assertFails(
    setDoc(doc(ownerDb, 'households', hid, 'viewerSummaries', '2026-12'), validSummaryPayload({ unexpectedField: 'x' }))
  );
  // 2) Payment / financial fields rejected
  await assertFails(
    setDoc(doc(ownerDb, 'households', hid, 'viewerSummaries', '2026-12'), validSummaryPayload({ confirmedPaidTotal: 1000 }))
  );
  // 3) Unexpected nested provider key rejected
  const badProviderItems = validSummaryPayload();
  badProviderItems.items.unknown = {
    id: 'unknown',
    name: 'Unknown',
    available: true,
    isDuplicate: false,
    duplicateOf: '',
    ownerShare: 100,
    ownerShareAmount: 10,
    invoiceMonth: '2026-12',
    due: ''
  };
  await assertFails(setDoc(doc(ownerDb, 'households', hid, 'viewerSummaries', '2026-12'), badProviderItems));
  // 4) Unexpected / sensitive field inside nested utility item rejected
  const badNestedField = validSummaryPayload();
  badNestedField.items.iesco.account = '11111111111111';
  await assertFails(setDoc(doc(ownerDb, 'households', hid, 'viewerSummaries', '2026-12'), badNestedField));
  const badExtraNested = validSummaryPayload();
  badExtraNested.items.iesco.cousinShareAmount = 0;
  await assertFails(setDoc(doc(ownerDb, 'households', hid, 'viewerSummaries', '2026-12'), badExtraNested));
  // 5) Missing bill with 0 instead of null rejected; complete=true when pendingBillCount>0 rejected
  const zeroMissing = validSummaryPayload();
  zeroMissing.items.sngpl.ownerShareAmount = 0;
  await assertFails(setDoc(doc(ownerDb, 'households', hid, 'viewerSummaries', '2026-12'), zeroMissing));
  await assertFails(
    setDoc(doc(ownerDb, 'households', hid, 'viewerSummaries', '2026-12'), validSummaryPayload({ complete: true }))
  );
  // 6) Valid strict summary succeeds
  await assertSucceeds(setDoc(doc(ownerDb, 'households', hid, 'viewerSummaries', '2026-12'), validSummaryPayload()));

  // Stranger cannot forge a fake userInvite targeting owner's household
  await assertFails(
    setDoc(doc(strangerDb, 'userInvites', 'father@gmail.com', 'pending', hid), {
      householdId: hid,
      ownerUid: 'uid-stranger',
      inviteeEmail: 'father@gmail.com',
      role: 'father',
      status: 'pending'
    })
  );

  // Owner invites Father
  const fatherInvite = {
    householdId: hid,
    householdName: 'Shared Household',
    ownerUid: 'uid-owner',
    ownerEmail: 'hyjano040@gmail.com',
    inviteeEmail: 'father@gmail.com',
    role: 'father',
    status: 'pending'
  };
  await assertSucceeds(setDoc(doc(ownerDb, 'households', hid, 'invitations', 'father@gmail.com'), fatherInvite));
  await assertSucceeds(setDoc(doc(ownerDb, 'userInvites', 'father@gmail.com', 'pending', hid), fatherInvite));

  // Father cannot hijack a father invite to write to the main household doc or join as cousin
  await assertFails(
    updateDoc(doc(fatherDb, 'households', hid), {
      memberIds: arrayUnion('uid-father'),
      'members.uid-father': { uid: 'uid-father', email: 'father@gmail.com', role: 'cousin' }
    })
  );
  await assertFails(
    setDoc(doc(fatherDb, 'households', hid, 'viewerAccess', 'uid-father'), {
      householdId: hid,
      householdName: 'Shared Household',
      viewerUid: 'uid-father',
      role: 'cousin',
      status: 'active'
    })
  );
  await assertFails(
    setDoc(doc(fatherDb, 'households', hid, 'viewerAccess', 'uid-father'), {
      householdId: hid,
      householdName: 'Shared Household',
      viewerUid: 'uid-father',
      role: 'father',
      status: 'active',
      extraField: 'tamper'
    })
  );
  await assertFails(
    setDoc(doc(strangerDb, 'households', hid, 'viewerAccess', 'uid-stranger'), {
      householdId: hid,
      householdName: 'Shared Household',
      viewerUid: 'uid-stranger',
      role: 'father',
      status: 'active'
    })
  );

  // Father legitimately accepts father invite via isolated viewerAccess/{uid} document
  await assertSucceeds(
    setDoc(doc(fatherDb, 'households', hid, 'viewerAccess', 'uid-father'), {
      householdId: hid,
      householdName: 'Shared Household',
      viewerUid: 'uid-father',
      viewerEmail: 'father@gmail.com',
      role: 'father',
      status: 'active'
    })
  );
  await assertSucceeds(
    updateDoc(doc(fatherDb, 'households', hid, 'invitations', 'father@gmail.com'), {
      status: 'accepted',
      acceptedUid: 'uid-father'
    })
  );
  await assertSucceeds(deleteDoc(doc(fatherDb, 'userInvites', 'father@gmail.com', 'pending', hid)));

  // Father CAN read his own viewerAccess doc and restricted viewerSummaries
  await assertSucceeds(getDoc(doc(fatherDb, 'households', hid, 'viewerAccess', 'uid-father')));
  await assertSucceeds(getDoc(doc(fatherDb, 'households', hid, 'viewerSummaries', '2026-12')));
  await assertSucceeds(getDocs(collection(fatherDb, 'households', hid, 'viewerSummaries')));

  // Father CANNOT read the main household document (zero leakage of Owner/Cousin emails, memberIds, etc.)
  await assertFails(getDoc(doc(fatherDb, 'households', hid)));
  await assertFails(getDocs(query(collection(fatherDb, 'households'), where('ownerUid', '==', 'uid-owner'))));
  await assertFails(getDocs(collection(fatherDb, 'households', hid, 'viewerAccess')));
  await assertFails(getDoc(doc(otherViewerDb, 'households', hid, 'viewerAccess', 'uid-father')));

  // Father CANNOT read unrestricted collections, accounts, payment status/records, or private expenses
  await assertFails(getDoc(doc(fatherDb, 'households', hid, 'settings', 'config')));
  await assertFails(getDoc(doc(fatherDb, 'households', hid, 'months', '2026-12')));
  await assertFails(getDocs(collection(fatherDb, 'households', hid, 'reimbursements')));
  await assertFails(getDocs(collection(fatherDb, 'households', hid, 'history')));
  await assertFails(getDocs(collection(fatherDb, 'households', hid, 'utilityAccounts')));
  await assertFails(getDocs(collection(fatherDb, 'households', hid, 'members')));
  await assertFails(getDoc(doc(fatherDb, 'users', 'uid-owner', 'personalExpenses', 'p1')));

  // Father CANNOT write/modify any bill, summary, settings, payment, viewerAccess, or escalate role
  await assertFails(
    updateDoc(doc(fatherDb, 'households', hid, 'viewerAccess', 'uid-father'), { role: 'owner' })
  );
  await assertFails(
    setDoc(doc(fatherDb, 'households', hid, 'viewerSummaries', '2026-12'), validSummaryPayload({ ownerShareTotal: 0 }))
  );
  await assertFails(
    setDoc(doc(fatherDb, 'households', hid, 'months', '2026-12'), {
      month: '2026-12',
      bills: {}
    })
  );
  await assertFails(
    setDoc(doc(fatherDb, 'households', hid, 'reimbursements', 'p_fake'), {
      month: '2026-12',
      billId: 'iesco',
      amount: 100,
      paidByUid: 'uid-father',
      status: 'pending_confirmation'
    })
  );
  await assertFails(
    updateDoc(doc(fatherDb, 'households', hid), {
      memberIds: arrayUnion('uid-father')
    })
  );

  // Owner removes Father via viewerAccess delete -> access to viewerSummaries is immediately revoked
  await assertSucceeds(deleteDoc(doc(ownerDb, 'households', hid, 'viewerAccess', 'uid-father')));
  await assertFails(getDoc(doc(fatherDb, 'households', hid, 'viewerSummaries', '2026-12')));
  await assertFails(getDocs(collection(fatherDb, 'households', hid, 'viewerSummaries')));
});
