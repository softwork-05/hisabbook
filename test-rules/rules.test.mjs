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

test('Owner initializes household, checks userInvites, repairs legacy Android household, and saves settings', async () => {
  const ownerCtx = testEnv.authenticatedContext('uid-owner', {
    email: 'hyjano040@gmail.com',
    email_verified: true
  });
  const ownerDb = ownerCtx.firestore();

  // 1. Unauthenticated access must fail
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(getDoc(doc(unauthDb, 'households', 'hh_uid-owner')));
  await assertFails(getDocs(collection(unauthDb, 'userInvites', 'hyjano040@gmail.com', 'pending')));

  // 2. Owner queries households & userInvites/pending (this is the exact init path in app.js)
  await assertSucceeds(
    setDoc(doc(ownerDb, 'users', 'uid-owner'), { email: 'hyjano040@gmail.com', emailLower: 'hyjano040@gmail.com' })
  );
  await assertSucceeds(getDocs(query(collection(ownerDb, 'households'), where('memberIds', 'array-contains', 'uid-owner'))));
  await assertSucceeds(getDocs(query(collection(ownerDb, 'households'), where('ownerUid', '==', 'uid-owner'))));
  await assertSucceeds(getDoc(doc(ownerDb, 'households', 'hh_uid-owner')));
  await assertSucceeds(getDocs(collection(ownerDb, 'userInvites', 'hyjano040@gmail.com', 'pending')));

  // 3. Owner reads/writes backup and creates household + settings + month + history
  await assertSucceeds(getDoc(doc(ownerDb, 'users', 'uid-owner', 'backups', 'pre_household_v1')));
  await assertSucceeds(
    setDoc(doc(ownerDb, 'users', 'uid-owner', 'backups', 'pre_household_v1'), { createdAt: '2026-12-09' })
  );
  await assertSucceeds(getDoc(doc(ownerDb, 'users', 'uid-owner', 'backups', 'pre_household_v1')));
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

  // 5. Legacy Android household (missing ownerUid) repaired safely by creator; blocked for stranger
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const adminDb = ctx.firestore();
    await setDoc(doc(adminDb, 'households', 'android_hh_1'), {
      name: 'Android Household',
      createdBy: 'uid-owner',
      memberIds: ['uid-owner']
    });
  });

  await assertSucceeds(
    updateDoc(doc(ownerDb, 'households', 'android_hh_1'), {
      ownerUid: 'uid-owner',
      'members.uid-owner': { uid: 'uid-owner', role: 'owner' }
    })
  );

  const strangerDb = testEnv.authenticatedContext('uid-stranger', {
    email: 'stranger@gmail.com',
    email_verified: true
  }).firestore();
  await assertFails(
    updateDoc(doc(strangerDb, 'households', 'android_hh_1'), { ownerUid: 'uid-stranger' })
  );
});

test('Cousin invitation acceptance, role isolation, reimbursement confirmation, and private expenses', async () => {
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

  // Cousin cannot escalate to role 'owner'
  await assertFails(
    updateDoc(doc(cousinDb, 'households', hid), {
      memberIds: arrayUnion('uid-cousin'),
      'members.uid-cousin': { uid: 'uid-cousin', role: 'owner' }
    })
  );

  // Cousin legitimately reads invite and joins as 'cousin'
  const cInv = await assertSucceeds(getDocs(collection(cousinDb, 'userInvites', 'cousin@gmail.com', 'pending')));
  assert.equal(cInv.size, 1);

  await assertSucceeds(
    updateDoc(doc(cousinDb, 'households', hid), {
      memberIds: arrayUnion('uid-cousin'),
      'members.uid-cousin': { uid: 'uid-cousin', email: 'cousin@gmail.com', role: 'cousin' }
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
