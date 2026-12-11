import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { WORKER_ORIGIN, resolveApiBase } from './public/firebase-config.js';
import {
  DEFAULT_PROVIDERS,
  maskAccount,
  validateSharePair,
  normalizeMonthBills,
  computeHouseholdMonthSummary,
  validateNewReimbursement,
  stripSensitive,
  resolveHouseholdRole,
  buildOwnerViewerSummary
} from './public/ledger-logic.js';
import worker, {
  createWorker,
  parseAmount,
  parseDateToISO,
  parseBillingMonth,
  redactStructure,
  parseIescoBillHtml,
  parseIescoBillText,
  parseSngplBillHtml,
  parseSngplBillText,
  parseSngplBillDetails,
  inspectSanitizedIescoHtml
} from './worker.js';

const { publicKey: TEST_PUB, privateKey: TEST_PRIV } = await crypto.subtle.generateKey(
  {
    name: 'RSASSA-PKCS1-v1_5',
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: 'SHA-256'
  },
  true,
  ['sign', 'verify']
);
const TEST_JWK = {
  ...(await crypto.subtle.exportKey('jwk', TEST_PUB)),
  kid: 'test-key-1',
  alg: 'RS256',
  use: 'sig'
};

function toB64Url(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function signTestJwt({
  aud = 'hisab-book-33f62',
  iss = 'https://securetoken.google.com/hisab-book-33f62',
  sub = 'user-uid-1',
  expOffsetSec = 3600,
  nowMs = Date.now()
} = {}) {
  const nowSec = Math.floor(nowMs / 1000);
  const header = toB64Url(JSON.stringify({ alg: 'RS256', kid: 'test-key-1', typ: 'JWT' }));
  const payload = toB64Url(
    JSON.stringify({
      aud,
      iss,
      sub,
      iat: nowSec - 10,
      auth_time: nowSec - 10,
      exp: nowSec + expOffsetSec,
      email: 'test@example.com'
    })
  );
  const sig = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    TEST_PRIV,
    new TextEncoder().encode(`${header}.${payload}`)
  );
  return `${header}.${payload}.${toB64Url(sig)}`;
}

const VALID_TOKEN = await signTestJwt();

function defaultHouseholdFirestoreDoc(uid = 'user-uid-1') {
  return {
    fields: {
      ownerUid: { stringValue: uid },
      memberIds: { arrayValue: { values: [{ stringValue: uid }] } },
      members: {
        mapValue: {
          fields: {
            [uid]: {
              mapValue: {
                fields: {
                  uid: { stringValue: uid },
                  role: { stringValue: 'owner' }
                }
              }
            }
          }
        }
      }
    }
  };
}

function withJwkMock(mockFetch, firestoreHandler = null) {
  return async (url, init) => {
    const sUrl = String(url);
    if (sUrl.includes('securetoken@system.gserviceaccount.com')) {
      return Response.json(
        { keys: [TEST_JWK] },
        { headers: { 'cache-control': 'public, max-age=3600' } }
      );
    }
    if (sUrl.includes('firestore.googleapis.com/v1/projects/')) {
      if (firestoreHandler) return firestoreHandler(sUrl, init);
      return Response.json(defaultHouseholdFirestoreDoc('user-uid-1'));
    }
    return mockFetch(url, init);
  };
}

function authedPost(bodyObj, token = VALID_TOKEN, extraHeaders = {}) {
  const payload =
    typeof bodyObj === 'string'
      ? bodyObj
      : JSON.stringify(
          'householdId' in bodyObj || Object.keys(bodyObj).length === 0
            ? bodyObj
            : { householdId: 'hh_user-uid-1', ...bodyObj }
        );
  return new Request('https://example.com/api/fetch', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
      ...extraHeaders
    },
    body: payload
  });
}

test('helpers parse utility amounts, dates, and billing months', () => {
  assert.equal(parseAmount('1,250.50'), 1250.5);
  assert.equal(parseAmount('Rs. 850/-'), 850);
  assert.equal(parseAmount(''), null);
  assert.deepEqual(redactStructure({ userid: 'secret123', payableamount: null }), {
    userid: 'string(9)',
    payableamount: 'null'
  });

  assert.equal(parseDateToISO('15-12-2026'), '2026-12-15');
  assert.equal(parseDateToISO('15/12/2026'), '2026-12-15');
  assert.equal(parseDateToISO('15-Dec-2026'), '2026-12-15');

  assert.equal(parseBillingMonth('2026-12'), '2026-12');
  assert.equal(parseBillingMonth('Dec-2026'), '2026-12');
  assert.equal(parseBillingMonth('NOV-DEC 2026'), '2026-12');
  assert.equal(parseBillingMonth('12/2026'), '2026-12');
  assert.equal(parseBillingMonth('15-Dec-2026'), '2026-12');
});

test('iesco and sngpl return needsCaptcha challenge when no captcha submitted', async () => {
  const wMock = createWorker({
    fetch: withJwkMock(async (url) => {
      if (url === 'https://bill.pitc.com.pk/iescobill') {
        return new Response(
          '<input name="__VIEWSTATE" value="vs1"><input name="__RequestVerificationToken" value="rv1"><img id="captchaImage" src="/CaptchaImageHandler.ashx?t=123">',
          { status: 200, headers: { 'set-cookie': 'ASP.NET_SessionId=sid1; path=/' } }
        );
      }
      if (url.includes('CaptchaImageHandler.ashx')) {
        return new Response(new Uint8Array([137, 80, 78, 71]), {
          status: 200,
          headers: { 'content-type': 'image/png' }
        });
      }
      if (url.includes('login.jsp?mdids=85')) {
        return new Response('<form action="viewbill"></form>', {
          status: 200,
          headers: { 'set-cookie': 'JSESSIONID=jsid1; path=/' }
        });
      }
      if (url.includes('captcha-image.jpg')) {
        return new Response(new Uint8Array([255, 216, 255]), {
          status: 200,
          headers: { 'content-type': 'image/jpeg' }
        });
      }
      throw new Error('Unexpected URL ' + url);
    })
  });

  for (const provider of ['iesco', 'sngpl']) {
    const res = await wMock.fetch(
      authedPost({ provider, account: '12345678901', month: '2026-12' }),
      {}
    );
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, false);
    assert.equal(body.needsCaptcha, true);
    assert.ok(body.sessionToken);
    assert.ok(body.captchaDataUrl.startsWith('data:image/'));
  }
});

test('iesco and sngpl bill HTML parsers handle columnar tables and exclude arrears', () => {
  const iescoColumnar = `
    <table>
      <tr><td>BILL MONTH</td><td>READING DATE</td><td>ISSUE DATE</td><td>DUE DATE</td></tr>
      <tr><td>DEC 26</td><td>02 DEC 26</td><td>04 DEC 26</td><td>22 DEC 26</td></tr>
    </table>
    <table>
      <tr><td>CURRENT BILL</td><td>8,450</td></tr>
      <tr><td>ARREARS</td><td>2,000</td></tr>
      <tr><td>PAYABLE WITHIN DUE DATE</td><td>10,450</td></tr>
    </table>
  `;
  assert.deepEqual(parseIescoBillHtml(iescoColumnar), {
    amount: 8450,
    due: '2026-12-22',
    billMonth: '2026-12'
  });

  const iescoNestedRowspan = `
    <table>
      <tr>
        <td colspan="2">
          <table>
            <tr><th>BILL MONTH</th><th>READING DATE</th><th>ISSUE DATE</th><th>DUE DATE</th></tr>
            <tr><td>DEC 26</td><td>02 DEC 26</td><td>04 DEC 26</td><td>22 DEC 26</td></tr>
          </table>
        </td>
      </tr>
      <tr>
        <td rowspan="2">BANK STAMP</td>
        <td>
          <table>
            <tr><td>PAYABLE WITHIN DUE DATE</td><td>PAYABLE AFTER DUE DATE</td></tr>
            <tr><td>6,300</td><td>6,800</td></tr>
          </table>
        </td>
      </tr>
      <tr><td>ARREARS</td><td>1,200</td></tr>
    </table>
  `;
  assert.deepEqual(parseIescoBillHtml(iescoNestedRowspan), {
    amount: 5100,
    due: '2026-12-22',
    billMonth: '2026-12'
  });

  const sngplColumnar = `
    <table>
      <tr><th>BILLING MONTH</th><th>DUE DATE</th></tr>
      <tr><td>Dec-2026</td><td>24-12-2026</td></tr>
    </table>
    <table>
      <tr><td>CURRENT GAS CHARGES</td><td>3,120</td></tr>
      <tr><td>ARREARS</td><td>500</td></tr>
      <tr><td>PAYABLE WITHIN DUE DATE</td><td>3,620</td></tr>
    </table>
  `;
  assert.deepEqual(parseSngplBillHtml(sngplColumnar), {
    amount: 3120,
    due: '2026-12-24',
    billMonth: '2026-12'
  });
});

test('iesco verify follows 302 redirect with cookies and parses redirected bill page', async () => {
  const wIesco = createWorker({
    fetch: withJwkMock(async (url, init) => {
      if (url === 'https://bill.pitc.com.pk/iescobill' && (!init?.method || init.method === 'GET')) {
        return new Response(
          '<input name="__VIEWSTATE" value="vs1"><input name="__RequestVerificationToken" value="rv1"><img id="captchaImage" src="/CaptchaImageHandler.ashx?t=1">',
          { status: 200, headers: { 'set-cookie': 'ASP.NET_SessionId=sid99; path=/' } }
        );
      }
      if (url.includes('CaptchaImageHandler.ashx')) {
        return new Response(new Uint8Array([137, 80, 78, 71]), {
          status: 200,
          headers: { 'content-type': 'image/png' }
        });
      }
      if (url === 'https://bill.pitc.com.pk/iescobill' && init?.method === 'POST') {
        return new Response('', {
          status: 302,
          headers: { location: '/iescobill/general?refno=11111111111111' }
        });
      }
      if (url === 'https://bill.pitc.com.pk/iescobill/general?refno=11111111111111') {
        assert.ok(init.headers.Cookie.includes('ASP.NET_SessionId=sid99'));
        return new Response(
          '<table><tr><td>BILL MONTH</td><td>DUE DATE</td></tr><tr><td>DEC 26</td><td>18 DEC 26</td></tr><tr><td>CURRENT BILL</td><td>4,200</td></tr></table>',
          { status: 200 }
        );
      }
      throw new Error('Unexpected URL ' + url);
    })
  });

  const initRes = await wIesco.fetch(
    authedPost({ provider: 'iesco', account: '11111111111111', month: '2026-12' }),
    {}
  );
  const initBody = await initRes.json();
  const verifyRes = await wIesco.fetch(
    authedPost({
      provider: 'iesco',
      account: '11111111111111',
      month: '2026-12',
      sessionToken: initBody.sessionToken,
      captcha: 'ABC123'
    }),
    {}
  );
  assert.equal(verifyRes.status, 200);
  const verifyBody = await verifyRes.json();
  assert.equal(verifyBody.ok, true);
  assert.equal(verifyBody.amount, 4200);
  assert.equal(verifyBody.due, '2026-12-18');
  assert.equal(verifyBody.month, '2026-12');
});

test('inspectSanitizedIescoHtml never exposes account holder names or tax table amounts', () => {
  const html = `
    <table>
      <tr><td>On account of income tax has been collected from:</td><td>SAMPLE HOLDER</td></tr>
      <tr><td>01-JUL-23</td><td>32,936</td></tr>
    </table>
    <script src="/js/bill-loader.js"></script>
    <script>fetch('/api/getBill?ref=11111111111111').then(r => r.json());</script>
  `;
  const diag = inspectSanitizedIescoHtml(html, 'https://bill.pitc.com.pk/iescobill/general');
  assert.ok(!diag.includes('SAMPLE HOLDER'));
  assert.ok(!diag.includes('32,936'));
  assert.ok(!diag.includes('11111111111111'));
  assert.ok(diag.includes('/js/bill-loader.js'));
  assert.ok(diag.includes('/api/getBill?ref=<REF>'));
});

test('parseIescoBillText extracts current bill excluding arrears from rendered innerText', () => {
  const renderedText = `
    ELECTRICITY CONSUMER BILL
    BILL MONTH\tDUE DATE
    DEC 26\t22 DEC 26
    BILL CHARGES BREAKDOWN (RS.)
    Current Bill\t4,850
    Arrears\t1,200
    Grand Total\t6,050
    PAYABLE WITHIN DUE DATE\t6,050
  `;
  assert.deepEqual(parseIescoBillText(renderedText), {
    amount: 4850,
    due: '2026-12-22',
    billMonth: '2026-12'
  });

  // Exact sanitized regression fixture observed on live /iescobill/general
  const liveObservedDomText = `
    Loading your bill
    ELECTRICITY CONSUMER BILL
    BILL CHARGES BREAKDOWN (RS.)
    Current Bill
    3154
    .
    موجودہ بل
    Arrears
    0
    بقایاجات
    Grand Total
    کل واجبات
    3621
    BILL MONTH
    مہینہ بل
    NOV 26
    DUE DATE
    مقررہ تاریخ
    04 DEC 26
    PAYABLE WITHIN DUE DATE
    واجب الادا مقررہ تاریخ تک
    3,621
    CERTIFICATE OF COLLECTION OF TAX
    01-JUL-23\t32,936
    TOTAL\t43,074
  `;
  assert.deepEqual(parseIescoBillText(liveObservedDomText), {
    amount: 3621,
    due: '2026-12-04',
    billMonth: '2026-11'
  });
});

test('sngpl incorrect captcha triggers retry challenge and merges citrix_ns_id cookie from image', async () => {
  let attempt = 0;
  let lastVerifyCookie = '';
  const wSngpl = createWorker({
    fetch: withJwkMock(async (url, init) => {
      if (url.includes('login.jsp?mdids=85')) {
        return new Response('<form></form>', {
          status: 200,
          headers: { 'set-cookie': 'JSESSIONID=js1; path=/' }
        });
      }
      if (url.includes('captcha-image.jpg')) {
        return new Response(new Uint8Array([255, 216, 255]), {
          status: 200,
          headers: {
            'content-type': 'image/jpeg',
            'set-cookie': 'citrix_ns_id=cns123; Path=/'
          }
        });
      }
      if (url.endsWith('/viewbill')) {
        lastVerifyCookie = init.headers.Cookie;
        attempt++;
        if (attempt === 1) return new Response('Invalid Captcha', { status: 200 });
        return new Response(
          '<div>BILLING MONTH: DEC 2026</div><div>DUE DATE: 24-Dec-2026</div><div>CURRENT BILL: 2,400</div>',
          { status: 200 }
        );
      }
      throw new Error('Unexpected URL ' + url);
    })
  });

  const initRes = await wSngpl.fetch(
    authedPost({ provider: 'sngpl', account: '12345678901', month: '2026-12' }),
    {}
  );
  const initBody = await initRes.json();
  assert.equal(initBody.needsCaptcha, true);

  const badRes = await wSngpl.fetch(
    authedPost({
      provider: 'sngpl',
      account: '12345678901',
      month: '2026-12',
      sessionToken: initBody.sessionToken,
      captcha: 'WRONG1'
    }),
    {}
  );
  const badBody = await badRes.json();
  assert.equal(badBody.needsCaptcha, true);
  assert.equal(badBody.retry, true);
  assert.ok(lastVerifyCookie.includes('citrix_ns_id=cns123'));

  const okRes = await wSngpl.fetch(
    authedPost({
      provider: 'sngpl',
      account: '12345678901',
      month: '2026-12',
      sessionToken: badBody.sessionToken,
      captcha: 'RIGHT1'
    }),
    {}
  );
  assert.equal(okRes.status, 200);
  const okBody = await okRes.json();
  assert.equal(okBody.ok, true);
  assert.equal(okBody.amount, 2400);
  assert.equal(okBody.due, '2026-12-24');
});

test('invalid provider, missing auth, wrong claims, and CORS restrictions enforced', async () => {
  const unauthed = await worker.fetch(
    new Request('https://example.com/api/fetch', { method: 'POST', body: '{}' }),
    {}
  );
  assert.equal(unauthed.status, 401);

  const getRes = await worker.fetch(new Request('https://example.com/api/fetch'), {});
  assert.equal(getRes.status, 405);

  const wAuth = createWorker({ fetch: withJwkMock(async () => new Response('')) });

  const invalidPayload = await wAuth.fetch(authedPost({}), {});
  assert.equal(invalidPayload.status, 400);

  const expiredJwt = await signTestJwt({ expOffsetSec: -60 });
  const expRes = await wAuth.fetch(authedPost({ provider: 'rwasa', account: 'A1', month: '2026-12' }, expiredJwt), {});
  assert.equal(expRes.status, 401);

  const wrongAudJwt = await signTestJwt({ aud: 'other-project' });
  const audRes = await wAuth.fetch(authedPost({ provider: 'rwasa', account: 'A1', month: '2026-12' }, wrongAudJwt), {});
  assert.equal(audRes.status, 401);

  const preflight = await wAuth.fetch(
    new Request('https://example.com/api/fetch', {
      method: 'OPTIONS',
      headers: { Origin: 'https://softwork-05.github.io' }
    }),
    {}
  );
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get('Access-Control-Allow-Origin'), 'https://softwork-05.github.io');

  const blockedCors = await wAuth.fetch(
    new Request('https://example.com/api/fetch', {
      method: 'POST',
      headers: { Origin: 'https://evil.example', Authorization: `Bearer ${VALID_TOKEN}` },
      body: '{}'
    }),
    {}
  );
  assert.equal(blockedCors.status, 403);
  assert.equal(blockedCors.headers.get('Access-Control-Allow-Origin'), null);

  const health = await wAuth.fetch(
    new Request('https://example.com/api/health', {
      headers: { Origin: 'https://softwork-05.github.io' }
    }),
    {}
  );
  assert.equal(health.status, 200);
  const hBody = await health.json();
  assert.equal(hBody.ok, true);
  assert.equal(hBody.projectId, 'hisab-book-33f62');
});

test('rwasa parser extracts currentAmount, billing month, and ISO due date', async () => {
  let calledUrl = '';
  const w = createWorker({
    fetch: withJwkMock(async (url) => {
      calledUrl = url;
      return Response.json({
        success: true,
        bill: {
          cCode: 'A123456789',
          sessionCode: 'Dec-2026',
          issueDate: '01-12-2026',
          dueDate: '20-Dec-2026',
          currentAmount: '1,686',
          totalBill: '3,186',
          arrears: '1,500'
        }
      });
    })
  });

  const res = await w.fetch(
    authedPost({ provider: 'rwasa', account: 'a123456789', month: '2026-12' }),
    {}
  );

  assert.equal(calledUrl, 'https://wasarwp.gop.pk/api/search_bill.php?consumer_no=A123456789');
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body, {
    ok: true,
    provider: 'rwasa',
    month: '2026-12',
    invoiceMonth: '2026-12',
    amount: 1686,
    due: '2026-12-20',
    source: 'WASA Rawalpindi (wasarwp.gop.pk)'
  });
});

test('rwasa rejects mismatched billing month and 404 not found', async () => {
  const wMismatch = createWorker({
    fetch: withJwkMock(async () =>
      Response.json({
        success: true,
        bill: { sessionCode: 'Nov-2026', dueDate: '2026-11-20', currentAmount: '900' }
      })
    )
  });
  const r1 = await wMismatch.fetch(
    authedPost({ provider: 'rwasa', account: 'A123456789', month: '2026-12' }),
    {}
  );
  assert.equal(r1.status, 409);

  const wNotFound = createWorker({
    fetch: withJwkMock(async () => Response.json({ success: false, message: 'Bill not found' }, { status: 404 }))
  });
  const r2 = await wNotFound.fetch(
    authedPost({ provider: 'rwasa', account: 'A000000000', month: '2026-12' }),
    {}
  );
  assert.equal(r2.status, 404);
});

test('allowLatest permits previous-month IESCO/SNGPL/Nayatel invoices on December dashboard while preserving invoiceMonth', async () => {
  const wCross = createWorker({
    now: () => new Date('2026-12-09T09:00:00Z'),
    fetch: withJwkMock(async (url, init) => {
      if (url === 'https://bill.pitc.com.pk/iescobill' && (!init?.method || init.method === 'GET')) {
        return new Response(
          '<input name="__VIEWSTATE" value="v1"><input name="__RequestVerificationToken" value="t1"><img id="captchaImage" src="/c.png">',
          { status: 200, headers: { 'set-cookie': 'ASP.NET_SessionId=sid; path=/' } }
        );
      }
      if (url.endsWith('/c.png')) {
        return new Response(new Uint8Array([137, 80, 78, 71]), { status: 200, headers: { 'content-type': 'image/png' } });
      }
      if (url === 'https://bill.pitc.com.pk/iescobill' && init?.method === 'POST') {
        return new Response(
          '<table><tr><td>BILL MONTH</td><td>DUE DATE</td></tr><tr><td>NOV 26</td><td>04 DEC 26</td></tr><tr><td>CURRENT BILL</td><td>3,621</td></tr></table>',
          { status: 200 }
        );
      }
      if (url.includes('login.jsp?mdids=85')) {
        return new Response('<form></form>', { status: 200, headers: { 'set-cookie': 'JSESSIONID=j1; path=/' } });
      }
      if (url.includes('captcha-image.jpg')) {
        return new Response(new Uint8Array([255, 216, 255]), { status: 200, headers: { 'content-type': 'image/jpeg' } });
      }
      if (url.endsWith('/viewbill')) {
        return new Response(
          '<div>BILLING MONTH: NOV 2026</div><div>DUE DATE: 10-Dec-2026</div><div>CURRENT BILL: 2,100</div>',
          { status: 200 }
        );
      }
      if (url.includes('search_bill.php')) {
        return Response.json({
          success: true,
          bill: { sessionCode: 'Dec-2026', dueDate: '16-Dec-2026', currentAmount: '1,686' }
        });
      }
      throw new Error('Unexpected URL ' + url);
    })
  });

  const tokenDec9 = await signTestJwt({ nowMs: Date.parse('2026-12-09T09:00:00Z') });
  const iescoInit = await (await wCross.fetch(authedPost({ provider: 'iesco', account: '11111111111111', month: '2026-12', allowLatest: true }, tokenDec9), {})).json();
  const iescoOk = await (await wCross.fetch(authedPost({ provider: 'iesco', account: '11111111111111', month: '2026-12', allowLatest: true, sessionToken: iescoInit.sessionToken, captcha: 'X1' }, tokenDec9), {})).json();
  assert.equal(iescoOk.ok, true);
  assert.equal(iescoOk.month, '2026-12');
  assert.equal(iescoOk.invoiceMonth, '2026-11');
  assert.equal(iescoOk.amount, 3621);

  const sngplInit = await (await wCross.fetch(authedPost({ provider: 'sngpl', account: '10000000001', month: '2026-12', allowLatest: true }, tokenDec9), {})).json();
  const sngplOk = await (await wCross.fetch(authedPost({ provider: 'sngpl', account: '10000000001', month: '2026-12', allowLatest: true, sessionToken: sngplInit.sessionToken, captcha: 'Y1' }, tokenDec9), {})).json();
  assert.equal(sngplOk.ok, true);
  assert.equal(sngplOk.month, '2026-12');
  assert.equal(sngplOk.invoiceMonth, '2026-11');
  assert.equal(sngplOk.amount, 2100);

  const rwasaOk = await (await wCross.fetch(authedPost({ provider: 'rwasa', account: 'A123', month: '2026-12', allowLatest: true }, tokenDec9), {})).json();
  assert.equal(rwasaOk.ok, true);
  assert.equal(rwasaOk.month, '2026-12');
  assert.equal(rwasaOk.invoiceMonth, '2026-12');
  assert.equal(rwasaOk.amount, 1686);
});

test('nayatel public lookup refuses zero/paid balance and outstanding balance without portal password', async () => {
  const tokenDec8 = await signTestJwt({ nowMs: Date.parse('2026-12-08T09:00:00Z') });
  const wPaid = createWorker({
    now: () => new Date('2026-12-08T09:00:00Z'),
    fetch: withJwkMock(async () =>
      Response.json({
        responsetype: 'success',
        data: { userid: 'u1', ntlno: '1', lastinvoiceno: 'INV-99', payableamount: 0 }
      })
    )
  });
  const rPaid = await wPaid.fetch(
    authedPost({ provider: 'nayatel', account: 'u1', ntlno: '1', month: '2026-12' }, tokenDec8),
    {}
  );
  assert.equal(rPaid.status, 422);
  const bPaid = await rPaid.json();
  assert.equal(bPaid.ok, false);
  assert.equal(bPaid.paymentStatus, 'Paid');

  const wOutstanding = createWorker({
    now: () => new Date('2026-12-08T09:00:00Z'),
    fetch: withJwkMock(async () =>
      Response.json({
        responsetype: 'success',
        data: { userid: 'u1', ntlno: '1', lastinvoiceno: 'INV-99', payableamount: '6,500' }
      })
    )
  });
  const rOut = await wOutstanding.fetch(
    authedPost({ provider: 'nayatel', account: 'u1', ntlno: '1', month: '2026-12' }, tokenDec8),
    {}
  );
  assert.equal(rOut.status, 422);
  assert.equal((await rOut.json()).ok, false);
});

test('nayatel portal billHistory retrieves original monthly invoice even when paid', async () => {
  const wPortal = createWorker({
    fetch: withJwkMock(async (url, init) => {
      if (url.endsWith('/login.php')) {
        assert.equal(init.body.get('username'), 'myuser');
        assert.equal(init.body.get('password'), 'secret-pass');
        return Response.json({
          responsetype: 'success',
          data: { Token: 'tok-123', Userid: 'myuser' }
        });
      }
      if (url.endsWith('/billHistory.php')) {
        assert.equal(init.body.get('fromdate'), '01-12-2026');
        assert.equal(init.body.get('todate'), '31-12-2026');
        return Response.json({
          responsetype: 'success',
          data: {
            detail: [
              {
                INVOICETYPE: 'Payment',
                INVOICENO: '',
                RECIEPTNO: 'RCPT-1',
                ISSUEDATE: '05-12-2026',
                INVOICEAMOUNT: '0',
                PAYMENT: '5,450'
              },
              {
                INVOICETYPE: 'Monthly',
                INVOICENO: 'INV-202612',
                RECIEPTNO: '',
                ISSUEDATE: '01-12-2026',
                INVOICEAMOUNT: '5,450',
                PAYMENT: '5,450'
              }
            ]
          }
        });
      }
      if (url.endsWith('/billingDetailsAPI.php')) {
        return Response.json({
          responsetype: 'success',
          data: {
            billing: {
              invoiceNo: 'INV-202612',
              dueDate: '15-12-2026',
              payment: { status: 'Paid' }
            }
          }
        });
      }
      throw new Error('Unexpected URL ' + url);
    })
  });

  const res = await wPortal.fetch(
    authedPost({
      provider: 'nayatel',
      account: 'myuser',
      password: 'secret-pass',
      month: '2026-12'
    }),
    {}
  );

  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body, {
    ok: true,
    provider: 'nayatel',
    month: '2026-12',
    invoiceMonth: '2026-12',
    amount: 5450,
    due: '2026-12-15',
    paymentStatus: 'Paid',
    invoiceNo: 'INV-202612',
    source: 'Nayatel Customer Portal (billHistory.php)'
  });
});

test('two-user household share split, confirmation gating, partial payments, and duplicate prevention', () => {
  assert.equal(validateSharePair(40, 60).ok, true);
  assert.equal(validateSharePair(40, 50).ok, false);
  assert.equal(validateSharePair(-5, 105).ok, false);
  assert.equal(maskAccount('11111111111111'), '••••1111');
  assert.equal(maskAccount('monthly'), 'Fixed monthly');

  assert.deepEqual(
    stripSensitive({ account: 'A1', password: 'pw', sessionToken: 'tok', captcha: 'AB', portalSession: {} }),
    { account: 'A1' }
  );

  // December cycle includes Nov IESCO, Nov SNGPL, Dec RWASA, and Rs. 500 Security Fund (250/250); Nayatel missing
  const decRawBills = {
    iesco: { account: '111', amount: 3621, invoiceMonth: '2026-11', due: '2026-12-04', paymentStatus: 'Paid' },
    sngpl: { account: '222', amount: 2000, invoiceMonth: '2026-11', due: '2026-12-10', paymentStatus: 'Unpaid' },
    rwasa: { account: '333', amount: 1686, invoiceMonth: '2026-12', due: '2026-12-16', paymentStatus: 'Unpaid' }
  };
  const decBills = normalizeMonthBills('2026-12', decRawBills, DEFAULT_PROVIDERS, {});
  assert.equal(decBills.iesco.ownerShareAmount, 3621);
  assert.equal(decBills.iesco.cousinShareAmount, 0);
  assert.equal(decBills.sngpl.ownerShareAmount, 800);
  assert.equal(decBills.sngpl.cousinShareAmount, 1200);
  assert.equal(decBills.rwasa.ownerShareAmount, 843);
  assert.equal(decBills.rwasa.cousinShareAmount, 843);
  assert.equal(decBills.security.ownerShareAmount, 250);
  assert.equal(decBills.security.cousinShareAmount, 250);
  assert.equal(decBills.nayatel, undefined); // missing bill never treated as 0

  // Pending reimbursement submitted by Owner MUST NOT decrease remainingOwedByOwner until confirmed by Cousin
  const payments = [
    {
      id: 'p1',
      month: '2026-12',
      billId: 'iesco',
      amount: 2000,
      paidByUid: 'owner-1',
      status: 'pending_confirmation',
      clientNonce: 'n1'
    }
  ];
  const beforeConfirm = computeHouseholdMonthSummary('2026-12', decBills, payments, DEFAULT_PROVIDERS);
  assert.equal(beforeConfirm.grossSharedExpenses, 7807);
  assert.equal(beforeConfirm.ownerShareTotal, 5514); // 3621 + 800 + 843 + 250
  assert.equal(beforeConfirm.cousinShareTotal, 2293); // 0 + 1200 + 843 + 250
  assert.equal(beforeConfirm.confirmedPaidTotal, 0);
  assert.equal(beforeConfirm.pendingConfirmationTotal, 2000);
  assert.equal(beforeConfirm.remainingOwedByOwner, 5514);
  assert.equal(beforeConfirm.pendingBillCount, 1);
  assert.equal(beforeConfirm.complete, false);

  // Duplicate / over-limit payment validation while partial pending
  assert.equal(
    validateNewReimbursement({
      billId: 'iesco',
      amount: 2000,
      month: '2026-12',
      maxRemaining: 3621,
      existingPayments: payments,
      clientNonce: 'n1'
    }).ok,
    false
  );
  assert.equal(
    validateNewReimbursement({
      billId: 'iesco',
      amount: 2000,
      month: '2026-12',
      maxRemaining: 3621,
      existingPayments: payments,
      clientNonce: 'n2'
    }).ok,
    false
  );
  assert.equal(
    validateNewReimbursement({
      billId: 'iesco',
      amount: 1621,
      month: '2026-12',
      maxRemaining: 3621,
      existingPayments: payments,
      clientNonce: 'n2'
    }).ok,
    true
  );

  // After Cousin confirms p1, remaining balance updates
  payments[0].status = 'confirmed';
  const afterConfirm = computeHouseholdMonthSummary('2026-12', decBills, payments, DEFAULT_PROVIDERS);
  assert.equal(afterConfirm.confirmedPaidTotal, 2000);
  assert.equal(afterConfirm.pendingConfirmationTotal, 0);
  assert.equal(afterConfirm.remainingOwedByOwner, 3514);
  assert.equal(afterConfirm.billStatus.iesco.status, 'partial');

  // Cross-month duplicate invoice guard: same 2026-11 IESCO invoice fetched under 2027-01 is flagged & excluded
  const monthsHistory = { '2026-12': { bills: decBills } };
  const janBills = normalizeMonthBills(
    '2027-01',
    { iesco: { account: '111', amount: 3621, invoiceMonth: '2026-11', due: '2026-12-04' } },
    DEFAULT_PROVIDERS,
    monthsHistory
  );
  assert.equal(janBills.iesco.duplicateOf, '2026-12');
  const janSummary = computeHouseholdMonthSummary('2027-01', janBills, [], DEFAULT_PROVIDERS);
  assert.equal(janSummary.duplicateCount, 1);
  assert.equal(janSummary.ownerShareTotal, 250); // Only Security Fund counts, not duplicate IESCO
});

test('Cloudflare Worker enforces server-side Owner/Cousin household authorization and blocks Father and non-members', async () => {
  let upstreamCalled = false;
  const fatherJwt = await signTestJwt({ sub: 'uid-father' });
  const cousinJwt = await signTestJwt({ sub: 'uid-cousin' });
  const strangerJwt = await signTestJwt({ sub: 'uid-stranger' });

  const wBlocked = createWorker({
    fetch: withJwkMock(
      async () => {
        upstreamCalled = true;
        return Response.json({ success: true, bill: { sessionCode: 'Dec-2026', currentAmount: '1000' } });
      },
      async () => new Response(JSON.stringify({ error: { status: 'PERMISSION_DENIED' } }), { status: 403 })
    )
  });

  // 1. Missing householdId rejected before reaching upstream
  const noHid = await wBlocked.fetch(
    authedPost({ householdId: '', provider: 'rwasa', account: 'A123', month: '2026-12' }),
    {}
  );
  assert.equal(noHid.status, 400);
  assert.equal(upstreamCalled, false);

  // 2. Father bypassing frontend -> Firestore denies household doc -> Worker rejects 403
  const fatherRes = await wBlocked.fetch(
    authedPost({ householdId: 'hh_uid-owner', provider: 'rwasa', account: 'A123', month: '2026-12' }, fatherJwt),
    {}
  );
  assert.equal(fatherRes.status, 403);
  assert.equal(upstreamCalled, false);

  // 3. Even if a doc somehow returned role='father' or non-member, Worker still blocks 403
  const wRoleMismatch = createWorker({
    fetch: withJwkMock(
      async () => {
        upstreamCalled = true;
        return Response.json({ success: true, bill: { sessionCode: 'Dec-2026', currentAmount: '1000' } });
      },
      async () =>
        Response.json({
          fields: {
            ownerUid: { stringValue: 'uid-owner' },
            memberIds: { arrayValue: { values: [{ stringValue: 'uid-owner' }, { stringValue: 'uid-cousin' }] } },
            viewerIds: { arrayValue: { values: [{ stringValue: 'uid-father' }] } },
            members: {
              mapValue: {
                fields: {
                  'uid-father': { mapValue: { fields: { role: { stringValue: 'father' } } } },
                  'uid-cousin': { mapValue: { fields: { role: { stringValue: 'cousin' } } } }
                }
              }
            }
          }
        })
    )
  });

  const fatherRoleRes = await wRoleMismatch.fetch(
    authedPost({ householdId: 'hh_uid-owner', provider: 'rwasa', account: 'A123', month: '2026-12' }, fatherJwt),
    {}
  );
  assert.equal(fatherRoleRes.status, 403);
  assert.equal(upstreamCalled, false);

  const strangerRes = await wRoleMismatch.fetch(
    authedPost({ householdId: 'hh_uid-owner', provider: 'rwasa', account: 'A123', month: '2026-12' }, strangerJwt),
    {}
  );
  assert.equal(strangerRes.status, 403);
  assert.equal(upstreamCalled, false);

  // 4. Verified Cousin IS authorized to fetch utility bills
  const cousinRes = await wRoleMismatch.fetch(
    authedPost({ householdId: 'hh_uid-owner', provider: 'rwasa', account: 'A123', month: '2026-12' }, cousinJwt),
    {}
  );
  assert.equal(cousinRes.status, 200);
  assert.equal(upstreamCalled, true);
});

test('firestore.rules enforces household membership, Father viewerAccess isolation, strict hasOnly allowlists, non-escalation, and 100% splits', () => {
  const rules = fs.readFileSync(new URL('./firestore.rules', import.meta.url), 'utf8');
  assert.ok(rules.includes('isHouseholdMemberData(householdDoc(householdId).data)'));
  assert.ok(rules.includes('uid in data.memberIds'));
  assert.ok(rules.includes('function isHouseholdViewer(householdId)'));
  assert.ok(rules.includes('function isValidFatherJoin(householdId, viewerUid)'));
  assert.ok(rules.includes('function onlySelfMemberMapChanged(expectedRole)'));
  assert.ok(rules.includes('match /viewerAccess/{viewerUid}'));
  assert.ok(rules.includes('match /viewerSummaries/{monthId}'));
  assert.ok(rules.includes('validViewerSummary(request.resource.data, monthId)'));
  assert.ok(rules.includes("keys.hasOnly(['month', 'ownerShareTotal'"));
  assert.ok(rules.includes("keys.hasOnly(['id', 'name', 'available'"));
  assert.ok(rules.includes('entry.ownerShare + entry.cousinShare == 100'));
  assert.ok(rules.includes('resource.data.paidByUid != request.auth.uid'));
  assert.ok(rules.includes("match /personalExpenses/{expenseId}"));
  assert.ok(rules.includes("!('password' in obj)"));
  assert.ok(rules.includes("!('sessionToken' in obj)"));
  assert.ok(rules.includes('hasExplicitLegacyOwner'));
  assert.ok(!/allow\s+read\s*,\s*create\s*:[^;]*request\.resource/.test(rules));
});

test('resolveHouseholdRole restores legacy owners, prevents conflicting sole-member claims, supports viewerAccess, and never defaults unknown role', () => {
  // Explicit ownerUid
  assert.equal(resolveHouseholdRole({ ownerUid: 'u-owner', memberIds: ['u-owner', 'u-cousin'] }, 'u-owner'), 'owner');
  assert.equal(
    resolveHouseholdRole(
      {
        ownerUid: 'u-owner',
        memberIds: ['u-owner', 'u-cousin'],
        members: { 'u-cousin': { role: 'cousin' } }
      },
      'u-cousin'
    ),
    'cousin'
  );
  // Isolated viewerAccess document resolves to 'father'
  assert.equal(
    resolveHouseholdRole(
      { householdId: 'hh_u-owner', viewerUid: 'u-father', role: 'father', status: 'active' },
      'u-father'
    ),
    'father'
  );
  // Revoked / missing viewerAccess loses access immediately
  assert.equal(
    resolveHouseholdRole(
      { ownerUid: 'u-owner', memberIds: ['u-owner', 'u-cousin'], viewerIds: [], members: {} },
      'u-father'
    ),
    'unknown'
  );
  // Legacy Android household missing ownerUid where creator/sole member is owner
  assert.equal(resolveHouseholdRole({ memberIds: ['u-owner'] }, 'u-owner'), 'owner');
  assert.equal(resolveHouseholdRole({ createdBy: 'u-owner', memberIds: ['u-owner', 'u-other'] }, 'u-owner'), 'owner');
  // Conflicting explicit createdBy blocks stranger from claiming ownership via sole memberIds
  assert.equal(resolveHouseholdRole({ createdBy: 'u-owner', memberIds: ['u-stranger'] }, 'u-stranger'), 'unknown');
  // Unknown/missing role in multi-member doc without ownerUid MUST NOT default to cousin
  assert.equal(resolveHouseholdRole({ memberIds: ['u1', 'u2'] }, 'u1'), 'unknown');
  assert.equal(resolveHouseholdRole(null, 'u1'), 'unknown');
});

test('buildOwnerViewerSummary computes Owner-only shares, partial missing totals, duplicates, and strips payment/account data', () => {
  const customProviders = {
    iesco: { ...DEFAULT_PROVIDERS.iesco, account: '14141414141414', ownerShare: 100, cousinShare: 0 },
    sngpl: { ...DEFAULT_PROVIDERS.sngpl, account: '10000000001', ownerShare: 40, cousinShare: 60 },
    nayatel: { ...DEFAULT_PROVIDERS.nayatel, account: 'secret@nayatel', ntlno: '9988', ownerShare: 50, cousinShare: 50 },
    rwasa: { ...DEFAULT_PROVIDERS.rwasa, account: 'A123456', ownerShare: 50, cousinShare: 50 },
    security: { ...DEFAULT_PROVIDERS.security, fixed: 500, ownerShare: 50, cousinShare: 50 }
  };

  // Partial month: IESCO (100%) + SNGPL (40%) + default Security Fund (50% of 500 = 250); Nayatel & RWASA pending
  const partialRaw = {
    iesco: {
      account: '14141414141414',
      amount: 3621,
      invoiceMonth: '2026-11',
      due: '2026-12-04',
      paymentStatus: 'Unpaid',
      invoiceNo: 'INV-1'
    },
    sngpl: {
      account: '10000000001',
      amount: 2000,
      invoiceMonth: '2026-12',
      due: '2026-12-18',
      paymentStatus: 'Paid'
    }
  };

  const vsPartial = buildOwnerViewerSummary('2026-12', partialRaw, customProviders, {});
  assert.equal(vsPartial.month, '2026-12');
  assert.equal(vsPartial.complete, false);
  assert.equal(vsPartial.recordedBillCount, 3);
  assert.equal(vsPartial.pendingBillCount, 2);
  assert.deepEqual(vsPartial.missingProviders, ['nayatel', 'rwasa']);
  assert.equal(vsPartial.items.iesco.ownerShare, 100);
  assert.equal(vsPartial.items.iesco.ownerShareAmount, 3621);
  assert.equal(vsPartial.items.iesco.invoiceMonth, '2026-11');
  assert.equal(vsPartial.items.sngpl.ownerShare, 40);
  assert.equal(vsPartial.items.sngpl.ownerShareAmount, 800);
  assert.equal(vsPartial.items.security.ownerShareAmount, 250);
  // Missing bills remain null (never 0) and available=false
  assert.equal(vsPartial.items.nayatel.available, false);
  assert.equal(vsPartial.items.nayatel.ownerShareAmount, null);
  assert.equal(vsPartial.items.rwasa.available, false);
  assert.equal(vsPartial.items.rwasa.ownerShareAmount, null);
  // Total = 3621 + 800 + 250 = 4671
  assert.equal(vsPartial.ownerShareTotal, 4671);

  // Security & privacy guarantee: ZERO full bill amounts, accounts, cousin shares, or payment status fields
  const serialized = JSON.stringify(vsPartial);
  assert.equal(serialized.includes('14141414141414'), false);
  assert.equal(serialized.includes('10000000001'), false);
  assert.equal(serialized.includes('secret@nayatel'), false);
  assert.equal(serialized.includes('cousinShare'), false);
  assert.equal(serialized.includes('providerPaymentStatus'), false);
  assert.equal(serialized.includes('confirmedPaid'), false);
  assert.equal(serialized.includes('remainingOwed'), false);
  assert.equal(serialized.includes('INV-1'), false);
  assert.equal('amount' in vsPartial.items.sngpl, false);

  // Payment independence: full household summary after confirmed payment changes remainingOwedByOwner, NOT Father's summary
  const fullSummaryAfterConfirm = computeHouseholdMonthSummary(
    '2026-12',
    normalizeMonthBills('2026-12', partialRaw, customProviders, {}),
    [{ month: '2026-12', billId: 'monthly_all', amount: 4671, status: 'confirmed' }],
    customProviders
  );
  assert.equal(fullSummaryAfterConfirm.remainingOwedByOwner, 0);
  const vsUnchanged = buildOwnerViewerSummary('2026-12', partialRaw, customProviders, {});
  assert.equal(vsUnchanged.ownerShareTotal, 4671);

  // Duplicate invoice across months is excluded from Father's total
  const decNormalized = normalizeMonthBills('2026-12', partialRaw, customProviders, {});
  const janVs = buildOwnerViewerSummary(
    '2027-01',
    { iesco: { account: '14141414141414', amount: 3621, invoiceMonth: '2026-11', due: '2026-12-04', invoiceNo: 'INV-1' } },
    customProviders,
    { '2026-12': { bills: decNormalized } }
  );
  assert.equal(janVs.duplicateCount, 1);
  assert.equal(janVs.items.iesco.isDuplicate, true);
  assert.equal(janVs.items.iesco.available, false);
  assert.equal(janVs.items.iesco.ownerShareAmount, null);
  assert.equal(janVs.ownerShareTotal, 250); // Only Security Fund
});

test('firebase-config routes GitHub Pages origin to live Cloudflare Worker', () => {
  assert.equal(WORKER_ORIGIN, 'https://hisabbook.hyjano040.workers.dev');
  const prev = globalThis.location;
  try {
    globalThis.location = { hostname: 'softwork-05.github.io' };
    assert.equal(resolveApiBase(), 'https://hisabbook.hyjano040.workers.dev');
    globalThis.location = { hostname: '127.0.0.1' };
    assert.equal(resolveApiBase(), '');
  } finally {
    globalThis.location = prev;
  }
});

test('SNGPL Nov 2026 parser extracts Rs. 6,000 payable within due date, Rs. 2,400 owner share, and due 2026-12-08 without LPS', async () => {
  // 1. HTML table with inline "Due Date: 08-12-2026" and Current Bill 5,994.40 vs Payable Within Due Date 6,000
  const novTableHtml = `
    <table>
      <tr><td>BILLING MONTH: NOV-2026</td><td>Due Date: 08-12-2026</td></tr>
      <tr><td>Current Bill</td><td>5,994.40</td></tr>
      <tr><td>Arrears</td><td>0</td></tr>
      <tr><td>Payable Within Due Date</td><td>6,000</td></tr>
      <tr><td>Late Payment Surcharge</td><td>600</td></tr>
      <tr><td>Payable After Due Date</td><td>6,600</td></tr>
    </table>
  `;
  const detailsHtml = parseSngplBillDetails(novTableHtml);
  assert.equal(detailsHtml.amount, 6000);
  assert.equal(detailsHtml.due, '2026-12-08');
  assert.equal(detailsHtml.billMonth, '2026-11');
  assert.equal(detailsHtml.currentBill, 5994.4);
  assert.equal(detailsHtml.arrears, 0);
  assert.equal(detailsHtml.payableWithinDueDate, 6000);
  assert.equal(detailsHtml.payableAfterDueDate, 6600);
  assert.equal(detailsHtml.latePaymentSurcharge, 600);
  assert.deepEqual(parseSngplBillHtml(novTableHtml), {
    amount: 6000,
    due: '2026-12-08',
    billMonth: '2026-11'
  });

  // 2. Stacked vertical SNGPL layout (rendered innerText without HTML table tags)
  const novStackedText = `
    SUI NORTHERN GAS PIPELINES LIMITED
    Billing Month
    NOV 2026
    Current Gas Charges
    5,994.40
    Due Date
    Payable Within Due Date
    Payable After Due Date
    08-12-2026
    6,000
    6,600
  `;
  const detailsText = parseSngplBillDetails(novStackedText);
  assert.equal(detailsText.amount, 6000);
  assert.equal(detailsText.due, '2026-12-08');
  assert.equal(detailsText.billMonth, '2026-11');
  assert.equal(detailsText.currentBill, 5994.4);
  assert.equal(detailsText.payableWithinDueDate, 6000);
  assert.equal(detailsText.payableAfterDueDate, 6600);
  assert.equal(detailsText.latePaymentSurcharge, 600);
  assert.deepEqual(parseSngplBillText(novStackedText), {
    amount: 6000,
    due: '2026-12-08',
    billMonth: '2026-11'
  });

  // 3. Previously accounted arrears included in Payable Within Due Date are excluded once
  const novWithArrearsHtml = `
    <table>
      <tr><td>BILLING MONTH</td><td>DUE DATE</td></tr>
      <tr><td>NOV-2026</td><td>08-12-2026</td></tr>
      <tr><td>Current Bill</td><td>5,994.40</td></tr>
      <tr><td>Arrears</td><td>1,200</td></tr>
      <tr><td>Payable Within Due Date</td><td>7,200</td></tr>
      <tr><td>Payable After Due Date</td><td>7,800</td></tr>
    </table>
  `;
  const detailsWithArrears = parseSngplBillDetails(novWithArrearsHtml);
  assert.equal(detailsWithArrears.arrears, 1200);
  assert.equal(detailsWithArrears.payableWithinDueDate, 7200);
  assert.equal(detailsWithArrears.amount, 6000);
  assert.equal(detailsWithArrears.due, '2026-12-08');

  // 4. Worker /api/fetch after due date (2026-12-09) never adds late payment surcharge (6,600)
  const tokenPastDue = await signTestJwt({ nowMs: Date.parse('2026-12-09T12:00:00Z') });
  const wAfterDue = createWorker({
    now: () => new Date('2026-12-09T12:00:00Z'),
    fetch: withJwkMock(async (url) => {
      if (url.includes('login.jsp?mdids=85')) {
        return new Response('<form></form>', { status: 200, headers: { 'set-cookie': 'JSESSIONID=j9; path=/' } });
      }
      if (url.includes('captcha-image.jpg')) {
        return new Response(new Uint8Array([255, 216, 255]), { status: 200, headers: { 'content-type': 'image/jpeg' } });
      }
      if (url.endsWith('/viewbill')) {
        return new Response(novTableHtml, { status: 200 });
      }
      throw new Error('Unexpected URL ' + url);
    })
  });
  const initOut = await (
    await wAfterDue.fetch(
      authedPost({ provider: 'sngpl', account: '10000000001', month: '2026-12', allowLatest: true }, tokenPastDue),
      {}
    )
  ).json();
  const fetchRes = await wAfterDue.fetch(
    authedPost(
      {
        provider: 'sngpl',
        account: '10000000001',
        month: '2026-12',
        allowLatest: true,
        sessionToken: initOut.sessionToken,
        captcha: 'CAP99'
      },
      tokenPastDue
    ),
    {}
  );
  assert.equal(fetchRes.status, 200);
  const fetchBody = await fetchRes.json();
  assert.equal(fetchBody.ok, true);
  assert.equal(fetchBody.amount, 6000);
  assert.equal(fetchBody.due, '2026-12-08');
  assert.equal(fetchBody.invoiceMonth, '2026-11');
  assert.equal(fetchBody.month, '2026-12');
  assert.deepEqual(fetchBody.breakdown, {
    currentBill: 5994.4,
    arrears: 0,
    payableWithinDueDate: 6000,
    payableAfterDueDate: 6600,
    latePaymentSurcharge: 600
  });

  // 5. Ledger recalculation preserves confirmed reimbursements & updates Father viewer summary to Rs. 2,400
  const confirmedReimbursements = [
    {
      id: 'pay-prev-sngpl',
      month: '2026-12',
      billId: 'sngpl',
      amount: 2397.76, // 40% of previously fetched 5,994.40
      paidByUid: 'owner-1',
      status: 'confirmed',
      clientNonce: 'n-sngpl-1'
    }
  ];
  const correctedBills = normalizeMonthBills(
    '2026-12',
    {
      sngpl: {
        account: '10000000001',
        amount: fetchBody.amount,
        invoiceMonth: fetchBody.invoiceMonth,
        due: fetchBody.due
      }
    },
    DEFAULT_PROVIDERS,
    {}
  );
  assert.equal(correctedBills.sngpl.ownerShareAmount, 2400);
  assert.equal(correctedBills.sngpl.cousinShareAmount, 3600);
  assert.equal(correctedBills.sngpl.due, '2026-12-08');
  assert.equal(correctedBills.sngpl.invoiceMonth, '2026-11');

  const correctedSummary = computeHouseholdMonthSummary(
    '2026-12',
    correctedBills,
    confirmedReimbursements,
    DEFAULT_PROVIDERS
  );
  // Owner share = 2400 (SNGPL 40%) + 250 (Security Fund 50%) = 2650; prior confirmed 2397.76 preserved -> 252.24 remaining
  assert.equal(correctedSummary.ownerShareTotal, 2650);
  assert.equal(correctedSummary.confirmedPaidTotal, 2397.76);
  assert.equal(correctedSummary.billStatus.sngpl.confirmedPaid, 2397.76);
  assert.equal(correctedSummary.billStatus.sngpl.remainingShare, 2.24);
  assert.equal(correctedSummary.billStatus.sngpl.status, 'partial');
  assert.equal(correctedSummary.remainingOwedByOwner, 252.24);

  const correctedViewerSummary = buildOwnerViewerSummary('2026-12', correctedBills, DEFAULT_PROVIDERS, {});
  assert.equal(correctedViewerSummary.items.sngpl.ownerShare, 40);
  assert.equal(correctedViewerSummary.items.sngpl.ownerShareAmount, 2400);
  assert.equal(correctedViewerSummary.items.sngpl.due, '2026-12-08');
  assert.equal(correctedViewerSummary.items.sngpl.invoiceMonth, '2026-11');
  assert.equal(correctedViewerSummary.ownerShareTotal, 2650);
  assert.equal(JSON.stringify(correctedViewerSummary).includes('2397.76'), false);
});

test('SNGPL browser-rendered path parses nested bank-stub HTML with <br>, (Rs.) headers, Urdu noise, and prevents scrambled innerText 5,994.40 fallback from overriding Rs. 6,000', async () => {
  const realWorldBrowserSngplHtml = `
    <html>
      <body>
        <table class="outer-bill">
          <tr>
            <td colspan="2">
              <table class="header-meta">
                <tr>
                  <td><b>CONSUMER NAME</b><br>HOUSEHOLD DEMO</td>
                  <td><b>BILLING MONTH<br>مہینہ بل</b><br>NOV-2026</td>
                  <td><b>DUE DATE<br>آخری تاریخ ادائیگی</b><br>(DD-MM-YYYY)<br><b>08-12-2026</b></td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td>
              <table class="charges-detail">
                <tr><td>Current Gas Charges</td><td>Rs.</td><td>5,994.40</td></tr>
                <tr><td>Arrears</td><td>Rs.</td><td>0</td></tr>
                <tr><td>Payable Within Due Date (Rs.)</td><td>6,000 *</td></tr>
                <tr><td>Late Payment Surcharge</td><td>600</td></tr>
                <tr><td>Amount After Due Date</td><td>6,600</td></tr>
              </table>
            </td>
            <td>
              <table class="bank-stub">
                <tr>
                  <th>DUE DATE</th>
                  <th>PAYABLE WITHIN DUE DATE</th>
                  <th>PAYABLE AFTER DUE DATE</th>
                </tr>
                <tr>
                  <td>(DD-MM-YYYY)</td>
                  <td>(Rs.)</td>
                  <td>(Rs.)</td>
                </tr>
                <tr>
                  <td>08-12-2026</td>
                  <td>6,000 *</td>
                  <td>6,600 *</td>
                </tr>
              </table>
            </td>
          </tr>
        </table>
      </body>
    </html>
  `;

  // Verify direct HTML parser handles <br>, Urdu text, (Rs.) rows, and asterisks
  const directDetails = parseSngplBillDetails(realWorldBrowserSngplHtml);
  assert.equal(directDetails.amount, 6000);
  assert.equal(directDetails.due, '2026-12-08');
  assert.equal(directDetails.billMonth, '2026-11');
  assert.equal(directDetails.currentBill, 5994.4);
  assert.equal(directDetails.arrears, 0);
  assert.equal(directDetails.payableWithinDueDate, 6000);
  assert.equal(directDetails.payableAfterDueDate, 6600);
  assert.equal(directDetails.latePaymentSurcharge, 600);

  // Deliberately scrambled innerText where Payable Within Due Date & Due Date cannot be paired in plain text,
  // causing text-only parsing to fall back to Current Gas Charges (5,994.40) and miss Due Date.
  const scrambledPopupText = `
    SUI NORTHERN GAS PIPELINES LIMITED
    Billing Month
    NOV-2026
    Current Gas Charges: 5,994.40
    Arrears: 0
    BANK STUB
    DUE DATE
    08-12-2026 (footer copy without label proximity)
    PAYABLE WITHIN DUE DATE
    Late Payment Surcharge
    Amount After Due Date
  `;

  let captchaAttempt = 0;
  let refreshCount = 0;
  let browserClosed = 0;

  const makeMockPopup = () => ({
    waitForFunction: async () => true,
    evaluate: async () => ({
      text: scrambledPopupText,
      html: realWorldBrowserSngplHtml
    })
  });

  const createMockPage = () => {
    const listeners = new Map();
    let typedCaptcha = '';
    let lastBad = false;
    return {
      on(ev, fn) {
        if (!listeners.has(ev)) listeners.set(ev, []);
        listeners.get(ev).push(fn);
      },
      off(ev, fn) {
        if (!listeners.has(ev)) return;
        listeners.set(ev, listeners.get(ev).filter((f) => f !== fn));
      },
      once(ev, fn) {
        const wrapper = (...args) => {
          this.off(ev, wrapper);
          fn(...args);
        };
        this.on(ev, wrapper);
      },
      setCacheEnabled: async () => {},
      setUserAgent: async () => {},
      setViewport: async () => {},
      goto: async () => {},
      waitForSelector: async () => {},
      waitForFunction: async () => true,
      $eval: async (sel, fn) => {
        if (sel === '#captchaimg') return `https://www.sngpl.com.pk/captcha-image.jpg?rand=${refreshCount}`;
        return fn({ value: '' });
      },
      $: async (sel) => ({
        screenshot: async () => `mock-${sel}-${refreshCount}`
      }),
      type: async (sel, val) => {
        if (sel === '#txtCaptcha') {
          typedCaptcha = val;
        }
      },
      waitForResponse: async () => ({
        text: async () => (lastBad ? 'Invalid Captcha' : realWorldBrowserSngplHtml)
      }),
      click: async () => {
        captchaAttempt++;
        if (typedCaptcha !== 'RIGHT_CAP') {
          lastBad = true;
          for (const fn of listeners.get('dialog') || []) {
            await fn({ message: () => 'Invalid Captcha', dismiss: async () => {} });
          }
          return;
        }
        lastBad = false;
        const pop = makeMockPopup();
        for (const fn of listeners.get('popup') || []) {
          fn(pop);
        }
      }
    };
  };

  let activeMockPage = null;
  const mockBrowser = {
    sessionId: () => 'browser-sess-1',
    pages: async () => [activeMockPage || (activeMockPage = createMockPage())],
    newPage: async () => (activeMockPage = createMockPage()),
    disconnect: async () => {},
    close: async () => {
      browserClosed++;
    }
  };
  const mockPuppeteerClient = {
    launch: async () => mockBrowser,
    connect: async (_binding, sid) => {
      assert.equal(sid, 'browser-sess-1');
      refreshCount++;
      return mockBrowser;
    }
  };

  const tokenPastDue = await signTestJwt({ nowMs: Date.parse('2026-12-09T12:00:00Z') });
  const wBrowser = createWorker({
    now: () => new Date('2026-12-09T12:00:00Z'),
    browserClient: mockPuppeteerClient,
    fetch: withJwkMock(async () => {
      throw new Error('Unexpected direct upstream fetch');
    })
  });
  const envWithBrowser = { MYBROWSER: {} };

  // 1. Challenge initiation returns manual CAPTCHA
  const challengeRes = await wBrowser.fetch(
    authedPost({ provider: 'sngpl', account: '10000000001', month: '2026-12', allowLatest: true }, tokenPastDue),
    envWithBrowser
  );
  assert.equal(challengeRes.status, 200);
  const challenge = await challengeRes.json();
  assert.equal(challenge.needsCaptcha, true);
  assert.ok(challenge.sessionToken);
  assert.ok(challenge.captchaDataUrl.startsWith('data:image/png;base64,'));

  // 2. Manual CAPTCHA refresh works
  const refreshRes = await wBrowser.fetch(
    authedPost(
      {
        provider: 'sngpl',
        account: '10000000001',
        month: '2026-12',
        allowLatest: true,
        action: 'refreshCaptcha',
        sessionToken: challenge.sessionToken
      },
      tokenPastDue
    ),
    envWithBrowser
  );
  const refreshed = await refreshRes.json();
  assert.equal(refreshed.needsCaptcha, true);
  assert.ok(refreshed.sessionToken);

  // 3. Wrong CAPTCHA triggers manual retry
  const wrongRes = await wBrowser.fetch(
    authedPost(
      {
        provider: 'sngpl',
        account: '10000000001',
        month: '2026-12',
        allowLatest: true,
        sessionToken: refreshed.sessionToken,
        captcha: 'WRONG'
      },
      tokenPastDue
    ),
    envWithBrowser
  );
  const wrongBody = await wrongRes.json();
  assert.equal(wrongBody.needsCaptcha, true);
  assert.equal(wrongBody.retry, true);

  // 4. Correct CAPTCHA returns Rs. 6,000, due 2026-12-08, invoiceMonth 2026-11 despite scrambled innerText!
  const okRes = await wBrowser.fetch(
    authedPost(
      {
        provider: 'sngpl',
        account: '10000000001',
        month: '2026-12',
        allowLatest: true,
        sessionToken: wrongBody.sessionToken,
        captcha: 'RIGHT_CAP'
      },
      tokenPastDue
    ),
    envWithBrowser
  );
  assert.equal(okRes.status, 200);
  const okBody = await okRes.json();
  assert.equal(okBody.ok, true);
  assert.equal(okBody.amount, 6000);
  assert.equal(okBody.due, '2026-12-08');
  assert.equal(okBody.invoiceMonth, '2026-11');
  assert.equal(okBody.month, '2026-12');
  assert.equal(okBody.source, 'SNGPL Official Bill (Browser Rendered)');
  assert.deepEqual(okBody.breakdown, {
    currentBill: 5994.4,
    arrears: 0,
    payableWithinDueDate: 6000,
    payableAfterDueDate: 6600,
    latePaymentSurcharge: 600
  });
  assert.equal(captchaAttempt, 2);
  assert.ok(browserClosed >= 1);

  // 5. Verify 40% Owner Share = Rs. 2,400 and Father summary receives corrected amount & due date
  const bills = normalizeMonthBills(
    '2026-12',
    {
      sngpl: {
        account: '10000000001',
        amount: okBody.amount,
        invoiceMonth: okBody.invoiceMonth,
        due: okBody.due
      }
    },
    DEFAULT_PROVIDERS,
    {}
  );
  assert.equal(bills.sngpl.ownerShareAmount, 2400);
  assert.equal(bills.sngpl.due, '2026-12-08');
  const vs = buildOwnerViewerSummary('2026-12', bills, DEFAULT_PROVIDERS, {});
  assert.equal(vs.items.sngpl.ownerShareAmount, 2400);
  assert.equal(vs.items.sngpl.due, '2026-12-08');
  assert.equal(vs.items.sngpl.invoiceMonth, '2026-11');
});

test('SNGPL regression: preserves existing bills and confirmed lump-sum reimbursements, prevents duplicate SNGPL invoices/payments, and handles Nil/0.00 arrears', () => {
  // Nil and 0.00 arrears never distort Rs. 6,000 payable within due date or 08-12-2026 due date
  for (const arrearsLabel of ['0.00', 'Nil', '-']) {
    const html = `
      <table>
        <tr><td>Billing Month</td><td>NOV-2026</td><td>Due Date</td><td>08-12-2026</td></tr>
        <tr><td>Current Charges</td><td>Rs. 5,994.40</td></tr>
        <tr><td>Arrears</td><td>${arrearsLabel}</td></tr>
        <tr><td>Payable Within Due Date</td><td>Rs. 6,000</td></tr>
        <tr><td>Payable After Due Date</td><td>Rs. 6,600</td></tr>
      </table>
    `;
    const parsed = parseSngplBillDetails(html);
    assert.equal(parsed.amount, 6000);
    assert.equal(parsed.currentBill, 5994.4);
    assert.equal(parsed.arrears, 0);
    assert.equal(parsed.payableWithinDueDate, 6000);
    assert.equal(parsed.payableAfterDueDate, 6600);
    assert.equal(parsed.latePaymentSurcharge, 600);
    assert.equal(parsed.due, '2026-12-08');
    assert.equal(parsed.billMonth, '2026-11');
  }

  // Existing household bills (IESCO, Nayatel, RWASA, Security) & prior confirmed lump-sum reimbursement
  // (calculated when SNGPL was previously saved as 5,994.40 -> owner share 2,397.76) are preserved
  const existingOtherBills = {
    iesco: { account: '14141414141414', amount: 3621, invoiceMonth: '2026-11', due: '2026-12-04', paymentStatus: 'Paid' },
    nayatel: { account: 'cust1', amount: 5450, invoiceMonth: '2026-12', due: '2026-12-15', paymentStatus: 'Paid' },
    rwasa: { account: 'A123456', amount: 1686, invoiceMonth: '2026-12', due: '2026-12-16', paymentStatus: 'Unpaid' }
  };
  // Prior total owner share with 5994.40 SNGPL: 3621 + 2397.76 + 2725 + 843 + 250 = 9836.76
  const existingPayments = [
    {
      id: 'pay-lump-dec',
      month: '2026-12',
      billId: 'monthly_all',
      amount: 9836.76,
      paidByUid: 'owner-1',
      status: 'confirmed',
      clientNonce: 'lump-nonce-1'
    }
  ];

  const updatedDecBills = normalizeMonthBills(
    '2026-12',
    {
      ...existingOtherBills,
      sngpl: {
        account: '10000000001',
        amount: 6000,
        invoiceMonth: '2026-11',
        due: '2026-12-08'
      }
    },
    DEFAULT_PROVIDERS,
    {}
  );

  // All sibling bills remain intact; SNGPL 40% owner share is Rs. 2,400
  assert.equal(updatedDecBills.iesco.ownerShareAmount, 3621);
  assert.equal(updatedDecBills.nayatel.ownerShareAmount, 2725);
  assert.equal(updatedDecBills.rwasa.ownerShareAmount, 843);
  assert.equal(updatedDecBills.security.ownerShareAmount, 250);
  assert.equal(updatedDecBills.sngpl.ownerShareAmount, 2400);
  assert.equal(updatedDecBills.sngpl.due, '2026-12-08');

  // Recalculated summary: new ownerShareTotal = 9839.00; confirmed 9836.76 preserved -> Rs. 2.24 remaining
  const decSummary = computeHouseholdMonthSummary('2026-12', updatedDecBills, existingPayments, DEFAULT_PROVIDERS);
  assert.equal(decSummary.ownerShareTotal, 9839);
  assert.equal(decSummary.confirmedPaidTotal, 9836.76);
  assert.equal(decSummary.remainingOwedByOwner, 2.24);
  assert.equal(decSummary.complete, true);

  // Duplicate / over-reimbursement prevention after correction
  assert.equal(
    validateNewReimbursement({
      billId: 'monthly_all',
      amount: 2.24,
      month: '2026-12',
      maxRemaining: decSummary.remainingOwedByOwner,
      existingPayments,
      clientNonce: 'lump-nonce-1' // duplicate nonce rejected
    }).ok,
    false
  );
  assert.equal(
    validateNewReimbursement({
      billId: 'sngpl',
      amount: 2400, // re-paying full Rs. 2,400 when only Rs. 2.24 remains is rejected
      month: '2026-12',
      maxRemaining: decSummary.remainingOwedByOwner,
      existingPayments,
      clientNonce: 'sngpl-diff-1'
    }).ok,
    false
  );
  assert.equal(
    validateNewReimbursement({
      billId: 'sngpl',
      amount: 2.24,
      month: '2026-12',
      maxRemaining: decSummary.remainingOwedByOwner,
      existingPayments,
      clientNonce: 'sngpl-diff-1'
    }).ok,
    true
  );

  // Cross-month duplicate SNGPL invoice guard excludes duplicate from both household & Father Viewer
  const janBills = normalizeMonthBills(
    '2027-01',
    {
      sngpl: {
        account: '10000000001',
        amount: 6000,
        invoiceMonth: '2026-11',
        due: '2026-12-08'
      }
    },
    DEFAULT_PROVIDERS,
    { '2026-12': { bills: updatedDecBills } }
  );
  assert.equal(janBills.sngpl.duplicateOf, '2026-12');

  const janSummary = computeHouseholdMonthSummary('2027-01', janBills, [], DEFAULT_PROVIDERS);
  assert.equal(janSummary.duplicateCount, 1);
  assert.equal(janSummary.ownerShareTotal, 250);

  const decViewer = buildOwnerViewerSummary('2026-12', updatedDecBills, DEFAULT_PROVIDERS, {});
  assert.equal(decViewer.items.sngpl.ownerShareAmount, 2400);
  assert.equal(decViewer.ownerShareTotal, 9839);

  const janViewer = buildOwnerViewerSummary('2027-01', janBills, DEFAULT_PROVIDERS, {
    '2026-12': { bills: updatedDecBills }
  });
  assert.equal(janViewer.duplicateCount, 1);
  assert.equal(janViewer.items.sngpl.isDuplicate, true);
  assert.equal(janViewer.items.sngpl.ownerShareAmount, null);
  assert.equal(janViewer.ownerShareTotal, 250);
});

test('SNGPL browser navigation handles transient timeout with one controlled retry, asset filtering, DOM-ready shortcut, and clean session cleanup', async () => {
  const realEntitySngplHtml = `
    <html>
      <body>
        <table>
          <tr>
            <td><b>BILLING&#160;MONTH</b><br>11&ndash;26</td>
            <td><b>DUE&#160;DATE</b><br>08&ndash;12&ndash;2026</td>
          </tr>
          <tr><td>Current Gas Charges</td><td>Rs.&#160;5,994.40</td></tr>
          <tr><td>Arrears</td><td>0.00</td></tr>
          <tr><td>Payable Within Due Date</td><td>Rs.&#160;6,000 *</td></tr>
          <tr><td>Payable After Due Date</td><td>Rs.&#160;6,600</td></tr>
        </table>
      </body>
    </html>
  `;
  const entityParsed = parseSngplBillDetails(realEntitySngplHtml);
  assert.equal(entityParsed.amount, 6000);
  assert.equal(entityParsed.currentBill, 5994.4);
  assert.equal(entityParsed.arrears, 0);
  assert.equal(entityParsed.due, '2026-12-08');
  assert.equal(entityParsed.billMonth, '2026-11');

  const buildNavTestBrowser = ({ failCount, domReadyOnTimeout = false }) => {
    const navCalls = [];
    const interceptionHistory = [];
    const requestDecisions = [];
    let closedCount = 0;
    let disconnectedCount = 0;
    let activePage = null;

    const makePage = (id) => {
      const listeners = new Map();
      let interceptionOn = false;
      let hasDom = false;
      let typedCaptcha = '';
      return {
        id,
        on(ev, fn) {
          if (!listeners.has(ev)) listeners.set(ev, []);
          listeners.get(ev).push(fn);
        },
        off(ev, fn) {
          if (!listeners.has(ev)) return;
          listeners.set(ev, listeners.get(ev).filter((f) => f !== fn));
        },
        once(ev, fn) {
          const wrapper = (...args) => {
            this.off(ev, wrapper);
            fn(...args);
          };
          this.on(ev, wrapper);
        },
        setRequestInterception: async (enabled) => {
          interceptionOn = Boolean(enabled);
          interceptionHistory.push({ pageId: id, enabled: interceptionOn });
        },
        setCacheEnabled: async () => {},
        setUserAgent: async () => {},
        setViewport: async () => {},
        close: async () => {},
        goto: async (url, opts) => {
          navCalls.push({ pageId: id, url, waitUntil: opts?.waitUntil, timeout: opts?.timeout });
          // Verify waitUntil is always domcontentloaded (never networkidle) and timeout <= 22000ms
          assert.equal(opts?.waitUntil, 'domcontentloaded');
          assert.ok(opts?.timeout <= 22000);

          if (interceptionOn) {
            const sampleRequests = [
              { url: () => 'https://www.googletagmanager.com/gtag/js', resourceType: () => 'script' },
              { url: () => 'https://www.sngpl.com.pk/js_new/mmenu_8.5.24.js', resourceType: () => 'script' },
              { url: () => 'https://www.sngpl.com.pk/images/banner.jpg', resourceType: () => 'image' },
              { url: () => 'https://www.sngpl.com.pk/fonts/roboto.woff2', resourceType: () => 'font' },
              { url: () => 'https://www.sngpl.com.pk/captcha-image.jpg?rand=1', resourceType: () => 'image' },
              { url: () => 'https://www.sngpl.com.pk/js_new/jquery-3.7.1.js', resourceType: () => 'script' }
            ];
            for (const r of sampleRequests) {
              const record = { url: r.url(), decision: '' };
              const wrapped = {
                url: r.url,
                resourceType: r.resourceType,
                abort: async () => {
                  record.decision = 'abort';
                },
                continue: async () => {
                  record.decision = 'continue';
                }
              };
              for (const fn of listeners.get('request') || []) {
                fn(wrapped);
              }
              requestDecisions.push(record);
            }
          }

          if (navCalls.length <= failCount) {
            hasDom = domReadyOnTimeout;
            throw new Error(`Navigation timeout of ${opts?.timeout || 15000} ms exceeded`);
          }
          hasDom = true;
        },
        evaluate: async () => hasDom,
        waitForSelector: async () => {},
        waitForFunction: async () => true,
        $: async (sel) => ({ screenshot: async () => `mock-${sel}` }),
        $eval: async (_sel, fn) => fn({ value: '' }),
        type: async (sel, val) => {
          if (sel === '#txtCaptcha') typedCaptcha = val;
        },
        waitForResponse: async () => ({
          text: async () => realEntitySngplHtml
        }),
        click: async () => {
          assert.equal(typedCaptcha, 'MANUAL1');
          const pop = {
            waitForFunction: async () => true,
            evaluate: async () => ({ text: '', html: realEntitySngplHtml })
          };
          for (const fn of listeners.get('popup') || []) {
            fn(pop);
          }
        }
      };
    };

    const browser = {
      sessionId: () => 'nav-sess-1',
      pages: async () => [activePage || (activePage = makePage(1))],
      newPage: async () => (activePage = makePage(2)),
      disconnect: async () => {
        disconnectedCount++;
      },
      close: async () => {
        closedCount++;
      }
    };

    return {
      browser,
      client: {
        launch: async () => browser,
        connect: async () => browser
      },
      stats: () => ({
        navCalls,
        interceptionHistory,
        requestDecisions,
        closedCount,
        disconnectedCount
      })
    };
  };

  const token = await signTestJwt({ nowMs: Date.parse('2026-12-10T12:00:00Z') });

  // 1. Attempt 1 times out -> single controlled retry succeeds -> interception detached before disconnect -> manual CAPTCHA works
  const retryEnv = buildNavTestBrowser({ failCount: 1, domReadyOnTimeout: false });
  const wRetry = createWorker({
    now: () => new Date('2026-12-10T12:00:00Z'),
    browserClient: retryEnv.client,
    fetch: withJwkMock(async () => {
      throw new Error('Unexpected fetch');
    })
  });

  const challengeRes = await wRetry.fetch(
    authedPost({ provider: 'sngpl', account: '10000000001', month: '2026-12', allowLatest: true }, token),
    { MYBROWSER: {} }
  );
  assert.equal(challengeRes.status, 200);
  const challenge = await challengeRes.json();
  assert.equal(challenge.needsCaptcha, true);
  assert.ok(challenge.sessionToken);

  const retryStats = retryEnv.stats();
  assert.equal(retryStats.navCalls.length, 2); // 1 initial + 1 controlled retry
  assert.equal(retryStats.interceptionHistory.at(-1).enabled, false); // interception cleanly disabled before disconnect
  assert.equal(
    retryStats.requestDecisions.find((d) => d.url.includes('googletagmanager'))?.decision,
    'abort'
  );
  assert.equal(
    retryStats.requestDecisions.find((d) => d.url.includes('banner.jpg'))?.decision,
    'abort'
  );
  assert.equal(
    retryStats.requestDecisions.find((d) => d.url.includes('roboto.woff2'))?.decision,
    'abort'
  );
  assert.equal(
    retryStats.requestDecisions.find((d) => d.url.includes('mmenu_8.5.24'))?.decision,
    'abort'
  );
  assert.equal(
    retryStats.requestDecisions.find((d) => d.url.includes('captcha-image.jpg'))?.decision,
    'continue'
  );
  assert.equal(
    retryStats.requestDecisions.find((d) => d.url.includes('jquery-3.7.1.js'))?.decision,
    'continue'
  );

  // Manual CAPTCHA submission still works and parses PKR 6,000 + due 2026-12-08
  const verifyRes = await wRetry.fetch(
    authedPost(
      {
        provider: 'sngpl',
        account: '10000000001',
        month: '2026-12',
        allowLatest: true,
        sessionToken: challenge.sessionToken,
        captcha: 'MANUAL1'
      },
      token
    ),
    { MYBROWSER: {} }
  );
  assert.equal(verifyRes.status, 200);
  const verifyBody = await verifyRes.json();
  assert.equal(verifyBody.ok, true);
  assert.equal(verifyBody.amount, 6000);
  assert.equal(verifyBody.due, '2026-12-08');
  assert.equal(verifyBody.invoiceMonth, '2026-11');
  assert.equal(verifyBody.breakdown.currentBill, 5994.4);
  assert.equal(normalizeMonthBills('2026-12', { sngpl: { account: '10000000001', amount: verifyBody.amount, invoiceMonth: verifyBody.invoiceMonth, due: verifyBody.due } }, DEFAULT_PROVIDERS, {}).sngpl.ownerShareAmount, 2400);

  // 2. If DOM elements already loaded before trailing resource timed out, no retry navigation is wasted
  const domShortcutEnv = buildNavTestBrowser({ failCount: 1, domReadyOnTimeout: true });
  const wShortcut = createWorker({
    now: () => new Date('2026-12-10T12:00:00Z'),
    browserClient: domShortcutEnv.client,
    fetch: withJwkMock(async () => {
      throw new Error('Unexpected fetch');
    })
  });
  const shortcutRes = await wShortcut.fetch(
    authedPost({ provider: 'sngpl', account: '10000000001', month: '2026-12', allowLatest: true }, token),
    { MYBROWSER: {} }
  );
  assert.equal(shortcutRes.status, 200);
  assert.equal((await shortcutRes.json()).needsCaptcha, true);
  assert.equal(domShortcutEnv.stats().navCalls.length, 1);

  // 3. Persistent navigation timeout stops after 1 controlled retry (2 attempts total), closes failed browser, and returns 502
  const failEnv = buildNavTestBrowser({ failCount: 5, domReadyOnTimeout: false });
  const wFail = createWorker({
    now: () => new Date('2026-12-10T12:00:00Z'),
    browserClient: failEnv.client,
    fetch: withJwkMock(async () => {
      throw new Error('Unexpected fetch');
    })
  });
  const failRes = await wFail.fetch(
    authedPost({ provider: 'sngpl', account: '10000000001', month: '2026-12', allowLatest: true }, token),
    { MYBROWSER: {} }
  );
  assert.equal(failRes.status, 502);
  const failBody = await failRes.json();
  assert.equal(failBody.ok, false);
  assert.match(failBody.message, /SNGPL browser session error: Navigation timeout/);
  assert.equal(failEnv.stats().navCalls.length, 2); // never retries infinitely
  assert.equal(failEnv.stats().closedCount, 1); // failed browser session closed cleanly
});

test('SNGPL real-world layout guards: preserves tables containing Income Tax Rs./Gross Bill Rs., aligns shifted stacked headers, and parses multi-line wrapped payable cells', () => {
  // 1. SNGPL summary table that includes "Income Tax Rs." and "Gross Bill Rs." MUST NOT be discarded
  const sngplWithTaxRowsHtml = `
    <html>
      <body>
        <table class="bill-wrapper">
          <tr><td>BILLING MONTH</td><td>NOV-2026</td></tr>
          <tr><td>Current Gas Charges</td><td>5,994.40</td></tr>
          <tr><td>Income Tax Rs.</td><td>0</td></tr>
          <tr><td>Gross Bill Rs.</td><td>6,000</td></tr>
          <tr><td>Arrears</td><td>0</td></tr>
          <tr><td>DUE DATE</td><td>08-12-2026</td></tr>
          <tr><td>PAYABLE WITHIN<br>DUE DATE<br>(08-12-2026)<br>(Rs.)<br>6,000 *</td><td>PAYABLE AFTER DUE DATE: 6,600</td></tr>
        </table>
      </body>
    </html>
  `;
  const taxTableParsed = parseSngplBillDetails(sngplWithTaxRowsHtml);
  assert.equal(taxTableParsed.amount, 6000);
  assert.equal(taxTableParsed.payableWithinDueDate, 6000);
  assert.equal(taxTableParsed.currentBill, 5994.4);
  assert.equal(taxTableParsed.due, '2026-12-08');
  assert.equal(taxTableParsed.billMonth, '2026-11');

  // 2. Stacked plain-text stub where Consumer No. & Issue Date precede Due Date and Payable Within Due Date
  const shiftedStackedText = `
    SUI NORTHERN GAS PIPELINES LIMITED
    Current Bill: 5,994.40
    Arrears: 0
    Consumer No
    Billing Month
    Issue Date
    Due Date
    Payable Within Due Date
    Late Payment Surcharge
    Payable After Due Date
    10000000001
    NOV-2026
    24-11-2026
    08-12-2026
    6,000
    600
    6,600
  `;
  const stackedParsed = parseSngplBillDetails(shiftedStackedText);
  assert.equal(stackedParsed.amount, 6000);
  assert.equal(stackedParsed.payableWithinDueDate, 6000);
  assert.equal(stackedParsed.currentBill, 5994.4);
  assert.equal(stackedParsed.due, '2026-12-08');
  assert.equal(stackedParsed.billMonth, '2026-11');
  assert.equal(stackedParsed.latePaymentSurcharge, 600);
});
