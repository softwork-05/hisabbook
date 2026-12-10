let cachedPuppeteerPromise = null;

async function resolvePuppeteerClient(client) {
  if (client) return client;
  if (!cachedPuppeteerPromise) {
    cachedPuppeteerPromise = import('@cloudflare/puppeteer').then((mod) => mod.default || mod);
  }
  return cachedPuppeteerPromise;
}

const DESKTOP_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function getActivePage(browser) {
  const pages = await browser.pages();
  const page = pages[0] || (await browser.newPage());
  await page.setCacheEnabled(false).catch(() => {});
  await page.setUserAgent(DESKTOP_UA).catch(() => {});
  return page;
}

async function waitForImgReady(page, selector) {
  await page.waitForSelector(selector, { visible: true, timeout: 15000 });
  await page.waitForFunction(
    (sel) => {
      const img = document.querySelector(sel);
      return Boolean(img && img.complete && img.naturalWidth > 0);
    },
    { timeout: 15000 },
    selector
  );
}

async function screenshotElementDataUrl(page, selector) {
  const el = await page.$(selector);
  if (!el) throw new Error(`Element ${selector} not found`);
  const base64 = await el.screenshot({ encoding: 'base64' });
  return `data:image/png;base64,${base64}`;
}

export async function closeBrowserSession(env, sessionId, client = null) {
  if (!env?.MYBROWSER || !sessionId) return;
  try {
    const pup = await resolvePuppeteerClient(client);
    const browser = await pup.connect(env.MYBROWSER, sessionId);
    await browser.close();
  } catch {
    // Session may already be closed or expired
  }
}

export async function initBrowserCaptchaSession({
  provider,
  env,
  client = null,
  encodeSession
}) {
  const pup = await resolvePuppeteerClient(client);
  const browser = await pup.launch(env.MYBROWSER, { keep_alive: 300_000 });
  try {
    const sessionId = browser.sessionId();
    const page = await getActivePage(browser);
    await page.setViewport({ width: 1280, height: 900 });

    if (provider === 'iesco') {
      await page.goto('https://bill.pitc.com.pk/iescobill', {
        waitUntil: 'domcontentloaded',
        timeout: 25000
      });
      await waitForImgReady(page, '#captchaImage');
      const captchaDataUrl = await screenshotElementDataUrl(page, '#captchaImage');
      await browser.disconnect();
      return {
        ok: false,
        needsCaptcha: true,
        provider: 'iesco',
        officialUrl: 'https://bill.pitc.com.pk/iescobill',
        sessionToken: encodeSession({ provider: 'iesco', mode: 'browser', sessionId }),
        captchaDataUrl
      };
    }

    if (provider === 'sngpl') {
      try {
        await page.goto('https://www.sngpl.com.pk/login.jsp?mdids=85', {
          waitUntil: 'domcontentloaded',
          timeout: 25000
        });
      } catch (navErr) {
        if (!/ERR_ABORTED/i.test(navErr.message)) throw navErr;
        // Fallback: load homepage first in the same browser session, then navigate
        await page.goto('https://www.sngpl.com.pk/', { waitUntil: 'domcontentloaded', timeout: 25000 });
        await page.goto('https://www.sngpl.com.pk/login.jsp?mdids=85', {
          waitUntil: 'domcontentloaded',
          timeout: 25000
        });
      }
      await waitForImgReady(page, '#captchaimg');
      const captchaDataUrl = await screenshotElementDataUrl(page, '#captchaimg');
      await browser.disconnect();
      return {
        ok: false,
        needsCaptcha: true,
        provider: 'sngpl',
        officialUrl: 'https://www.sngpl.com.pk/login.jsp?mdids=85',
        sessionToken: encodeSession({ provider: 'sngpl', mode: 'browser', sessionId }),
        captchaDataUrl
      };
    }

    throw new Error(`Unsupported browser provider: ${provider}`);
  } catch (err) {
    await browser.close().catch(() => {});
    throw err;
  }
}

export async function refreshBrowserCaptchaSession({
  provider,
  sessionId,
  env,
  client = null,
  encodeSession
}) {
  const pup = await resolvePuppeteerClient(client);
  let browser;
  try {
    browser = await pup.connect(env.MYBROWSER, sessionId);
  } catch {
    return initBrowserCaptchaSession({ provider, env, client: pup, encodeSession });
  }

  try {
    const page = await getActivePage(browser);
    if (provider === 'iesco') {
      const prevSrc = await page.$eval('#captchaImage', (img) => img.src).catch(() => '');
      await page.click('#refreshCaptcha');
      await page
        .waitForFunction(
          (oldSrc) => {
            const img = document.getElementById('captchaImage');
            return img && img.src !== oldSrc && img.complete && img.naturalWidth > 0;
          },
          { timeout: 10000 },
          prevSrc
        )
        .catch(() => delay(600));
      const captchaDataUrl = await screenshotElementDataUrl(page, '#captchaImage');
      await browser.disconnect();
      return {
        ok: false,
        needsCaptcha: true,
        provider: 'iesco',
        officialUrl: 'https://bill.pitc.com.pk/iescobill',
        sessionToken: encodeSession({ provider: 'iesco', mode: 'browser', sessionId }),
        captchaDataUrl
      };
    }

    if (provider === 'sngpl') {
      const prevSrc = await page.$eval('#captchaimg', (img) => img.src).catch(() => '');
      const nextUrl = `/captcha-image.jpg?rand=${Date.now()}`;
      await page.$eval(
        '#captchaimg',
        (img, url) => {
          img.src = url;
        },
        nextUrl
      );
      await page
        .waitForFunction(
          (oldSrc) => {
            const img = document.getElementById('captchaimg');
            return img && img.src !== oldSrc && img.complete && img.naturalWidth > 0;
          },
          { timeout: 10000 },
          prevSrc
        )
        .catch(() => delay(600));
      const captchaDataUrl = await screenshotElementDataUrl(page, '#captchaimg');
      await browser.disconnect();
      return {
        ok: false,
        needsCaptcha: true,
        provider: 'sngpl',
        officialUrl: 'https://www.sngpl.com.pk/login.jsp?mdids=85',
        sessionToken: encodeSession({ provider: 'sngpl', mode: 'browser', sessionId }),
        captchaDataUrl
      };
    }

    throw new Error(`Unsupported browser provider: ${provider}`);
  } catch {
    await browser.close().catch(() => {});
    return initBrowserCaptchaSession({ provider, env, client, encodeSession });
  }
}

export async function verifyIescoInBrowser({
  account,
  month,
  allowLatest = false,
  sessionId,
  captcha,
  env,
  client = null,
  encodeSession,
  parseIescoBillText,
  parseIescoBillHtml
}) {
  const pup = await resolvePuppeteerClient(client);
  let browser;
  try {
    browser = await pup.connect(env.MYBROWSER, sessionId);
  } catch {
    return {
      status: 200,
      body: await initBrowserCaptchaSession({ provider: 'iesco', env, client: pup, encodeSession }).then((r) => ({
        ...r,
        retry: true,
        message: 'Browser session expired. Please enter the new CAPTCHA.'
      }))
    };
  }

  let keepAliveOnRetry = false;
  try {
    const page = await getActivePage(browser);

    const rawAcc = account.trim().toUpperCase();
    const ruMatch = rawAcc.match(/^(\d{14})([UR])$/);
    const searchNumber = ruMatch ? ruMatch[1] : rawAcc.replace(/[^0-9]/g, '');
    const ruCode = ruMatch && ruMatch[2] === 'R' ? 'R' : '';
    const isCustomerId = searchNumber.length === 10;

    if (isCustomerId) {
      const radio1 = await page.$('#rbSearchByList_1');
      if (radio1) {
        const checked = await page.$eval('#rbSearchByList_1', (el) => el.checked).catch(() => false);
        if (!checked) {
          await Promise.all([
            page.waitForNavigation({ waitUntil: 'domcontentloaded', timeout: 15000 }).catch(() => {}),
            page.click('#rbSearchByList_1')
          ]);
        }
      }
    }

    await page.waitForSelector('#searchTextBox', { timeout: 10000 });
    await page.$eval('#searchTextBox', (el) => {
      el.value = '';
    });
    await page.type('#searchTextBox', searchNumber);

    const ruSel = await page.$('#ruCodeTextBox');
    if (ruSel) {
      await page.select('#ruCodeTextBox', ruCode).catch(() => {});
    }

    await page.$eval('#captchaInput', (el) => {
      el.value = '';
    });
    await page.type('#captchaInput', captcha.trim());

    const networkLogs = [];
    const pageErrors = [];
    const onResponse = (res) => {
      const type = res.request().resourceType();
      if (type === 'xhr' || type === 'fetch' || /api|bill|general/i.test(res.url())) {
        networkLogs.push(`${res.status()} ${type} ${res.url().split('?')[0]}`);
      }
    };
    const onPageError = (err) => pageErrors.push(err.message);
    page.on('response', onResponse);
    page.on('pageerror', onPageError);

    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle2', timeout: 25000 }).catch(() => {}),
      page.click('#btnSearch')
    ]);

    // Wait for async client-side bill rendering (e.g. "Loading your bill" to settle)
    await page
      .waitForFunction(
        () => {
          const onForm = Boolean(document.getElementById('captchaImage'));
          if (onForm) return true;
          const text = document.body?.innerText || '';
          const loadingVisible = [...document.querySelectorAll('*')].some(
            (el) =>
              el.children.length === 0 &&
              /loading your bill/i.test(el.textContent || '') &&
              getComputedStyle(el).display !== 'none' &&
              getComputedStyle(el).visibility !== 'hidden'
          );
          const hasAmount =
            /(?:payable\s*within\s*due\s*date|current\s*bill|grand\s*total)[\s\S]{0,120}\d[\d,]*/i.test(text);
          return !loadingVisible || hasAmount;
        },
        { timeout: 15000 }
      )
      .catch(() => {});
    await delay(1000);
    page.off('response', onResponse);
    page.off('pageerror', onPageError);

    const rendered = await page.evaluate(() => {
      const bodyText = document.body?.innerText || '';
      const html = document.documentElement?.outerHTML || '';
      const uaText = document.getElementById('ua')?.innerText?.trim() || '';
      const hasCaptchaForm = Boolean(document.getElementById('captchaImage'));
      const captchaValidator = document.getElementById('captchaValidator')?.innerText?.trim() || '';

      // Extract raw snippet around charge/date labels in innerText (context window)
      const lines = bodyText.split('\n').map((l) => l.trim()).filter(Boolean);
      const contextWindows = [];
      for (let i = 0; i < lines.length; i++) {
        if (/^(?:bill\s*month|due\s*date|current\s*bill|arrears|grand\s*total|payable\s*within|loading\s*your\s*bill)/i.test(lines[i])) {
          contextWindows.push(lines.slice(i, i + 4));
        }
      }

      const inlineScriptEndpoints = [...document.querySelectorAll('script:not([src])')]
        .map((s) => s.textContent || '')
        .join('\n')
        .match(/(?:fetch|ajax|\$\.(?:get|post|ajax)|open\s*\(|location)[^\n;]{0,120}/gi) || [];

      const canvases = [...document.querySelectorAll('canvas')].map((c) => ({
        id: c.id || '',
        cls: c.className || '',
        w: c.width,
        h: c.height
      }));
      return {
        url: location.href,
        title: document.title,
        bodyText,
        html,
        uaText,
        hasCaptchaForm,
        captchaValidator,
        canvases,
        contextWindows: contextWindows.slice(0, 12),
        inlineScriptEndpoints: inlineScriptEndpoints.slice(0, 8)
      };
    });

    if (
      rendered.hasCaptchaForm ||
      /invalid\s*captcha|incorrect\s*captcha|wrong\s*captcha|captcha.*match|captcha\s*is\s*required/i.test(
        rendered.uaText + ' ' + rendered.bodyText
      )
    ) {
      if (/bill\s*not\s*found|invalid\s*ref|no\s*record\s*found/i.test(rendered.uaText + ' ' + rendered.bodyText)) {
        return {
          status: 404,
          body: { ok: false, message: rendered.uaText || 'IESCO bill not found for this reference number' }
        };
      }
      await waitForImgReady(page, '#captchaImage').catch(() => {});
      const captchaDataUrl = await screenshotElementDataUrl(page, '#captchaImage').catch(() => '');
      if (captchaDataUrl) {
        keepAliveOnRetry = true;
        await browser.disconnect();
        return {
          status: 200,
          body: {
            ok: false,
            needsCaptcha: true,
            retry: true,
            provider: 'iesco',
            officialUrl: 'https://bill.pitc.com.pk/iescobill',
            sessionToken: encodeSession({ provider: 'iesco', mode: 'browser', sessionId }),
            captchaDataUrl,
            message: rendered.uaText || 'Incorrect CAPTCHA. Please try again.'
          }
        };
      }
    }

    const parsedText = parseIescoBillText(rendered.bodyText);
    const parsedHtml = parseIescoBillHtml(rendered.html);
    const amount = parsedText.amount ?? parsedHtml.amount;
    const billMonth = parsedText.billMonth || parsedHtml.billMonth;
    const due = parsedText.due || parsedHtml.due;

    if (amount === null || amount <= 0 || !billMonth) {
      const safeWindows = rendered.contextWindows.map((win) =>
        win.map((l) => l.replace(/\b\d{10,14}\b/g, '<REF>').replace(/\s+/g, ' ').trim())
      );

      return {
        status: 502,
        body: {
          ok: false,
          message: `Rendered IESCO page missing bill values: ${JSON.stringify({
            path: new URL(rendered.url).pathname,
            networkLogs: networkLogs.slice(0, 12),
            pageErrors: pageErrors.slice(0, 4),
            contextWindows: safeWindows,
            inlineApi: rendered.inlineScriptEndpoints.map((s) => s.replace(/\b\d{10,14}\b/g, '<REF>'))
          }).slice(0, 1500)}`
        }
      };
    }

    if (!allowLatest && billMonth !== month) {
      return {
        status: 409,
        body: {
          ok: false,
          message: `Latest IESCO bill is for ${billMonth}, not ${month}`,
          billMonth
        }
      };
    }

    return {
      status: 200,
      body: {
        ok: true,
        provider: 'iesco',
        month: allowLatest ? month : billMonth,
        invoiceMonth: billMonth,
        amount,
        due,
        paymentStatus: '',
        source: 'IESCO Web Bill (Browser Rendered)'
      }
    };
  } finally {
    if (!keepAliveOnRetry) {
      await browser.close().catch(() => {});
    }
  }
}

export async function verifySngplInBrowser({
  account,
  month,
  allowLatest = false,
  sessionId,
  captcha,
  env,
  client = null,
  encodeSession,
  parseSngplBillText,
  parseSngplBillHtml,
  parseSngplBillDetails,
  resolveMonthlyAmount,
  parseBillingMonth
}) {
  const pup = await resolvePuppeteerClient(client);
  let browser;
  try {
    browser = await pup.connect(env.MYBROWSER, sessionId);
  } catch {
    return {
      status: 200,
      body: await initBrowserCaptchaSession({ provider: 'sngpl', env, client: pup, encodeSession }).then((r) => ({
        ...r,
        retry: true,
        message: 'Browser session expired. Please enter the new CAPTCHA.'
      }))
    };
  }

  let keepAliveOnRetry = false;
  try {
    const page = await getActivePage(browser);
    const consumer = account.replace(/[^0-9]/g, '');

    let dialogMsg = '';
    const onDialog = async (dialog) => {
      dialogMsg = dialog.message();
      await dialog.dismiss().catch(() => {});
    };
    page.on('dialog', onDialog);

    const viewbillPromise = page
      .waitForResponse((res) => res.url().includes('/viewbill'), { timeout: 20000 })
      .catch(() => null);
    let popupSettled = null;
    const popupPromise = new Promise((resolve) => {
      const timer = setTimeout(() => resolve(null), 10000);
      page.once('popup', (p) => {
        clearTimeout(timer);
        popupSettled = p;
        resolve(p);
      });
    });

    await page.waitForSelector('#consumer', { timeout: 10000 });
    await page.$eval('#consumer', (el) => {
      el.value = '';
    });
    await page.type('#consumer', consumer);

    await page.$eval('#txtCaptcha', (el) => {
      el.value = '';
    });
    await page.type('#txtCaptcha', captcha.trim());

    await page.click('#frmDomesticConsumNo button[type="submit"], #frmDomesticConsumNo .submit');

    const viewbillRes = await viewbillPromise;
    await delay(600);
    const viewbillText = viewbillRes ? (await viewbillRes.text().catch(() => '')).trim() : '';
    const errMsg = dialogMsg || (/invalid\s*captcha|bill is not available|incorrect consumer|login required/i.test(viewbillText) ? viewbillText : '');
    let popup = popupSettled;
    if (!popup && !errMsg) {
      popup = await Promise.race([popupPromise, delay(4000).then(() => null)]);
    }
    if (!popup && !errMsg && typeof browser.pages === 'function') {
      const allPages = await browser.pages().catch(() => []);
      popup = allPages.find((p) => p !== page) || null;
    }
    page.off('dialog', onDialog);

    if (/invalid\s*captcha/i.test(errMsg)) {
      const prevSrc = await page.$eval('#captchaimg', (img) => img.src).catch(() => '');
      const nextUrl = `/captcha-image.jpg?rand=${Date.now()}`;
      await page.$eval(
        '#captchaimg',
        (img, url) => {
          img.src = url;
        },
        nextUrl
      ).catch(() => {});
      await page
        .waitForFunction(
          (oldSrc) => {
            const img = document.getElementById('captchaimg');
            return img && img.src !== oldSrc && img.complete && img.naturalWidth > 0;
          },
          { timeout: 8000 },
          prevSrc
        )
        .catch(() => delay(600));
      const captchaDataUrl = await screenshotElementDataUrl(page, '#captchaimg').catch(() => '');
      if (captchaDataUrl) {
        keepAliveOnRetry = true;
        await browser.disconnect();
        return {
          status: 200,
          body: {
            ok: false,
            needsCaptcha: true,
            retry: true,
            provider: 'sngpl',
            officialUrl: 'https://www.sngpl.com.pk/login.jsp?mdids=85',
            sessionToken: encodeSession({ provider: 'sngpl', mode: 'browser', sessionId }),
            captchaDataUrl,
            message: 'Incorrect CAPTCHA (SNGPL is case-sensitive). Please try again.'
          }
        };
      }
    }

    if (/bill is not available|incorrect consumer/i.test(errMsg)) {
      return { status: 404, body: { ok: false, message: errMsg } };
    }
    if (/login required/i.test(errMsg)) {
      return { status: 403, body: { ok: false, message: errMsg } };
    }

    let renderedText = '';
    let renderedHtml = '';
    if (popup) {
      if (typeof popup.waitForFunction === 'function') {
        await popup
          .waitForFunction(() => (document.body?.innerText || '').trim().length > 20, { timeout: 5000 })
          .catch(() => delay(500));
      } else {
        await delay(500);
      }
      const popData = await popup
        .evaluate(() => ({
          text: document.body?.innerText || '',
          html: document.documentElement?.outerHTML || ''
        }))
        .catch(() => ({ text: '', html: '' }));
      if (popData.text && popData.text.trim().length > 20) {
        renderedText = popData.text;
      }
      if (popData.html && popData.html.trim().length > 20) {
        renderedHtml = popData.html;
      }
    }

    const parseDetails =
      typeof parseSngplBillDetails === 'function'
        ? parseSngplBillDetails
        : (src) =>
            /<[a-z][\s\S]*>/i.test(String(src || ''))
              ? parseSngplBillHtml(src)
              : parseSngplBillText(src);

    // Prefer structured HTML sources first so partial innerText fallback (e.g. currentBill only)
    // never overrides Payable Within Due Date or Due Date extracted from HTML tables.
    const candidates = [
      renderedHtml ? parseDetails(renderedHtml) : null,
      viewbillText && viewbillText !== renderedHtml ? parseDetails(viewbillText) : null,
      renderedText ? parseDetails(renderedText) : null
    ].filter(Boolean);

    const primaryPayable = candidates.find(
      (c) => c.payableWithinDueDate !== null && c.payableWithinDueDate !== undefined
    );
    const payableWithinDueDate = primaryPayable?.payableWithinDueDate ?? null;
    const arrears = primaryPayable
      ? (primaryPayable.arrears ?? 0)
      : (candidates.find((c) => typeof c.arrears === 'number' && c.arrears > 0)?.arrears ?? 0);
    const currentBill =
      candidates.find((c) => c.currentBill !== null && c.currentBill !== undefined)?.currentBill ?? null;
    const payableAfterDueDate =
      candidates.find((c) => c.payableAfterDueDate !== null && c.payableAfterDueDate !== undefined)
        ?.payableAfterDueDate ?? null;
    const explicitLps =
      candidates.find((c) => c.latePaymentSurcharge !== null && c.latePaymentSurcharge !== undefined)
        ?.latePaymentSurcharge ?? null;
    const latePaymentSurcharge =
      explicitLps !== null
        ? explicitLps
        : payableWithinDueDate !== null && payableAfterDueDate !== null && payableAfterDueDate >= payableWithinDueDate
          ? Math.round((payableAfterDueDate - payableWithinDueDate + Number.EPSILON) * 100) / 100
          : null;

    const computeMonthly =
      typeof resolveMonthlyAmount === 'function'
        ? resolveMonthlyAmount
        : ({ payableAmt, currentAmt, arrearsAmt }) => {
            const arr = arrearsAmt ?? 0;
            if (payableAmt !== null && payableAmt > arr) return Math.round((payableAmt - arr + Number.EPSILON) * 100) / 100;
            if (payableAmt !== null && payableAmt > 0 && arr === 0) return payableAmt;
            if (currentAmt !== null && currentAmt > 0) return currentAmt;
            return null;
          };

    const resolvedAmount = computeMonthly({
      payableAmt: payableWithinDueDate,
      grandAmt: null,
      currentAmt: currentBill,
      arrearsAmt: arrears
    });
    const amount = resolvedAmount ?? candidates.find((c) => c.amount !== null && c.amount !== undefined)?.amount ?? null;
    const due = candidates.map((c) => c.due).find(Boolean) || '';
    const billMonth =
      candidates.map((c) => c.billMonth).find(Boolean) ||
      (typeof parseBillingMonth === 'function' && due ? parseBillingMonth(due) : '');

    if (amount === null || amount <= 0 || !billMonth) {
      const redactedLines = (renderedText || (renderedHtml || viewbillText).replace(/<[^>]+>/g, ' '))
        .split(/\n+/)
        .map((l) => l.replace(/\b\d{10,14}\b/g, '<REF>').replace(/\s+/g, ' ').trim())
        .filter((l) => l && /month|due|payable|current|arrear|gas|bill/i.test(l))
        .slice(0, 20);

      return {
        status: 502,
        body: {
          ok: false,
          message: `Rendered SNGPL page missing bill values: ${JSON.stringify({
            hadPopup: Boolean(popup),
            dialogMsg,
            viewbillLen: viewbillText.length,
            redactedLines
          }).slice(0, 1200)}`
        }
      };
    }

    if (!allowLatest && billMonth !== month) {
      return {
        status: 409,
        body: {
          ok: false,
          message: `Latest SNGPL bill is for ${billMonth}, not ${month}`,
          billMonth
        }
      };
    }

    return {
      status: 200,
      body: {
        ok: true,
        provider: 'sngpl',
        month: allowLatest ? month : billMonth,
        invoiceMonth: billMonth,
        amount,
        due,
        paymentStatus: '',
        breakdown: {
          currentBill,
          arrears,
          payableWithinDueDate,
          payableAfterDueDate,
          latePaymentSurcharge
        },
        source: 'SNGPL Official Bill (Browser Rendered)'
      }
    };
  } finally {
    if (!keepAliveOnRetry) {
      await browser.close().catch(() => {});
    }
  }
}
