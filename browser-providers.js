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

const SNGPL_LOGIN_URL = 'https://www.sngpl.com.pk/login.jsp?mdids=85';
const SNGPL_HOME_URL = 'https://www.sngpl.com.pk/';
const SNGPL_NAV_TIMEOUT_MS = 22000;
const SNGPL_RETRY_TIMEOUT_MS = 18000;
const SNGPL_ELEMENT_TIMEOUT_MS = 10000;
const SNGPL_BLOCKED_HOST_RE =
  /(?:^|\.)(?:google-analytics\.com|googletagmanager\.com|doubleclick\.net|googlesyndication\.com|googleadservices\.com|facebook\.net|facebook\.com|connect\.facebook\.net|twitter\.com|x\.com|youtube\.com|youtu\.be|vimeo\.com|fonts\.googleapis\.com|fonts\.gstatic\.com|cdnjs\.cloudflare\.com|addthis\.com|tawk\.to|hotjar\.com|clarity\.ms)$/i;
const SNGPL_BLOAT_ASSET_RE =
  /(?:mmenu|owl\.carousel|waypoints|animate\.css|aos\.css|slick\.css|all\.min\.js|bootstrap5\.3\.3\.bundle|popper\.min\.js|Userlogin_script\.js)/i;
const TRANSIENT_NAV_ERR_RE =
  /Navigation timeout|TimeoutError|ERR_ABORTED|ERR_TIMED_OUT|ERR_CONNECTION_RESET|ERR_CONNECTION_CLOSED|ERR_NETWORK_CHANGED|ERR_FAILED/i;

async function waitForImgReady(page, selector, timeout = 15000) {
  await page.waitForSelector(selector, { visible: true, timeout });
  await page.waitForFunction(
    (sel) => {
      const img = document.querySelector(sel);
      return Boolean(img && img.complete && img.naturalWidth > 0);
    },
    { timeout },
    selector
  );
}

async function screenshotElementDataUrl(page, selector) {
  const el = await page.$(selector);
  if (!el) throw new Error(`Element ${selector} not found`);
  const base64 = await el.screenshot({ encoding: 'base64' });
  return `data:image/png;base64,${base64}`;
}

async function safeCloseBrowser(browser) {
  if (!browser) return;
  let closeTimer;
  let closed = false;
  try {
    await Promise.race([
      Promise.resolve()
        .then(() => browser.close?.())
        .then(() => {
          closed = true;
        })
        .catch(() => {
          closed = true;
        }),
      new Promise((resolve) => {
        closeTimer = setTimeout(resolve, 3000);
      })
    ]);
  } finally {
    if (closeTimer) clearTimeout(closeTimer);
  }
  if (!closed) {
    await browser.disconnect?.().catch(() => {});
  }
}

async function attachSngplRequestFilter(page) {
  if (!page || typeof page.setRequestInterception !== 'function') {
    return async () => {};
  }
  const onRequest = (req) => {
    const reqUrl = typeof req.url === 'function' ? req.url() : '';
    if (!reqUrl || reqUrl.startsWith('data:') || reqUrl.startsWith('blob:')) {
      Promise.resolve(req.continue()).catch(() => {});
      return;
    }
    let host = '';
    try {
      host = new URL(reqUrl).hostname;
    } catch {
      host = '';
    }
    if (host && SNGPL_BLOCKED_HOST_RE.test(host)) {
      Promise.resolve(req.abort('blockedbyclient')).catch(() => {});
      return;
    }
    if (SNGPL_BLOAT_ASSET_RE.test(reqUrl)) {
      Promise.resolve(req.abort('blockedbyclient')).catch(() => {});
      return;
    }
    const type = typeof req.resourceType === 'function' ? req.resourceType() : '';
    if (type === 'font' || type === 'media' || type === 'texttrack' || type === 'eventsource' || type === 'websocket' || type === 'manifest') {
      Promise.resolve(req.abort('blockedbyclient')).catch(() => {});
      return;
    }
    if (type === 'image' && !/captcha/i.test(reqUrl)) {
      Promise.resolve(req.abort('blockedbyclient')).catch(() => {});
      return;
    }
    Promise.resolve(req.continue()).catch(() => {});
  };

  await page.setRequestInterception(true).catch(() => {});
  page.on('request', onRequest);
  return async () => {
    page.off?.('request', onRequest);
    await page.setRequestInterception(false).catch(() => {});
  };
}

async function hasSngplLoginDom(page) {
  if (!page || typeof page.evaluate !== 'function') return false;
  return page
    .evaluate(() => Boolean(document.querySelector('#consumer') && document.querySelector('#txtCaptcha') && document.querySelector('#captchaimg')))
    .catch(() => false);
}

async function waitForSngplLoginElements(page) {
  await page.waitForSelector('#consumer', { timeout: 8000 });
  if (typeof page.waitForSelector === 'function') {
    await page.waitForSelector('#txtCaptcha', { timeout: 8000 });
  }
  await waitForImgReady(page, '#captchaimg', SNGPL_ELEMENT_TIMEOUT_MS);
}

async function navigateSngplLoginPage(browser, initialPage) {
  let activePage = initialPage;
  let detachFilter = await attachSngplRequestFilter(activePage);

  try {
    try {
      await activePage.goto(SNGPL_LOGIN_URL, {
        waitUntil: 'domcontentloaded',
        timeout: SNGPL_NAV_TIMEOUT_MS
      });
    } catch (navErr) {
      if (await hasSngplLoginDom(activePage)) {
        return { page: activePage, detachFilter };
      }
      if (!TRANSIENT_NAV_ERR_RE.test(String(navErr?.message || ''))) {
        throw navErr;
      }

      // Single controlled retry for transient SNGPL navigation timeouts/resets
      await delay(300);
      if (/ERR_ABORTED/i.test(String(navErr?.message || ''))) {
        await activePage
          .goto(SNGPL_HOME_URL, { waitUntil: 'domcontentloaded', timeout: 8000 })
          .catch(() => {});
        try {
          await activePage.goto(SNGPL_LOGIN_URL, {
            waitUntil: 'domcontentloaded',
            timeout: SNGPL_RETRY_TIMEOUT_MS
          });
        } catch (retryErr) {
          if (!(await hasSngplLoginDom(activePage))) throw retryErr;
        }
      } else {
        if (typeof browser.newPage === 'function') {
          const prevPage = activePage;
          const prevDetach = detachFilter;
          const freshPage = await browser.newPage();
          await freshPage.setCacheEnabled?.(false).catch(() => {});
          await freshPage.setUserAgent?.(DESKTOP_UA).catch(() => {});
          await freshPage.setViewport?.({ width: 1280, height: 900 }).catch(() => {});
          await prevDetach().catch(() => {});
          await prevPage.close?.().catch(() => {});
          activePage = freshPage;
          detachFilter = await attachSngplRequestFilter(activePage);
        }
        try {
          await activePage.goto(SNGPL_LOGIN_URL, {
            waitUntil: 'domcontentloaded',
            timeout: SNGPL_RETRY_TIMEOUT_MS
          });
        } catch (retryErr) {
          if (!(await hasSngplLoginDom(activePage))) throw retryErr;
        }
      }
    }

    await waitForSngplLoginElements(activePage);
    return { page: activePage, detachFilter };
  } catch (err) {
    await detachFilter().catch(() => {});
    throw err;
  }
}

export async function closeBrowserSession(env, sessionId, client = null) {
  if (!env?.MYBROWSER || !sessionId) return;
  try {
    const pup = await resolvePuppeteerClient(client);
    const browser = await pup.connect(env.MYBROWSER, sessionId);
    await safeCloseBrowser(browser);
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
  const keepAliveMs = provider === 'sngpl' ? 180_000 : 300_000;
  const browser = await pup.launch(env.MYBROWSER, { keep_alive: keepAliveMs });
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
      const { page: readyPage, detachFilter } = await navigateSngplLoginPage(browser, page);
      let captchaDataUrl;
      try {
        captchaDataUrl = await screenshotElementDataUrl(readyPage, '#captchaimg');
      } finally {
        await detachFilter().catch(() => {});
      }
      await browser.disconnect();
      return {
        ok: false,
        needsCaptcha: true,
        provider: 'sngpl',
        officialUrl: SNGPL_LOGIN_URL,
        sessionToken: encodeSession({ provider: 'sngpl', mode: 'browser', sessionId }),
        captchaDataUrl
      };
    }

    throw new Error(`Unsupported browser provider: ${provider}`);
  } catch (err) {
    await safeCloseBrowser(browser);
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
    await safeCloseBrowser(browser);
    return initBrowserCaptchaSession({ provider, env, client: pup, encodeSession });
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
    let popupTimer = null;
    const onPopup = (p) => {
      if (popupTimer) {
        clearTimeout(popupTimer);
        popupTimer = null;
      }
      popupSettled = p;
      popupResolve?.(p);
    };
    let popupResolve = null;
    const popupPromise = new Promise((resolve) => {
      popupResolve = resolve;
      popupTimer = setTimeout(() => {
        popupTimer = null;
        page.off?.('popup', onPopup);
        resolve(null);
      }, 10000);
      page.once('popup', onPopup);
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
      let waitTimer = null;
      const waitMs = /<table|payable|current\s*(?:gas\s*)?(?:bill|charges)/i.test(viewbillText) ? 1500 : 4000;
      popup = await Promise.race([
        popupPromise,
        new Promise((resolve) => {
          waitTimer = setTimeout(() => resolve(null), waitMs);
        })
      ]);
      if (waitTimer) clearTimeout(waitTimer);
    }
    if (popupTimer) {
      clearTimeout(popupTimer);
      popupTimer = null;
    }
    page.off?.('popup', onPopup);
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
      let evalTimer = null;
      const popData = await Promise.race([
        popup
          .evaluate(() => ({
            text: document.body?.innerText || '',
            html: document.documentElement?.outerHTML || ''
          }))
          .catch(() => ({ text: '', html: '' })),
        new Promise((resolve) => {
          evalTimer = setTimeout(() => resolve({ text: '', html: '' }), 3000);
        })
      ]);
      if (evalTimer) clearTimeout(evalTimer);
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
      await safeCloseBrowser(browser);
    }
  }
}
