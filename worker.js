import {
  initBrowserCaptchaSession,
  refreshBrowserCaptchaSession,
  verifyIescoInBrowser,
  verifySngplInBrowser,
  closeBrowserSession
} from './browser-providers.js';

const PROVIDERS = new Set(['iesco', 'sngpl', 'nayatel', 'rwasa']);
const FIREBASE_PROJECT_ID = 'hisab-book-33f62';
const FIREBASE_JWK_URL =
  'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const DEFAULT_ALLOWED_ORIGINS = new Set([
  'https://softwork-05.github.io',
  'http://127.0.0.1:8787',
  'http://localhost:8787'
]);
const jwkCacheByFetcher = new WeakMap();

const MONTHS = {
  jan: '01', january: '01',
  feb: '02', february: '02',
  mar: '03', march: '03',
  apr: '04', april: '04',
  may: '05',
  jun: '06', june: '06',
  jul: '07', july: '07',
  aug: '08', august: '08',
  sep: '09', sept: '09', september: '09',
  oct: '10', october: '10',
  nov: '11', november: '11',
  dec: '12', december: '12'
};

function reply(body, status = 200) {
  return Response.json(body, {
    status,
    headers: { 'Cache-Control': 'no-store' }
  });
}

function bytesToBase64(bytes) {
  let binary = '';
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary);
}

function encodeSession(obj) {
  const json = JSON.stringify(obj);
  const bytes = new TextEncoder().encode(json);
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeSession(token) {
  if (typeof token !== 'string' || !token) return null;
  try {
    const padded = token.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((token.length + 3) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
}

function base64UrlToUint8Array(segment) {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((segment.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function resolveCors(request, url, env) {
  const origin = request.headers.get('Origin');
  if (!origin) return { allowed: true, headers: {} };

  const allowedSet = new Set(DEFAULT_ALLOWED_ORIGINS);
  allowedSet.add(url.origin);
  if (typeof env?.ALLOWED_ORIGINS === 'string') {
    for (const raw of env.ALLOWED_ORIGINS.split(',')) {
      const cleaned = raw.trim().replace(/\/+$/, '');
      if (cleaned) allowedSet.add(cleaned);
    }
  }

  const isLocalDevOrigin = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
  if (!allowedSet.has(origin) && !isLocalDevOrigin) {
    return { allowed: false, headers: { Vary: 'Origin' } };
  }

  return {
    allowed: true,
    headers: {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Max-Age': '86400',
      Vary: 'Origin'
    }
  };
}

function withCorsHeaders(res, headers) {
  if (!headers || !Object.keys(headers).length) return res;
  const next = new Headers(res.headers);
  for (const [k, v] of Object.entries(headers)) next.set(k, v);
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers: next
  });
}

async function getFirebaseJwks(fetcher, forceRefresh = false) {
  const nowMs = Date.now();
  const cached = jwkCacheByFetcher.get(fetcher);
  if (!forceRefresh && cached && cached.expiresAt > nowMs && Array.isArray(cached.keys)) {
    return cached.keys;
  }

  const res = await fetcher(FIREBASE_JWK_URL, {
    headers: { Accept: 'application/json' }
  });
  if (!res.ok) {
    throw new Error(`Unable to fetch Firebase verification keys (HTTP ${res.status})`);
  }
  const body = await res.json();
  const keys = Array.isArray(body?.keys) ? body.keys : [];
  if (!keys.length) {
    throw new Error('Firebase JWK endpoint returned no public keys');
  }

  const cacheControl = res.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const maxAgeSec = maxAgeMatch ? Math.min(Math.max(Number(maxAgeMatch[1]), 60), 86400) : 3600;
  jwkCacheByFetcher.set(fetcher, { keys, expiresAt: nowMs + maxAgeSec * 1000 });
  return keys;
}

async function verifyFirebaseIdToken(token, env, fetcher, nowFn) {
  if (typeof token !== 'string' || !token.trim()) {
    return { ok: false, message: 'Missing Firebase authentication token' };
  }

  const parts = token.trim().split('.');
  if (parts.length !== 3) {
    return { ok: false, message: 'Malformed authentication token' };
  }

  let header;
  let payload;
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(parts[1])));
  } catch {
    return { ok: false, message: 'Unreadable authentication token' };
  }

  if (header?.alg !== 'RS256' || typeof header?.kid !== 'string' || !header.kid) {
    return { ok: false, message: 'Unsupported token algorithm' };
  }

  const projectId = (typeof env?.FIREBASE_PROJECT_ID === 'string' && env.FIREBASE_PROJECT_ID.trim()) || FIREBASE_PROJECT_ID;
  const expectedIssuer = `https://securetoken.google.com/${projectId}`;
  const nowSec = Math.floor(nowFn().getTime() / 1000);

  if (
    payload?.aud !== projectId ||
    payload?.iss !== expectedIssuer ||
    typeof payload?.sub !== 'string' ||
    !payload.sub ||
    payload.sub.length > 128 ||
    typeof payload?.exp !== 'number' ||
    payload.exp <= nowSec ||
    typeof payload?.iat !== 'number' ||
    payload.iat > nowSec + 300 ||
    typeof payload?.auth_time !== 'number' ||
    payload.auth_time > nowSec + 300
  ) {
    return { ok: false, message: 'Expired or invalid Firebase token claims' };
  }

  let keys;
  try {
    keys = await getFirebaseJwks(fetcher, false);
  } catch (err) {
    return { ok: false, message: err.message };
  }

  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    try {
      keys = await getFirebaseJwks(fetcher, true);
      jwk = keys.find((k) => k.kid === header.kid);
    } catch (err) {
      return { ok: false, message: err.message };
    }
  }

  if (!jwk) {
    return { ok: false, message: 'Unknown Firebase signing key' };
  }

  try {
    const key = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const dataBytes = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const sigBytes = base64UrlToUint8Array(parts[2]);
    const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sigBytes, dataBytes);
    if (!valid) {
      return { ok: false, message: 'Invalid Firebase token signature' };
    }
  } catch {
    return { ok: false, message: 'Failed to verify Firebase token signature' };
  }

  return {
    ok: true,
    uid: payload.sub,
    email: typeof payload.email === 'string' ? payload.email : '',
    idToken: token.trim()
  };
}

function decodeFirestoreValue(val) {
  if (!val || typeof val !== 'object') return undefined;
  if ('stringValue' in val) return val.stringValue;
  if ('booleanValue' in val) return Boolean(val.booleanValue);
  if ('integerValue' in val) return Number(val.integerValue);
  if ('doubleValue' in val) return Number(val.doubleValue);
  if ('nullValue' in val) return null;
  if ('timestampValue' in val) return val.timestampValue;
  if ('arrayValue' in val) {
    const arr = Array.isArray(val.arrayValue?.values) ? val.arrayValue.values : [];
    return arr.map(decodeFirestoreValue);
  }
  if ('mapValue' in val) {
    return decodeFirestoreFields(val.mapValue?.fields || {});
  }
  return undefined;
}

function decodeFirestoreFields(fields = {}) {
  const out = {};
  for (const [k, v] of Object.entries(fields || {})) {
    out[k] = decodeFirestoreValue(v);
  }
  return out;
}

export function isAuthorizedFinancialHouseholdMember(hh, uid, email = '') {
  if (!hh || typeof hh !== 'object' || !uid) return false;
  const memberRole = String(hh.members?.[uid]?.role || hh.memberRoles?.[uid] || '').toLowerCase();
  const isViewer = Array.isArray(hh.viewerIds) && hh.viewerIds.includes(uid);
  if (memberRole === 'father' || isViewer) return false;

  if (hh.ownerUid && hh.ownerUid === uid) return true;

  const isMember = Array.isArray(hh.memberIds) && hh.memberIds.includes(uid);
  if (hh.ownerUid) {
    return isMember && (!memberRole || memberRole === 'owner' || memberRole === 'cousin');
  }

  // Legacy un-migrated household compatibility (strictly matching firestore.rules isLegacyOwnerData)
  const cleanEmail = String(email || '').trim().toLowerCase();
  if (hh.ownerId === uid || hh.createdBy === uid || hh.createdByUid === uid || hh.adminUid === uid) {
    return true;
  }
  if (cleanEmail && String(hh.ownerEmail || '').trim().toLowerCase() === cleanEmail) {
    return true;
  }
  const hasExplicitOwner = Boolean(
    (typeof hh.ownerId === 'string' && hh.ownerId) ||
      (typeof hh.createdBy === 'string' && hh.createdBy) ||
      (typeof hh.createdByUid === 'string' && hh.createdByUid) ||
      (typeof hh.adminUid === 'string' && hh.adminUid) ||
      (typeof hh.ownerEmail === 'string' && hh.ownerEmail.trim())
  );
  if (!hasExplicitOwner && (memberRole === 'owner' || memberRole === 'admin')) {
    return true;
  }
  if (isMember && (!memberRole || memberRole === 'owner' || memberRole === 'cousin' || memberRole === 'admin')) {
    return true;
  }
  return false;
}

async function authorizeHouseholdBillFetch({ householdId, idToken, uid, email, env, fetcher }) {
  const projectId =
    (typeof env?.FIREBASE_PROJECT_ID === 'string' && env.FIREBASE_PROJECT_ID.trim()) || FIREBASE_PROJECT_ID;
  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    projectId
  )}/databases/(default)/documents/households/${encodeURIComponent(householdId)}`;

  let res;
  try {
    res = await fetcher(url, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${idToken}`,
        Accept: 'application/json'
      }
    });
  } catch (err) {
    return { ok: false, status: 502, message: `Unable to verify household authorization: ${err.message}` };
  }

  if (res.status === 401 || res.status === 403 || res.status === 404) {
    return {
      ok: false,
      status: 403,
      message: 'Viewer accounts or non-members are not authorized to fetch utility bills'
    };
  }
  if (!res.ok) {
    return {
      ok: false,
      status: 502,
      message: `Household authorization check failed (HTTP ${res.status})`
    };
  }

  let docJson;
  try {
    docJson = await res.json();
  } catch {
    return { ok: false, status: 502, message: 'Invalid household authorization response' };
  }

  const hhData = decodeFirestoreFields(docJson?.fields || {});
  if (!isAuthorizedFinancialHouseholdMember(hhData, uid, email)) {
    return {
      ok: false,
      status: 403,
      message: 'Only verified Owner or Cousin household members are authorized to fetch utility bills'
    };
  }

  return { ok: true, household: hhData };
}

function extractCookies(res) {
  const list = typeof res.headers.getSetCookie === 'function'
    ? res.headers.getSetCookie()
    : [res.headers.get('set-cookie')].filter(Boolean);
  const map = new Map();
  for (const raw of list) {
    const pair = raw.split(';')[0].trim();
    const eq = pair.indexOf('=');
    if (eq > 0) map.set(pair.slice(0, eq), pair.slice(eq + 1));
  }
  return [...map.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

function extractHiddenInput(html, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const m =
    html.match(new RegExp(`<input[^>]*name=["']${escaped}["'][^>]*value=["']([^"']*)["']`, 'i')) ||
    html.match(new RegExp(`<input[^>]*value=["']([^"']*)["'][^>]*name=["']${escaped}["']`, 'i'));
  return m ? m[1] : '';
}

function stripHtmlToText(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(tr|p|div|li|td|th|dt|dd|h[1-6]|section|article|br)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;|&#160;/gi, ' ')
    .replace(/&ndash;|&mdash;/gi, '-')
    .replace(/&amp;/gi, '&')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n+/g, '\n');
}

function stripNonAsciiLabelNoise(s) {
  return String(s || '')
    .replace(/[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF]+/g, '')
    .trim();
}

function cleanCellText(cellHtml) {
  return cellHtml
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<br\s*\/?>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;|&#160;/gi, ' ')
    .replace(/&ndash;|&mdash;/gi, '-')
    .replace(/&amp;/gi, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

function isTaxCertificateBlock(text) {
  return /CERTIFICATE\s+OF\s+COLLECTION\s+OF\s+TAX|Income\s+Tax\s+Rs\.|Gross\s+Bill\s+Rs\./i.test(text);
}

function isExplicitTaxCertificateBlock(text) {
  return /CERTIFICATE\s+OF\s+COLLECTION\s+OF\s+TAX/i.test(text);
}

function extractTables(html, { skipTaxCertificate = true } = {}) {
  // Peel tables from innermost outward so outer tables retain their own rows without losing nested tables
  const tables = [];
  let working = html;
  const innerRe = /<table\b[^>]*>((?:(?!<table\b)[\s\S])*?)<\/table>/gi;
  let guard = 0;
  const shouldSkip = skipTaxCertificate ? isTaxCertificateBlock : isExplicitTaxCertificateBlock;
  while (guard++ < 60) {
    let found = false;
    working = working.replace(innerRe, (_full, inner) => {
      found = true;
      if (!shouldSkip(inner)) tables.push(inner);
      return ' ';
    });
    if (!found) break;
  }
  if (tables.length) return tables;
  return shouldSkip(html) ? [] : [html];
}

function isUnitOrNoiseCell(s) {
  const clean = String(s || '').trim();
  if (!clean) return true;
  return /^(?:[:\-*=.,/\\|]+|\(?\s*(?:rs\.?|pkr|rupees|dd[-/.]mm[-/.]yy(?:yy)?|mm[-/.]yy(?:yy)?|amount|date)\s*\)?)$/i.test(
    clean
  );
}

function cleanCellLines(cellHtml) {
  return cellHtml
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|li|h[1-6])>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;|&#160;/gi, ' ')
    .replace(/&ndash;|&mdash;/gi, '-')
    .replace(/&amp;/gi, '&')
    .split('\n')
    .map((line) => stripNonAsciiLabelNoise(line).replace(/\s+/g, ' ').trim())
    .filter(Boolean);
}

function extractTableCellTexts(html, options = {}) {
  const blocks = extractTables(html, options);
  const cells = [];
  const pairs = [];
  const prefixLabelFragRe = /^(?:payable\s+within|payable\s+after|amount\s+payable|current\s+gas|billing|due|late\s+payment)$/i;
  for (const block of blocks) {
    const cellMatches = [...block.matchAll(/<t[dh]\b[^>]*>([\s\S]*?)<\/t[dh]>/gi)];
    for (const cm of cellMatches) {
      const inner = cm[1];
      if (/<table\b/i.test(inner)) continue;
      const lines = cleanCellLines(inner);
      if (!lines.length) continue;
      const joined = lines.join(' ');
      cells.push(joined);
      const rawMeaningful = lines.filter((l) => !isUnitOrNoiseCell(l));
      const meaningful = [];
      for (let i = 0; i < rawMeaningful.length; i++) {
        if (prefixLabelFragRe.test(rawMeaningful[i]) && i + 1 < rawMeaningful.length) {
          meaningful.push(`${rawMeaningful[i]} ${rawMeaningful[i + 1]}`);
          i++;
        } else {
          meaningful.push(rawMeaningful[i]);
        }
      }
      for (let i = 0; i < meaningful.length; i++) {
        if (i + 1 < meaningful.length) {
          pairs.push([meaningful[i], meaningful[i + 1]]);
        }
        const colonMatch = meaningful[i].match(/^([^:]{2,55}):\s*(.+)$/);
        if (colonMatch) {
          pairs.push([colonMatch[1].trim(), colonMatch[2].trim()]);
        }
      }
    }
  }
  return { cells, pairs };
}

export function extractTablePairs(html, options = {}) {
  const pairs = [];
  const blocks = extractTables(html, options);

  for (const block of blocks) {
    const grid = [];
    const trMatches = [...block.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi)];
    for (let r = 0; r < trMatches.length; r++) {
      if (!grid[r]) grid[r] = [];
      let c = 0;
      const cellMatches = [
        ...trMatches[r][1].matchAll(/<t[dh]\b([^>]*)>([\s\S]*?)<\/t[dh]>/gi)
      ];
      for (const cm of cellMatches) {
        while (grid[r][c] !== undefined) c++;
        const attrs = cm[1] || '';
        const csM = attrs.match(/\bcolspan\s*=\s*["']?(\d+)/i);
        const rsM = attrs.match(/\browspan\s*=\s*["']?(\d+)/i);
        const colspan = Math.min(Math.max(csM ? +csM[1] : 1, 1), 20);
        const rowspan = Math.min(Math.max(rsM ? +rsM[1] : 1, 1), 20);
        const val = stripNonAsciiLabelNoise(cleanCellText(cm[2]));

        for (let dr = 0; dr < rowspan; dr++) {
          if (!grid[r + dr]) grid[r + dr] = [];
          for (let dc = 0; dc < colspan; dc++) {
            grid[r + dr][c + dc] = val;
          }
        }
        c += colspan;
      }
    }

    for (let r = 0; r < grid.length; r++) {
      const row = grid[r] || [];
      for (let c = 0; c < row.length; c++) {
        const label = row[c];
        if (!label || isUnitOrNoiseCell(label)) continue;
        // Right neighbor (skip duplicate colspan cells & unit/noise cells like Rs., (DD-MM-YYYY))
        for (let nc = c + 1; nc < row.length; nc++) {
          const right = row[nc];
          if (right && right !== label && !isUnitOrNoiseCell(right)) {
            pairs.push([label, right]);
            break;
          }
        }
        // Downward neighbor (skip duplicate rowspan cells & unit/noise rows)
        for (let nr = r + 1; nr < grid.length; nr++) {
          const below = grid[nr]?.[c];
          if (below && below !== label && !isUnitOrNoiseCell(below)) {
            pairs.push([label, below]);
            break;
          }
        }
      }
    }
  }
  return pairs;
}

function findPairValue(pairs, labelRegexes, validate = (v) => Boolean(v)) {
  for (const re of labelRegexes) {
    for (const [k, v] of pairs) {
      if (re.test(k) && v && validate(v)) return v;
    }
  }
  return '';
}

function mergeCookies(existingCookieHeader, res) {
  const map = new Map();
  if (existingCookieHeader) {
    for (const part of existingCookieHeader.split(';')) {
      const pair = part.trim();
      const eq = pair.indexOf('=');
      if (eq > 0) map.set(pair.slice(0, eq), pair.slice(eq + 1));
    }
  }
  const fresh = extractCookies(res);
  if (fresh) {
    for (const part of fresh.split(';')) {
      const pair = part.trim();
      const eq = pair.indexOf('=');
      if (eq > 0) map.set(pair.slice(0, eq), pair.slice(eq + 1));
    }
  }
  return [...map.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

async function fetchWithCookies(url, init, initialCookies, fetcher) {
  let currentUrl = url;
  let cookies = initialCookies || '';
  let currentInit = {
    ...init,
    redirect: 'manual',
    headers: { ...(init.headers || {}), ...(cookies ? { Cookie: cookies } : {}) }
  };

  for (let hop = 0; hop < 5; hop++) {
    const res = await fetcher(currentUrl, currentInit);
    cookies = mergeCookies(cookies, res);
    const loc = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && loc) {
      currentUrl = new URL(loc, currentUrl).toString();
      currentInit = {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent': init.headers?.['User-Agent'] || 'Mozilla/5.0 (compatible; HisabBook/1.0)',
          ...(cookies ? { Cookie: cookies } : {}),
          Referer: url
        }
      };
      continue;
    }
    return { res, cookies, finalUrl: currentUrl };
  }
  throw new Error('Too many redirects');
}

export function parseAmount(value) {
  if (typeof value === 'number') {
    return Number.isFinite(value) && value >= 0 ? value : null;
  }
  if (typeof value !== 'string') return null;
  const cleaned = value
    .replace(/,/g, '')
    .replace(/\*/g, '')
    .replace(/rs\.?|pkr|rupees/gi, '')
    .replace(/\/-\s*$/g, '')
    .trim();
  if (!/^\d+(?:\.\d+)?$/.test(cleaned)) return null;
  const num = Number(cleaned);
  return Number.isFinite(num) && num >= 0 ? num : null;
}

export function redactStructure(value, depth = 0) {
  if (value === null) return 'null';
  if (Array.isArray(value)) {
    return value.length ? [redactStructure(value[0], depth + 1)] : [];
  }
  if (typeof value === 'object') {
    if (depth >= 2) return '{...}';
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactStructure(v, depth + 1);
    }
    return out;
  }
  if (typeof value === 'string') {
    return value.trim() === '' ? 'empty-string' : `string(${value.length})`;
  }
  return typeof value;
}

function roundCurrency(n) {
  return Math.round((Number(n || 0) + Number.EPSILON) * 100) / 100;
}

export function parseDateToISO(value) {
  if (typeof value !== 'string') return '';
  const raw = value.replace(/\*/g, '').replace(/\s+/g, ' ').trim();
  if (!raw) return '';

  const validYmd = (y, m, d) => {
    const yn = Number(y);
    const mn = Number(m);
    const dn = Number(d);
    return yn >= 1990 && yn <= 2100 && mn >= 1 && mn <= 12 && dn >= 1 && dn <= 31;
  };

  let m = raw.match(/^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})$/);
  if (m && validYmd(m[1], m[2], m[3])) {
    return `${m[1]}-${m[2].padStart(2, '0')}-${m[3].padStart(2, '0')}`;
  }

  m = raw.match(/^(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})$/);
  if (m && validYmd(m[3], m[2], m[1])) {
    return `${m[3]}-${m[2].padStart(2, '0')}-${m[1].padStart(2, '0')}`;
  }

  m = raw.match(/^(\d{1,2})[-/.](\d{1,2})[-/.](\d{2})$/);
  if (m) {
    const year = `20${m[3]}`;
    if (validYmd(year, m[2], m[1])) {
      return `${year}-${m[2].padStart(2, '0')}-${m[1].padStart(2, '0')}`;
    }
  }

  m = raw.match(/^(\d{1,2})[-\s]+([A-Za-z]+)[-\s,]+(\d{2,4})$/);
  if (m) {
    const mon = MONTHS[m[2].toLowerCase()];
    if (mon) {
      const year = m[3].length === 2 ? `20${m[3]}` : m[3];
      if (validYmd(year, mon, m[1])) {
        return `${year}-${mon}-${m[1].padStart(2, '0')}`;
      }
    }
  }

  m = raw.match(/^([A-Za-z]+)[-\s]+(\d{1,2})[-\s,]+(\d{2,4})$/);
  if (m) {
    const mon = MONTHS[m[1].toLowerCase()];
    if (mon) {
      const year = m[3].length === 2 ? `20${m[3]}` : m[3];
      if (validYmd(year, mon, m[2])) {
        return `${year}-${mon}-${m[2].padStart(2, '0')}`;
      }
    }
  }

  return '';
}

export function parseBillingMonth(value) {
  if (typeof value !== 'string') return '';
  const raw = value.trim();
  if (!raw) return '';

  let m = raw.match(/^(\d{4})[-/](\d{1,2})(?:[-/]\d{1,2})?$/);
  if (m && +m[2] >= 1 && +m[2] <= 12) {
    return `${m[1]}-${m[2].padStart(2, '0')}`;
  }

  m = raw.match(/^(\d{1,2})[-/](\d{4})$/);
  if (m && +m[1] >= 1 && +m[1] <= 12) {
    return `${m[2]}-${m[1].padStart(2, '0')}`;
  }

  m = raw.match(/^(\d{1,2})[-/](\d{2})$/);
  if (m && +m[1] >= 1 && +m[1] <= 12) {
    return `20${m[2]}-${m[1].padStart(2, '0')}`;
  }

  m = raw.match(/^(\d{1,2})[-/](\d{1,2})[-/](\d{4})$/);
  if (m && +m[2] >= 1 && +m[2] <= 12) {
    return `${m[3]}-${m[2].padStart(2, '0')}`;
  }

  m = raw.match(/^(20\d{2})(0[1-9]|1[0-2])$/);
  if (m) {
    return `${m[1]}-${m[2]}`;
  }

  // Handle formats like "Dec 2026", "Dec-2026", "NOV-DEC 2026", "15-Dec-2026"
  const monthTokens = [...raw.toLowerCase().matchAll(/\b([a-z]{3,9})\b/g)]
    .map((x) => MONTHS[x[1]])
    .filter(Boolean);
  const yearMatch = raw.match(/\b(20\d{2})\b/) || raw.match(/[-/\s](\d{2})$/);
  if (monthTokens.length && yearMatch) {
    const year = yearMatch[1].length === 2 ? `20${yearMatch[1]}` : yearMatch[1];
    const mon = monthTokens[monthTokens.length - 1];
    return `${year}-${mon}`;
  }

  return '';
}

function currentPktMonth(now = new Date()) {
  const pkt = new Date(now.getTime() + 5 * 60 * 60 * 1000);
  const year = pkt.getUTCFullYear();
  const month = String(pkt.getUTCMonth() + 1).padStart(2, '0');
  return `${year}-${month}`;
}

function parseNayatelCredentials(account, ntlnoInput) {
  const cleanNtl = typeof ntlnoInput === 'string' ? ntlnoInput.trim() : '';
  const cleanAccount = account.trim();

  if (cleanNtl) {
    return { userid: cleanAccount, ntlno: cleanNtl };
  }

  const parts = cleanAccount.split(/[/:,\s]+/).filter(Boolean);
  if (parts.length === 2) {
    return { userid: parts[0], ntlno: parts[1] };
  }

  return { userid: cleanAccount, ntlno: '' };
}

async function fetchRwasaBill({ account, month, allowLatest = false }, fetcher) {
  const consumerNo = account.trim().toUpperCase();
  const endpoint = `https://wasarwp.gop.pk/api/search_bill.php?consumer_no=${encodeURIComponent(consumerNo)}`;

  let res;
  try {
    res = await fetcher(endpoint, {
      headers: {
        Accept: 'application/json',
        'User-Agent': 'Mozilla/5.0 (compatible; HisabBook/1.0)'
      }
    });
  } catch (err) {
    return reply({ ok: false, message: `RWASA request failed: ${err.message}` }, 502);
  }

  let payload;
  try {
    payload = await res.json();
  } catch {
    return reply({ ok: false, message: `RWASA returned non-JSON response (HTTP ${res.status})` }, 502);
  }

  if (!res.ok || !payload?.success || !payload.bill) {
    const msg = payload?.message || `RWASA returned HTTP ${res.status}`;
    const status = res.status === 404 || /not found/i.test(msg) ? 404 : 502;
    return reply({ ok: false, message: msg }, status);
  }

  const bill = payload.bill;
  const currentAmt = parseAmount(bill.currentAmount);
  const totalAmt = parseAmount(bill.totalBill);
  const amount = currentAmt ?? totalAmt;

  if (amount === null) {
    return reply({ ok: false, message: 'RWASA response missing payable bill amount' }, 502);
  }

  const billMonth =
    parseBillingMonth(bill.sessionCode) ||
    parseBillingMonth(bill.issueDate) ||
    parseBillingMonth(bill.dueDate);

  if (!billMonth) {
    return reply({ ok: false, message: 'RWASA response missing billing month' }, 502);
  }

  if (!allowLatest && billMonth !== month) {
    return reply(
      {
        ok: false,
        message: `Latest RWASA bill is for ${billMonth}, not ${month}`,
        billMonth
      },
      409
    );
  }

  const due = parseDateToISO(bill.dueDate) || (typeof bill.dueDate === 'string' ? bill.dueDate.trim() : '');

  return reply({
    ok: true,
    provider: 'rwasa',
    month: allowLatest ? month : billMonth,
    invoiceMonth: billMonth,
    amount,
    due,
    source: 'WASA Rawalpindi (wasarwp.gop.pk)'
  });
}

async function fetchNayatelPortalBill({ userid, password, month, allowLatest = false }, fetcher) {
  const sessionid = btoa(crypto.randomUUID());
  const loginForm = new FormData();
  loginForm.append('username', userid);
  loginForm.append('password', password);
  loginForm.append('platform', 'portal');
  loginForm.append('sessionid', sessionid);

  let loginRes;
  try {
    loginRes = await fetcher('https://api.nayatel.com/es/CustomerPortalApis/login.php', {
      method: 'POST',
      body: loginForm,
      headers: {
        Origin: 'https://customer.nayatel.com',
        Referer: 'https://customer.nayatel.com/',
        'User-Agent': 'Mozilla/5.0 (compatible; HisabBook/1.0)'
      }
    });
  } catch (err) {
    return reply({ ok: false, message: `Nayatel login request failed: ${err.message}` }, 502);
  }

  const loginJson = await loginRes.json().catch(() => null);
  const token = loginJson?.data?.Token?.trim?.() || '';
  if (!loginRes.ok || loginJson?.responsetype !== 'success' || !token) {
    const msg = loginJson?.message || `Nayatel login failed (HTTP ${loginRes.status})`;
    return reply({ ok: false, message: msg }, 401);
  }

  const [yr, mo] = month.split('-');
  const lastDay = new Date(Date.UTC(+yr, +mo, 0)).getUTCDate();
  const startDate = allowLatest ? new Date(Date.UTC(+yr, +mo - 3, 1)) : new Date(Date.UTC(+yr, +mo - 1, 1));
  const fromdate = `01-${String(startDate.getUTCMonth() + 1).padStart(2, '0')}-${startDate.getUTCFullYear()}`;
  const todate = `${String(lastDay).padStart(2, '0')}-${mo}-${yr}`;

  const histForm = new FormData();
  histForm.append('username', userid);
  histForm.append('fromdate', fromdate);
  histForm.append('todate', todate);
  histForm.append('sessionid', sessionid);
  histForm.append('token', token);
  histForm.append('platform', 'portal');

  const detailsForm = new FormData();
  detailsForm.append('userid', userid);
  detailsForm.append('sessionid', sessionid);
  detailsForm.append('token', token);
  detailsForm.append('platform', 'portal');

  const headers = {
    Origin: 'https://customer.nayatel.com',
    Referer: 'https://customer.nayatel.com/',
    'User-Agent': 'Mozilla/5.0 (compatible; HisabBook/1.0)'
  };

  const [histRes, detailsRes] = await Promise.all([
    fetcher('https://api.nayatel.com/es/CustomerPortalApis/Billing/billHistory.php', {
      method: 'POST',
      body: histForm,
      headers
    }),
    fetcher('https://api.nayatel.com/es/CustomerPortalApis/Billing/billingDetailsAPI.php', {
      method: 'POST',
      body: detailsForm,
      headers
    }).catch(() => null)
  ]);

  const histJson = await histRes.json().catch(() => null);
  if (!histRes.ok || histJson?.responsetype !== 'success' || !histJson?.data) {
    const msg = histJson?.message || `Nayatel billHistory failed (HTTP ${histRes.status})`;
    return reply({ ok: false, message: msg }, 502);
  }

  const rawDetail = histJson.data.detail;
  const entries = Array.isArray(rawDetail) ? rawDetail : rawDetail ? [rawDetail] : [];
  const monthlyEntries = entries.filter(
    (e) => String(e?.INVOICETYPE || '').trim().toLowerCase() === 'monthly'
  );

  const taggedMonthly = monthlyEntries.map((entry) => ({
    entry,
    billMonth: parseBillingMonth(String(entry?.ISSUEDATE || '')),
    issueIso: parseDateToISO(String(entry?.ISSUEDATE || ''))
  }));
  let chosen = null;
  if (!allowLatest) {
    chosen =
      taggedMonthly.find((x) => x.billMonth === month) ||
      (taggedMonthly.length === 1 && !taggedMonthly[0].billMonth ? taggedMonthly[0] : null);
  } else {
    chosen =
      taggedMonthly.find((x) => x.billMonth === month) ||
      taggedMonthly
        .filter((x) => !x.billMonth || x.billMonth <= month)
        .sort((a, b) => (b.billMonth || '').localeCompare(a.billMonth || '') || (b.issueIso || '').localeCompare(a.issueIso || ''))[0] ||
      taggedMonthly[0] ||
      null;
  }
  const matchedInvoice = chosen?.entry || null;

  if (!matchedInvoice) {
    return reply(
      {
        ok: false,
        message: `No monthly Nayatel invoice found for ${month}`
      },
      404
    );
  }

  const invoiceAmount = parseAmount(matchedInvoice.INVOICEAMOUNT);
  if (invoiceAmount === null || invoiceAmount === 0) {
    return reply(
      {
        ok: false,
        message: `Nayatel monthly invoice amount unavailable for ${month}`
      },
      502
    );
  }

  const detailsJson = detailsRes ? await detailsRes.json().catch(() => null) : null;
  const billing = detailsJson?.responsetype === 'success' ? detailsJson?.data?.billing : null;

  let due = '';
  let paymentStatus = '';

  if (billing && String(billing.invoiceNo || '') === String(matchedInvoice.INVOICENO || '')) {
    due = parseDateToISO(String(billing.dueDate || '')) || String(billing.dueDate || '').trim();
    paymentStatus = String(billing.payment?.status || '').trim();
  }

  if (!paymentStatus) {
    const paidFromRow = parseAmount(matchedInvoice.PAYMENT);
    const hasPaymentRow = entries.some(
      (e) => String(e?.INVOICETYPE || '').trim().toLowerCase() === 'payment'
    );
    if (paidFromRow !== null && paidFromRow >= invoiceAmount) {
      paymentStatus = 'Paid';
    } else if (paidFromRow !== null && paidFromRow > 0) {
      paymentStatus = 'Partial';
    } else if (hasPaymentRow) {
      paymentStatus = 'Paid';
    } else {
      paymentStatus = 'Unpaid';
    }
  }

  const invoiceMonth = chosen?.billMonth || parseBillingMonth(due) || month;
  return reply({
    ok: true,
    provider: 'nayatel',
    month: allowLatest ? month : invoiceMonth,
    invoiceMonth,
    amount: invoiceAmount,
    due,
    paymentStatus,
    invoiceNo: String(matchedInvoice.INVOICENO || ''),
    source: 'Nayatel Customer Portal (billHistory.php)'
  });
}

async function fetchNayatelBill({ account, ntlno: rawNtl, password: rawPassword, month, allowLatest = false }, fetcher, now) {
  const { userid, ntlno } = parseNayatelCredentials(account, rawNtl);
  const password = typeof rawPassword === 'string' ? rawPassword : '';

  if (userid && password) {
    return fetchNayatelPortalBill({ userid, password, month, allowLatest }, fetcher);
  }

  if (!userid || !ntlno) {
    return reply(
      {
        ok: false,
        message:
          'Nayatel requires Customer Portal password (for paid/historical invoices) or User ID + NTL No in Settings'
      },
      400
    );
  }

  const form = new FormData();
  form.append('userid', userid);
  form.append('ntlno', ntlno);
  form.append('action', 'paymentcheck');

  let res;
  try {
    res = await fetcher('https://api.nayatel.com/es/CustomerPortalApis/Billing/Payments/PaymentCheck.php', {
      method: 'POST',
      body: form,
      headers: {
        Origin: 'https://customer.nayatel.com',
        Referer: 'https://customer.nayatel.com/',
        'User-Agent': 'Mozilla/5.0 (compatible; HisabBook/1.0)'
      }
    });
  } catch (err) {
    return reply({ ok: false, message: `Nayatel request failed: ${err.message}` }, 502);
  }

  let payload;
  try {
    payload = await res.json();
  } catch {
    return reply({ ok: false, message: `Nayatel returned non-JSON response (HTTP ${res.status})` }, 502);
  }

  if (!res.ok || payload?.responsetype !== 'success' || !payload?.data || typeof payload.data !== 'object') {
    const msg = payload?.message || `Nayatel returned HTTP ${res.status}`;
    const status = /invalid/i.test(msg) ? 404 : 502;
    return reply({ ok: false, message: msg }, status);
  }

  const rawData = Array.isArray(payload.data) ? payload.data[0] : payload.data;
  if (!rawData || typeof rawData !== 'object') {
    return reply(
      {
        ok: false,
        message: `Nayatel returned empty data structure: ${JSON.stringify(redactStructure(payload.data))}`
      },
      502
    );
  }

  const info =
    rawData.bill && typeof rawData.bill === 'object'
      ? rawData.bill
      : rawData.invoice && typeof rawData.invoice === 'object'
        ? rawData.invoice
        : rawData;

  const invoiceKeys = ['invoiceamount', 'invoiceAmount', 'invoice_amount', 'billamount', 'billAmount', 'bill_amount', 'current_amount', 'currentAmount'];
  let invoiceAmount = null;

  for (const k of invoiceKeys) {
    if (k in info) {
      const parsed = parseAmount(info[k]);
      if (parsed !== null && parsed > 0) {
        invoiceAmount = parsed;
        break;
      }
    }
  }

  // Strictly refuse to use outstanding payable balance or advance payment estimates as the monthly invoice amount.
  if (invoiceAmount === null) {
    const balanceVal = info.payableamount ?? info.payableAmount ?? info.payable_amount ?? info['Payable Amount'];
    const parsedBalance = balanceVal === null || balanceVal === '' ? 0 : parseAmount(balanceVal);
    const isPaid = parsedBalance === 0;
    return reply(
      {
        ok: false,
        paymentStatus: isPaid ? 'Paid' : 'Unpaid',
        message: isPaid
          ? 'Nayatel bill is already paid (outstanding Rs. 0). Add your Nayatel Customer Portal password in Settings to fetch the original monthly invoice amount.'
          : 'Nayatel public lookup only returns outstanding balance, not the original monthly invoice. Add your Nayatel Customer Portal password in Settings.'
      },
      422
    );
  }

  const rawDue = info.duedate ?? info.due_date ?? info.dueDate ?? '';
  const due = parseDateToISO(String(rawDue)) || (typeof rawDue === 'string' ? rawDue.trim() : '');

  const explicitMonth =
    parseBillingMonth(String(info.billing_month ?? info.billingMonth ?? info.month ?? '')) ||
    parseBillingMonth(String(info.invoicedate ?? info.invoice_date ?? info.invoiceDate ?? '')) ||
    parseBillingMonth(String(rawDue));

  if (!allowLatest && explicitMonth && explicitMonth !== month) {
    return reply(
      {
        ok: false,
        message: `Latest Nayatel bill is for ${explicitMonth}, not ${month}`,
        billMonth: explicitMonth
      },
      409
    );
  }

  const activeMonth = currentPktMonth(now);
  if (!allowLatest && !explicitMonth && month !== activeMonth) {
    return reply(
      {
        ok: false,
        message: `Nayatel public lookup only provides current month (${activeMonth}), not ${month}`
      },
      409
    );
  }

  const invoiceMonth = explicitMonth || activeMonth || month;
  return reply({
    ok: true,
    provider: 'nayatel',
    month: allowLatest ? month : invoiceMonth,
    invoiceMonth,
    amount: invoiceAmount,
    due,
    paymentStatus: '',
    source: 'Nayatel Online Payment API (invoice amount)'
  });
}

function parseLabeledValue(text, patterns) {
  for (const pat of patterns) {
    const m = text.match(pat);
    if (m && m[1]) return m[1].trim();
  }
  return '';
}

function parsePitcOrSngplDate(raw) {
  if (!raw) return '';
  const cleaned = String(raw).replace(/\*/g, '').replace(/\s+/g, ' ').trim();
  const iso = parseDateToISO(cleaned);
  if (iso) return iso;
  // Handle "22 DEC 26" or "08-DEC-2026"
  const m = cleaned.match(/^(\d{1,2})[-\s]+([A-Za-z]+)[-\s]+(\d{2,4})$/);
  if (m) {
    const mon = MONTHS[m[2].toLowerCase()];
    if (mon) {
      const year = m[3].length === 2 ? `20${m[3]}` : m[3];
      const dn = Number(m[1]);
      if (dn >= 1 && dn <= 31) {
        return `${year}-${mon}-${m[1].padStart(2, '0')}`;
      }
    }
  }
  return '';
}

function findPairValueFiltered(pairs, includeRegexes, excludeRegex, validate = (v) => Boolean(v)) {
  for (const re of includeRegexes) {
    for (const [k, v] of pairs) {
      if (excludeRegex && excludeRegex.test(k)) continue;
      if (re.test(k) && v && validate(v)) return v;
    }
  }
  return '';
}

const KNOWN_BILL_LABEL_RE =
  /^(?:(?:payment\s+|bill\s+|last\s+)?due\s*date|bill(?:ing)?\s*month|current\s*(?:gas\s*|month\s*)?(?:bill|charges)|total\s*current\s*charges|arrears(?:\s*\/\s*previous\s*balance)?|previous\s*balance|grand\s*total|(?:amount\s+|total\s+)?payable\s*(?:within|by|on\s*or\s*before|after)\s*due\s*date|amount\s*payable|late\s*payment\s*surcharge|l\.?\s*p\.?\s*surcharge)\b/i;

function buildTextPairs(bodyText) {
  const raw = String(bodyText || '').replace(/\r/g, '');
  const lines = raw
    .split('\n')
    .map((l) => stripNonAsciiLabelNoise(l))
    .filter((l) => l && l !== '.');

  const pairs = [];
  for (let i = 0; i < lines.length; i++) {
    const colonMatch = lines[i].match(/^([^:]{2,55}):\s*(.+)$/);
    if (colonMatch) {
      pairs.push([colonMatch[1].trim(), colonMatch[2].trim()]);
    }
    const cols = lines[i].split(/\t+|\s{2,}/).map((c) => c.trim()).filter(Boolean);
    for (let c = 0; c + 1 < cols.length; c++) {
      pairs.push([cols[c], cols[c + 1]]);
    }
    if (i + 1 < lines.length) {
      const nextCols = lines[i + 1].split(/\t+|\s{2,}/).map((c) => c.trim()).filter(Boolean);
      if (cols.length >= 2 && nextCols.length === cols.length) {
        for (let c = 0; c < cols.length; c++) {
          pairs.push([cols[c], nextCols[c]]);
        }
      }
    }
    if (!colonMatch && lines[i].length <= 60) {
      for (let ahead = 1; ahead <= 4 && i + ahead < lines.length; ahead++) {
        if (KNOWN_BILL_LABEL_RE.test(lines[i + ahead])) break;
        pairs.push([lines[i], lines[i + ahead]]);
      }
    }
  }
  return { lines, text: lines.join('\n'), pairs };
}

export function resolveMonthlyAmount({ payableAmt, grandAmt, currentAmt, arrearsAmt }) {
  const arr = arrearsAmt ?? 0;
  if (payableAmt !== null && payableAmt > arr) return roundCurrency(payableAmt - arr);
  if (grandAmt !== null && grandAmt > arr) return roundCurrency(grandAmt - arr);
  if (payableAmt !== null && payableAmt > 0 && arr === 0) return roundCurrency(payableAmt);
  if (currentAmt !== null && currentAmt > 0) return roundCurrency(currentAmt);
  return null;
}

export function parseIescoBillHtml(html) {
  const pairs = extractTablePairs(html);
  const cleanedHtml = html.replace(/CERTIFICATE\s+OF\s+COLLECTION\s+OF\s+TAX[\s\S]*$/i, '');
  const text = stripNonAsciiLabelNoise(stripHtmlToText(cleanedHtml)).replace(/\s*\.\s*/g, '\n');

  const isMonth = (v) => Boolean(parseBillingMonth(v));
  const isDate = (v) => Boolean(parsePitcOrSngplDate(v));
  const isNum = (v) => parseAmount(v) !== null;

  const monthRaw =
    findPairValue(pairs, [/^bill\s*month$/i, /^billing\s*month$/i, /bill\s*month/i], isMonth) ||
    parseLabeledValue(text, [
      /BILL\s*MONTH\s*[:\-]?\s*([A-Za-z]{3,9}[-\s,/]+\d{2,4}|\d{1,2}[-\s/]\d{2,4})/i,
      /BILLING\s*MONTH\s*[:\-]?\s*([A-Za-z]{3,9}[-\s,/]+\d{2,4}|\d{1,2}[-\s/]\d{2,4})/i
    ]);

  const dueRaw =
    findPairValue(pairs, [/^due\s*date$/i, /due\s*date/i], isDate) ||
    parseLabeledValue(text, [
      /DUE\s*DATE\s*[:\-]?\s*(\d{1,2}[-\s/]+(?:[A-Za-z]{3,9}|\d{1,2})[-\s/]+\d{2,4}|\d{4}-\d{2}-\d{2})/i
    ]);

  const currentRaw =
    findPairValue(
      pairs,
      [
        /^current\s*(?:month\s*)?bill$/i,
        /^total\s*current\s*charges$/i,
        /^current\s*charges$/i,
        /current\s*(?:month\s*)?bill/i
      ],
      isNum
    ) ||
    parseLabeledValue(text, [
      /CURRENT\s*(?:MONTH\s*)?BILL\s*[:\-]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i,
      /TOTAL\s*CURRENT\s*CHARGES\s*[:\-]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i
    ]);

  const arrearsRaw =
    findPairValue(pairs, [/^arrears$/i, /\barrears\b/i], isNum) ||
    parseLabeledValue(text, [
      /\bARREARS\b\s*[:\-]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i
    ]);

  const grandRaw =
    findPairValue(pairs, [/^grand\s*total$/i, /grand\s*total/i], isNum) ||
    parseLabeledValue(text, [
      /GRAND\s*TOTAL\s*[:\-]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i
    ]);

  const payableRaw =
    findPairValueFiltered(
      pairs,
      [
        /^payable\s*within\s*due\s*date$/i,
        /payable\s*within\s*due\s*date/i,
        /^amount\s*payable$/i,
        /within\s*due\s*date/i
      ],
      /after\s*due\s*date|surcharge|\blps\b/i,
      isNum
    ) ||
    parseLabeledValue(text, [
      /PAYABLE\s*WITHIN\s*DUE\s*DATE\s*[:\-]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i,
      /AMOUNT\s*PAYABLE\s*[:\-]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i
    ]);

  const amount = resolveMonthlyAmount({
    payableAmt: parseAmount(payableRaw),
    grandAmt: parseAmount(grandRaw),
    currentAmt: parseAmount(currentRaw),
    arrearsAmt: parseAmount(arrearsRaw)
  });

  const due = parsePitcOrSngplDate(dueRaw);
  const billMonth = parseBillingMonth(monthRaw) || parseBillingMonth(due);

  return { amount, due, billMonth };
}

function extractSngplStackedDatesAndAmounts(lines) {
  // Handle vertical/columnar blocks where labels ("Due Date", "Payable Within Due Date", "Payable After Due Date", etc.)
  // appear consecutively and their values appear immediately below in order, even with unit subheaders like "(Rs.)"
  // or preceding sibling column headers like "Consumer No." / "Issue Date".
  const out = { monthRaw: '', dueRaw: '', payableWithinRaw: '', payableAfterRaw: '', lpsRaw: '' };
  const cleanLines = lines.filter((l) => !isUnitOrNoiseCell(l));
  const isMonthLabel = (s) => /^bill(?:ing)?\s*month\b/i.test(s);
  const isDueLabel = (s) =>
    /^(?:payment\s+|bill\s+|last\s+)?due\s*date\b|^last\s*date(?:\s*of\s*payment)?\b/i.test(s) &&
    !/within|after/i.test(s);
  const isWithinLabel = (s) =>
    /(?:(?:amount|total|net)\s+)?payable\s*(?:within|by|on\s*or\s*before|before|upto)\s*due\s*date\b|\bamount\s*(?:payable\s*)?within\s*due\s*date\b/i.test(
      s
    ) && !/after\s*due|surcharge|\blps\b/i.test(s);
  const isLpsLabel = (s) => /(?:late\s*payment\s*surcharge|l\.?\s*p\.?\s*surcharge)\b/i.test(s);
  const isAfterLabel = (s) =>
    /(?:(?:amount|total|gross)\s+)?(?:payable\s+)?after\s*due\s*date\b/i.test(s) && !/within\s*due/i.test(s);
  const isHeaderLine = (s) =>
    isMonthLabel(s) || isDueLabel(s) || isWithinLabel(s) || isLpsLabel(s) || isAfterLabel(s);
  const isValueLine = (s) =>
    Boolean(parsePitcOrSngplDate(s) || parseBillingMonth(s) || parseAmount(s) !== null || /^\d{6,16}$/.test(s));
  const isGenericHeaderLine = (s) =>
    isHeaderLine(s) || (s.length <= 45 && !isValueLine(s) && !/:/.test(s) && /[A-Za-z]/.test(s));

  for (let i = 0; i < cleanLines.length; i++) {
    const windowLabels = cleanLines.slice(i, i + 8);
    const hasDue = windowLabels.some(isDueLabel);
    const hasWithin = windowLabels.some(isWithinLabel);
    if (hasDue || hasWithin) {
      const headers = [];
      let j = i;
      while (j < cleanLines.length && headers.length < 8 && isGenericHeaderLine(cleanLines[j])) {
        headers.push(cleanLines[j]);
        j++;
      }
      const matchedCount = headers.filter(isHeaderLine).length;
      if (headers.length >= 2 && matchedCount >= 1 && j < cleanLines.length && isValueLine(cleanLines[j])) {
        const vals = cleanLines.slice(j, j + headers.length);
        for (let k = 0; k < headers.length && k < vals.length; k++) {
          if (isMonthLabel(headers[k]) && !out.monthRaw && parseBillingMonth(vals[k])) {
            out.monthRaw = vals[k];
          } else if (isDueLabel(headers[k]) && !out.dueRaw && parsePitcOrSngplDate(vals[k])) {
            out.dueRaw = vals[k];
          } else if (isWithinLabel(headers[k]) && !out.payableWithinRaw && parseAmount(vals[k]) !== null) {
            out.payableWithinRaw = vals[k];
          } else if (isLpsLabel(headers[k]) && !out.lpsRaw && parseAmount(vals[k]) !== null) {
            out.lpsRaw = vals[k];
          } else if (isAfterLabel(headers[k]) && !out.payableAfterRaw && parseAmount(vals[k]) !== null) {
            out.payableAfterRaw = vals[k];
          }
        }
      }
    }
  }
  return out;
}

export function parseSngplBillDetails(input) {
  const rawStr = String(input || '');
  const looksLikeHtml = /<[a-z][\s\S]*>/i.test(rawStr);
  const gridPairs = looksLikeHtml ? extractTablePairs(rawStr, { skipTaxCertificate: false }) : [];
  const { cells: tableCells, pairs: cellLinePairs } = looksLikeHtml
    ? extractTableCellTexts(rawStr, { skipTaxCertificate: false })
    : { cells: [], pairs: [] };
  const tablePairs = [...gridPairs, ...cellLinePairs];

  const plainText = looksLikeHtml ? stripHtmlToText(rawStr) : rawStr;
  const { lines, text, pairs: textPairs } = buildTextPairs(plainText);
  const stacked = extractSngplStackedDatesAndAmounts(lines);

  const isMonth = (v) => Boolean(parseBillingMonth(v)) && !/due\s*date/i.test(String(v));
  const isDate = (v) => Boolean(parsePitcOrSngplDate(v));
  const isNum = (v) => parseAmount(v) !== null;
  const dateCapture =
    '(\\d{1,2}[-./\\s]+(?:[A-Za-z]{3,9}|\\d{1,2})[-./\\s]+\\d{2,4}|[A-Za-z]{3,9}\\s+\\d{1,2},?\\s+\\d{4}|\\d{4}[-./]\\d{1,2}[-./]\\d{1,2})';
  const cellPool = [...tableCells, ...tablePairs.map(([k]) => k)];

  const matchInlineCell = (regex, excludeRe, validate) => {
    for (const c of cellPool) {
      if (excludeRe && excludeRe.test(c)) continue;
      const m = c.match(regex);
      if (m && m[1] && validate(m[1])) return m[1];
    }
    return '';
  };

  const monthRaw =
    findPairValueFiltered(tablePairs, [/^bill(?:ing)?\s*month$/i, /bill(?:ing)?\s*month/i], /due\s*date/i, isMonth) ||
    stacked.monthRaw ||
    matchInlineCell(
      /\bbill(?:ing)?\s*month\b(?:\s*\([^)]*\))?[:\s-]*([A-Za-z]{3,9}[-\s,/]+\d{2,4}|\d{1,2}[-\s/]\d{2,4})/i,
      /due\s*date/i,
      isMonth
    ) ||
    findPairValueFiltered(textPairs, [/^bill(?:ing)?\s*month$/i, /bill(?:ing)?\s*month/i], /due\s*date/i, isMonth) ||
    parseLabeledValue(text, [
      /BILL(?:ING)?\s*MONTH\s*(?:\([^)]*\))?\s*[:\-]?\s*([A-Za-z]{3,9}[-\s,/]+\d{2,4}|\d{1,2}[-\s/]\d{2,4})/i,
      /FOR\s*THE\s*MONTH\s*OF\s*[:\-]?\s*([A-Za-z]{3,9}[-\s,/]+\d{2,4})/i
    ]);

  const inlineCellDue = matchInlineCell(
    new RegExp(`\\b(?:(?:payment|bill|last)\\s+)?(?:due|last)\\s*date(?:\\s*of\\s*payment)?\\b(?:\\s*\\([^)]*\\))?[^\\dA-Za-z]{0,16}${dateCapture}`, 'i'),
    /(?:within|after)\s*due\s*date/i,
    isDate
  );

  const dueRaw =
    findPairValueFiltered(
      tablePairs,
      [/^(?:payment\s+|bill\s+|last\s+)?due\s*date\b/i, /^last\s*date(?:\s*of\s*payment)?\b/i, /\bdue\s*date\b/i],
      /(?:within|after|after\s*the)\s*due\s*date/i,
      isDate
    ) ||
    inlineCellDue ||
    stacked.dueRaw ||
    findPairValueFiltered(
      textPairs,
      [/^(?:payment\s+|bill\s+|last\s+)?due\s*date\b/i, /^last\s*date(?:\s*of\s*payment)?\b/i, /\bdue\s*date\b/i],
      /(?:within|after|after\s*the)\s*due\s*date/i,
      isDate
    ) ||
    parseLabeledValue(text, [
      new RegExp(`\\b(?:PAYMENT\\s+|BILL\\s+|LAST\\s+)?DUE\\s*DATE\\b\\s*(?:\\([^)]*\\))?\\s*[:\\-]?\\s*${dateCapture}`, 'i'),
      new RegExp(`\\bLAST\\s*DATE\\s*(?:OF\\s*PAYMENT)?\\b\\s*(?:\\([^)]*\\))?\\s*[:\\-]?\\s*${dateCapture}`, 'i'),
      new RegExp(`PAYABLE\\s+WITHIN\\s+DUE\\s+DATE\\s*\\(\\s*${dateCapture}\\s*\\)`, 'i')
    ]);

  const currentRaw =
    findPairValueFiltered(
      tablePairs,
      [
        /^current\s*(?:gas\s*)?(?:bill|charges)$/i,
        /^total\s*current\s*charges$/i,
        /current\s*(?:gas\s*)?(?:bill|charges)/i
      ],
      /payable|after\s*due|surcharge/i,
      isNum
    ) ||
    matchInlineCell(
      /\b(?:total\s+)?current\s*(?:gas\s*)?(?:bill|charges)\b(?:\s*\([^)]*\))?[:\s-]*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i,
      /payable|after\s*due|surcharge/i,
      isNum
    ) ||
    findPairValueFiltered(
      textPairs,
      [
        /^current\s*(?:gas\s*)?(?:bill|charges)$/i,
        /^total\s*current\s*charges$/i,
        /current\s*(?:gas\s*)?(?:bill|charges)/i
      ],
      /payable|after\s*due|surcharge/i,
      isNum
    ) ||
    parseLabeledValue(text, [
      /CURRENT\s*(?:GAS\s*)?(?:BILL|CHARGES)\s*(?:\([^)]*\))?\s*[:\-]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i,
      /TOTAL\s*CURRENT\s*CHARGES\s*(?:\([^)]*\))?\s*[:\-]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i
    ]);

  const arrearsRaw =
    findPairValueFiltered(
      tablePairs,
      [/^arrears(?:\s*\/\s*previous\s*balance)?$/i, /\barrears\b/i, /^previous\s*balance$/i],
      /after\s*due|surcharge/i,
      isNum
    ) ||
    matchInlineCell(
      /\barrears(?:\s*\/\s*previous\s*balance)?\b(?:\s*\([^)]*\))?[:\s-]*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i,
      /after\s*due|surcharge/i,
      isNum
    ) ||
    findPairValueFiltered(
      textPairs,
      [/^arrears(?:\s*\/\s*previous\s*balance)?$/i, /\barrears\b/i, /^previous\s*balance$/i],
      /after\s*due|surcharge/i,
      isNum
    ) ||
    parseLabeledValue(text, [
      /\bARREARS(?:\s*\/\s*PREVIOUS\s*BALANCE)?\b\s*(?:\([^)]*\))?\s*[:\-]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i
    ]);

  const withinExcludeRe = /after\s*due\s*date|late\s*payment|surcharge|\blps\b/i;
  const withinPairPatterns = [
    /^(?:amount\s+|total\s+|net\s+)?payable\s*(?:within|by|on\s*or\s*before|before|upto)\s*due\s*(?:date|dt)\b/i,
    /^amount\s*(?:payable\s*)?within\s*due\s*(?:date|dt)\b/i,
    /payable\s*(?:within|before|upto)\s*due\s*(?:date|dt)/i,
    /^(?:net\s+|total\s+)?(?:amount\s+)?payable(?:\s+amount)?$/i,
    /within\s*due\s*(?:date|dt)/i
  ];

  const payableWithinRaw =
    findPairValueFiltered(tablePairs, withinPairPatterns, withinExcludeRe, isNum) ||
    stacked.payableWithinRaw ||
    matchInlineCell(
      /(?:(?:amount|total|net)\s+)?(?:payable\s*)?(?:within|by|on\s*or\s*before|before|upto)\s*due\s*(?:date|dt)(?:\s*\([^)]*\))*[:\s*-]*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)(?!\s*[-/]\s*(?:\d{1,2}|[A-Za-z]{3,9})\s*[-/]\s*\d{2,4})/i,
      withinExcludeRe,
      isNum
    ) ||
    findPairValueFiltered(textPairs, withinPairPatterns, withinExcludeRe, isNum) ||
    parseLabeledValue(text, [
      /(?:AMOUNT\s+|TOTAL\s+|NET\s+)?(?:PAYABLE\s+)?(?:WITHIN|BY|ON\s*OR\s*BEFORE|BEFORE|UPTO)\s*DUE\s*(?:DATE|DT)\s*(?:\([^)]*\))*\s*[:\-*]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)(?!\s*[-/]\s*(?:\d{1,2}|[A-Za-z]{3,9})\s*[-/]\s*\d{2,4})/i,
      /\b(?:TOTAL\s+|NET\s+)?(?:AMOUNT\s+)?PAYABLE\b(?!\s*AFTER)\s*(?:\([^)]*\))*\s*[:\-*]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)(?!\s*[-/]\s*(?:\d{1,2}|[A-Za-z]{3,9})\s*[-/]\s*\d{2,4})/i
    ]);

  const afterPairPatterns = [
    /^(?:amount\s+|total\s+|gross\s+)?(?:payable\s+)?after\s*due\s*date\b/i,
    /payable\s*after\s*due\s*date/i,
    /after\s*due\s*date/i
  ];

  const payableAfterRaw =
    findPairValueFiltered(tablePairs, afterPairPatterns, /within\s*due\s*date/i, isNum) ||
    stacked.payableAfterRaw ||
    matchInlineCell(
      /(?:(?:amount|total|gross)\s+)?(?:payable\s+)?after\s*due\s*date(?:\s*\([^)]*\))?[:\s-]*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i,
      /within\s*due\s*date/i,
      isNum
    ) ||
    findPairValueFiltered(textPairs, afterPairPatterns, /within\s*due\s*date/i, isNum) ||
    parseLabeledValue(text, [
      /(?:AMOUNT\s+|TOTAL\s+|GROSS\s+)?(?:PAYABLE\s+)?AFTER\s*DUE\s*DATE\s*(?:\([^)]*\))?\s*[:\-]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i
    ]);

  const lpsRaw =
    findPairValueFiltered(
      tablePairs,
      [/^late\s*payment\s*surcharge$/i, /^l\.?\s*p\.?\s*surcharge$/i, /late\s*payment\s*surcharge/i, /\bl\.?\s*p\.?\s*s\.?\b/i],
      /payable\s*(?:within|after)/i,
      isNum
    ) ||
    stacked.lpsRaw ||
    matchInlineCell(
      /(?:late\s*payment\s*surcharge|l\.?\s*p\.?\s*surcharge)(?:\s*\([^)]*\))?[:\s-]*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i,
      /payable\s*(?:within|after)/i,
      isNum
    ) ||
    findPairValueFiltered(
      textPairs,
      [/^late\s*payment\s*surcharge$/i, /^l\.?\s*p\.?\s*surcharge$/i, /late\s*payment\s*surcharge/i, /\bl\.?\s*p\.?\s*s\.?\b/i],
      /payable\s*(?:within|after)/i,
      isNum
    ) ||
    parseLabeledValue(text, [
      /(?:LATE\s*PAYMENT\s*SURCHARGE|L\.?\s*P\.?\s*SURCHARGE)\s*(?:\([^)]*\))?\s*[:\-]?\s*(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i
    ]);

  const currentBill = parseAmount(currentRaw);
  const arrears = parseAmount(arrearsRaw) ?? 0;
  const payableWithinDueDate = parseAmount(payableWithinRaw);
  const payableAfterDueDate = parseAmount(payableAfterRaw);
  const explicitLps = parseAmount(lpsRaw);
  const latePaymentSurcharge =
    explicitLps !== null
      ? explicitLps
      : payableWithinDueDate !== null && payableAfterDueDate !== null && payableAfterDueDate >= payableWithinDueDate
        ? roundCurrency(payableAfterDueDate - payableWithinDueDate)
        : null;

  // Never include latePaymentSurcharge or payableAfterDueDate in monthly amount, even after due date has passed.
  const amount = resolveMonthlyAmount({
    payableAmt: payableWithinDueDate,
    grandAmt: null,
    currentAmt: currentBill,
    arrearsAmt: arrears
  });

  const due = parsePitcOrSngplDate(dueRaw);
  const billMonth = parseBillingMonth(monthRaw) || parseBillingMonth(due);

  return {
    amount,
    due,
    billMonth,
    currentBill,
    arrears,
    payableWithinDueDate,
    payableAfterDueDate,
    latePaymentSurcharge
  };
}

export function parseSngplBillHtml(html) {
  const { amount, due, billMonth } = parseSngplBillDetails(html);
  return { amount, due, billMonth };
}

export function parseIescoBillText(bodyText) {
  const { text, pairs } = buildTextPairs(String(bodyText || '').replace(/CERTIFICATE\s+OF\s+COLLECTION\s+OF\s+TAX[\s\S]*$/i, ''));
  const isMonth = (v) => Boolean(parseBillingMonth(v));
  const isDate = (v) => Boolean(parsePitcOrSngplDate(v));
  const isNum = (v) => parseAmount(v) !== null;

  const monthRaw =
    findPairValue(pairs, [/^bill\s*month$/i, /^billing\s*month$/i], isMonth) ||
    parseLabeledValue(text, [/BILL\s*MONTH\s*[:\-\n ]+([A-Za-z]{3,9}[-\s,/]+\d{2,4}|\d{1,2}[-\s/]\d{2,4})/i]);

  const dueRaw =
    findPairValueFiltered(pairs, [/^due\s*date$/i, /\bdue\s*date\b/i], /(?:within|after)\s*due\s*date/i, isDate) ||
    parseLabeledValue(text, [/DUE\s*DATE\s*[:\-\n ]+(\d{1,2}[-./\s]+(?:[A-Za-z]{3,9}|\d{1,2})[-./\s]+\d{2,4}|\d{4}[-./]\d{1,2}[-./]\d{1,2})/i]);

  const currentRaw =
    findPairValue(pairs, [/^current\s*(?:month\s*)?bill$/i, /^total\s*current\s*charges$/i], isNum) ||
    parseLabeledValue(text, [/CURRENT\s*(?:MONTH\s*)?BILL\s*[:\-\n ]+(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i]);

  const arrearsRaw =
    findPairValue(pairs, [/^arrears$/i], isNum) ||
    parseLabeledValue(text, [/\bARREARS\b\s*[:\-\n ]+(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i]);

  const grandRaw =
    findPairValue(pairs, [/^grand\s*total$/i], isNum) ||
    parseLabeledValue(text, [/GRAND\s*TOTAL\s*[:\-\n ]+(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i]);

  const payableRaw =
    findPairValueFiltered(
      pairs,
      [/^payable\s*within\s*due\s*date$/i, /payable\s*within\s*due\s*date/i],
      /after\s*due\s*date|surcharge|\blps\b/i,
      isNum
    ) ||
    parseLabeledValue(text, [/PAYABLE\s*WITHIN\s*DUE\s*DATE\s*[:\-\n ]+(?:Rs\.?|PKR)?\s*([\d,]+(?:\.\d+)?)/i]);

  const amount = resolveMonthlyAmount({
    payableAmt: parseAmount(payableRaw),
    grandAmt: parseAmount(grandRaw),
    currentAmt: parseAmount(currentRaw),
    arrearsAmt: parseAmount(arrearsRaw)
  });

  const due = parsePitcOrSngplDate(dueRaw);
  const billMonth = parseBillingMonth(monthRaw) || parseBillingMonth(due);
  return { amount, due, billMonth };
}

export function parseSngplBillText(bodyText) {
  const { amount, due, billMonth } = parseSngplBillDetails(bodyText);
  return { amount, due, billMonth };
}

async function fetchIescoCaptchaImage(cookies, srcPath, fetcher) {
  const path = srcPath || `/CaptchaImageHandler.ashx?t=${Date.now()}`;
  const url = path.startsWith('http') ? path : `https://bill.pitc.com.pk${path.startsWith('/') ? '' : '/'}${path}`;
  const imgRes = await fetcher(url, {
    headers: {
      'User-Agent': 'Mozilla/5.0 (compatible; HisabBook/1.0)',
      Cookie: cookies,
      Referer: 'https://bill.pitc.com.pk/iescobill'
    }
  });
  if (!imgRes.ok) {
    throw new Error(`IESCO CAPTCHA image returned HTTP ${imgRes.status}`);
  }
  const ct = imgRes.headers.get('content-type') || 'image/png';
  const buf = await imgRes.arrayBuffer();
  return `data:${ct.split(';')[0]};base64,${bytesToBase64(buf)}`;
}

async function initIescoCaptcha(fetcher, extra = {}, encodeFn = encodeSession) {
  let pageRes;
  try {
    pageRes = await fetcher('https://bill.pitc.com.pk/iescobill', {
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; HisabBook/1.0)' }
    });
  } catch (err) {
    return reply({ ok: false, message: `IESCO portal unreachable: ${err.message}` }, 502);
  }
  if (!pageRes.ok) {
    return reply({ ok: false, message: `IESCO portal returned HTTP ${pageRes.status}` }, 502);
  }
  const html = await pageRes.text();
  const cookies = extractCookies(pageRes);
  const imgMatch = html.match(/id="captchaImage"\s+src="([^"]+)"/i);

  const sessionState = {
    provider: 'iesco',
    cookies,
    viewState: extractHiddenInput(html, '__VIEWSTATE'),
    viewStateGenerator: extractHiddenInput(html, '__VIEWSTATEGENERATOR'),
    eventValidation: extractHiddenInput(html, '__EVENTVALIDATION'),
    verificationToken: extractHiddenInput(html, '__RequestVerificationToken')
  };

  let captchaDataUrl;
  try {
    captchaDataUrl = await fetchIescoCaptchaImage(cookies, imgMatch?.[1], fetcher);
  } catch (err) {
    return reply({ ok: false, message: err.message }, 502);
  }

  return reply({
    ok: false,
    needsCaptcha: true,
    provider: 'iesco',
    officialUrl: 'https://bill.pitc.com.pk/iescobill',
    sessionToken: encodeFn(sessionState),
    captchaDataUrl,
    ...extra
  });
}

export function inspectSanitizedIescoHtml(html, finalUrl) {
  const iframes = [...html.matchAll(/<iframe\b[^>]*src=["']([^"']+)["']/gi)].map((m) => m[1]);
  const scriptSrcs = [...html.matchAll(/<script\b[^>]*src=["']([^"']+)["']/gi)]
    .map((m) => m[1])
    .filter((s) => !/bootstrap|jquery|fontawesome|buttons\.github/i.test(s));

  const inlineScripts = [...html.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)]
    .map((m) => m[1])
    .join('\n');

  const apiUrls = [];
  for (const m of inlineScripts.matchAll(
    /(?:fetch\s*\(|(?:\$\.|jQuery\.)(?:ajax|post|get)\s*\(|axios\b|\.open\s*\(|['"](?:https?:\/\/|\/(?:api|iescobill|Bill|General))[^'"\s]{2,120}['"])[^\n;]{0,140}/gi
  )) {
    const snippet = m[0]
      .replace(/\b\d{10,14}\b/g, '<REF>')
      .replace(/\s+/g, ' ')
      .trim();
    if (!apiUrls.includes(snippet)) apiUrls.push(snippet);
    if (apiUrls.length >= 15) break;
  }

  const canvases = [...html.matchAll(/<canvas\b[^>]*>/gi)].map((m) => m[0].slice(0, 80));
  const dataEls = [...html.matchAll(/data-(?:bill|api|url|endpoint|ref|ym)[a-z-]*=["'][^"']+["']/gi)]
    .map((m) => m[0].replace(/\b\d{10,14}\b/g, '<REF>'))
    .slice(0, 10);

  return JSON.stringify({
    path: new URL(finalUrl).pathname,
    iframes,
    scriptSrcs,
    apiUrls,
    canvases,
    dataEls
  }).slice(0, 1500);
}

async function verifyIescoCaptcha({ account, month, sessionToken, captcha, allowLatest = false }, fetcher, encodeFn = encodeSession) {
  const session = decodeSession(sessionToken);
  if (!session || session.provider !== 'iesco' || !session.cookies) {
    return initIescoCaptcha(fetcher, { retry: true, message: 'Session expired. Please enter the new CAPTCHA.' }, encodeFn);
  }

  const rawAcc = account.trim().toUpperCase();
  const ruMatch = rawAcc.match(/^(\d{14})([UR])$/);
  const searchNumber = ruMatch ? ruMatch[1] : rawAcc.replace(/[^0-9]/g, '');
  const ruCode = ruMatch && ruMatch[2] === 'R' ? 'R' : '';
  const searchBy = searchNumber.length === 10 ? 'appno' : 'refno';

  const body = new URLSearchParams({
    __LASTFOCUS: '',
    __EVENTTARGET: '',
    __EVENTARGUMENT: '',
    __VIEWSTATE: session.viewState || '',
    __VIEWSTATEGENERATOR: session.viewStateGenerator || '',
    __EVENTVALIDATION: session.eventValidation || '',
    rbSearchByList: searchBy,
    searchTextBox: searchNumber,
    ruCodeTextBox: ruCode,
    __RequestVerificationToken: session.verificationToken || '',
    captchaInput: captcha.trim(),
    btnSearch: 'Search'
  });

  let res;
  let finalUrl = 'https://bill.pitc.com.pk/iescobill';
  try {
    const out = await fetchWithCookies(
      'https://bill.pitc.com.pk/iescobill',
      {
        method: 'POST',
        body: body.toString(),
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'User-Agent': 'Mozilla/5.0 (compatible; HisabBook/1.0)',
          Origin: 'https://bill.pitc.com.pk',
          Referer: 'https://bill.pitc.com.pk/iescobill'
        }
      },
      session.cookies,
      fetcher
    );
    res = out.res;
    finalUrl = out.finalUrl;
  } catch (err) {
    return reply({ ok: false, message: `IESCO verification failed: ${err.message}` }, 502);
  }

  const html = await res.text();
  const uaMatch = html.match(/<div[^>]*id=["']ua["'][^>]*>([\s\S]*?)<\/div>/i);
  const uaText = uaMatch ? cleanCellText(uaMatch[1]) : '';
  const hasSearchForm = /id=["']captchaImage["']/i.test(html);

  if (
    /invalid\s*captcha|captcha\s*is\s*required|wrong\s*captcha|incorrect\s*captcha|valid\s*captcha|captcha.*match|does\s*not\s*match/i.test(
      html
    ) ||
    /captcha/i.test(uaText)
  ) {
    return initIescoCaptcha(fetcher, {
      retry: true,
      message: uaText || 'Incorrect CAPTCHA. Please try again.'
    });
  }

  if (
    /bill\s*not\s*found|invalid\s*ref|no\s*record\s*found|given\s*ref\/app\s*no\s*is\s*invalid/i.test(html) ||
    (uaText && !hasSearchForm)
  ) {
    return reply(
      { ok: false, message: uaText || 'IESCO bill not found for this reference/customer number' },
      404
    );
  }

  if (hasSearchForm && !/PAYABLE\s*WITHIN\s*DUE\s*DATE|BILL\s*MONTH/i.test(html)) {
    return initIescoCaptcha(fetcher, {
      retry: true,
      message: uaText || 'IESCO did not accept the CAPTCHA or session expired. Please try again.'
    });
  }

  const parsed = parseIescoBillHtml(html);
  if (parsed.amount === null || parsed.amount <= 0) {
    return reply(
      {
        ok: false,
        message: `IESCO bill page did not contain a readable monthly bill amount. ${inspectSanitizedIescoHtml(html, finalUrl)}`
      },
      502
    );
  }
  if (!parsed.billMonth) {
    return reply({ ok: false, message: 'IESCO bill page did not contain a readable billing month' }, 502);
  }
  if (!allowLatest && parsed.billMonth !== month) {
    return reply(
      { ok: false, message: `Latest IESCO bill is for ${parsed.billMonth}, not ${month}`, billMonth: parsed.billMonth },
      409
    );
  }

  return reply({
    ok: true,
    provider: 'iesco',
    month: allowLatest ? month : parsed.billMonth,
    invoiceMonth: parsed.billMonth,
    amount: parsed.amount,
    due: parsed.due,
    paymentStatus: '',
    source: 'IESCO Web Bill (bill.pitc.com.pk)'
  });
}

async function fetchSngplCaptchaImage(cookies, fetcher) {
  const imgRes = await fetcher(`https://www.sngpl.com.pk/captcha-image.jpg?rand=${Date.now()}`, {
    headers: {
      'User-Agent': 'Mozilla/5.0 (compatible; HisabBook/1.0)',
      Cookie: cookies,
      Referer: 'https://www.sngpl.com.pk/login.jsp?mdids=85'
    }
  });
  if (!imgRes.ok) {
    throw new Error(`SNGPL CAPTCHA image returned HTTP ${imgRes.status}`);
  }
  const ct = imgRes.headers.get('content-type') || 'image/jpeg';
  const buf = await imgRes.arrayBuffer();
  return {
    captchaDataUrl: `data:${ct.split(';')[0]};base64,${bytesToBase64(buf)}`,
    cookies: mergeCookies(cookies, imgRes)
  };
}

async function initSngplCaptcha(fetcher, extra = {}, encodeFn = encodeSession) {
  let pageRes;
  try {
    pageRes = await fetcher('https://www.sngpl.com.pk/login.jsp?mdids=85', {
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; HisabBook/1.0)' }
    });
  } catch (err) {
    return reply({ ok: false, message: `SNGPL portal unreachable: ${err.message}` }, 502);
  }
  if (!pageRes.ok) {
    return reply({ ok: false, message: `SNGPL portal returned HTTP ${pageRes.status}` }, 502);
  }

  let cookies = extractCookies(pageRes);
  let captchaDataUrl;
  try {
    const imgOut = await fetchSngplCaptchaImage(cookies, fetcher);
    captchaDataUrl = imgOut.captchaDataUrl;
    cookies = imgOut.cookies;
  } catch (err) {
    return reply({ ok: false, message: err.message }, 502);
  }

  return reply({
    ok: false,
    needsCaptcha: true,
    provider: 'sngpl',
    officialUrl: 'https://www.sngpl.com.pk/login.jsp?mdids=85',
    sessionToken: encodeFn({ provider: 'sngpl', cookies }),
    captchaDataUrl,
    ...extra
  });
}

async function verifySngplCaptcha({ account, month, sessionToken, captcha, allowLatest = false }, fetcher, encodeFn = encodeSession) {
  const session = decodeSession(sessionToken);
  if (!session || session.provider !== 'sngpl' || !session.cookies) {
    return initSngplCaptcha(fetcher, { retry: true, message: 'Session expired. Please enter the new CAPTCHA.' }, encodeFn);
  }

  const consumer = account.replace(/[^0-9]/g, '');
  const body = new URLSearchParams({
    proc: 'viewbill',
    consumer,
    contype: 'NewCon',
    txtCaptcha: captcha.trim()
  });

  let res;
  try {
    res = await fetcher('https://www.sngpl.com.pk/viewbill', {
      method: 'POST',
      body: body.toString(),
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
        'X-Requested-With': 'XMLHttpRequest',
        'User-Agent': 'Mozilla/5.0 (compatible; HisabBook/1.0)',
        Cookie: session.cookies,
        Origin: 'https://www.sngpl.com.pk',
        Referer: 'https://www.sngpl.com.pk/login.jsp?mdids=85'
      }
    });
  } catch (err) {
    return reply({ ok: false, message: `SNGPL verification failed: ${err.message}` }, 502);
  }

  const html = (await res.text()).trim();
  if (/^invalid\s*captcha$/i.test(html) || /invalid\s*captcha/i.test(html)) {
    return initSngplCaptcha(fetcher, { retry: true, message: 'Incorrect CAPTCHA. Please try again.' });
  }
  if (!html || /bill is not available|incorrect consumer number/i.test(html)) {
    return reply({ ok: false, message: html || 'Bill is not available for this SNGPL consumer.' }, 404);
  }
  if (/login required to view bill/i.test(html)) {
    return reply({ ok: false, message: 'SNGPL requires Consumer Portal login for this account type.' }, 403);
  }

  const parsed = parseSngplBillDetails(html);
  if (parsed.amount === null || parsed.amount <= 0) {
    return reply({ ok: false, message: 'SNGPL bill page did not contain a readable monthly bill amount' }, 502);
  }
  if (!parsed.billMonth) {
    return reply({ ok: false, message: 'SNGPL bill page did not contain a readable billing month' }, 502);
  }
  if (!allowLatest && parsed.billMonth !== month) {
    return reply(
      { ok: false, message: `Latest SNGPL bill is for ${parsed.billMonth}, not ${month}`, billMonth: parsed.billMonth },
      409
    );
  }

  return reply({
    ok: true,
    provider: 'sngpl',
    month: allowLatest ? month : parsed.billMonth,
    invoiceMonth: parsed.billMonth,
    amount: parsed.amount,
    due: parsed.due,
    paymentStatus: '',
    breakdown: {
      currentBill: parsed.currentBill,
      arrears: parsed.arrears,
      payableWithinDueDate: parsed.payableWithinDueDate,
      payableAfterDueDate: parsed.payableAfterDueDate,
      latePaymentSurcharge: parsed.latePaymentSurcharge
    },
    source: 'SNGPL Official Bill (sngpl.com.pk)'
  });
}

export function createWorker({
  fetch: injectedFetch = globalThis.fetch,
  now = () => new Date(),
  browserClient
} = {}) {
  return {
    async fetch(request, env) {
      const url = new URL(request.url);
      const isApiRoute = url.pathname === '/api/fetch' || url.pathname === '/api/health';
      if (!isApiRoute) {
        return env?.ASSETS ? env.ASSETS.fetch(request) : new Response('Not found', { status: 404 });
      }

      const cors = resolveCors(request, url, env);
      if (request.method === 'OPTIONS') {
        if (!cors.allowed) {
          return withCorsHeaders(reply({ ok: false, message: 'Origin not allowed' }, 403), cors.headers);
        }
        return new Response(null, { status: 204, headers: cors.headers });
      }

      if (!cors.allowed) {
        return withCorsHeaders(reply({ ok: false, message: 'Origin not allowed' }, 403), cors.headers);
      }

      if (url.pathname === '/api/health') {
        const projectId = (typeof env?.FIREBASE_PROJECT_ID === 'string' && env.FIREBASE_PROJECT_ID.trim()) || FIREBASE_PROJECT_ID;
        return withCorsHeaders(reply({ ok: true, service: 'hisabbook-api', projectId }), cors.headers);
      }

      if (request.method !== 'POST') {
        return withCorsHeaders(reply({ ok: false, message: 'POST required' }, 405), cors.headers);
      }

      const authHeader = request.headers.get('Authorization') || '';
      const bearerMatch = authHeader.match(/^Bearer\s+(.+)$/i);
      const auth = await verifyFirebaseIdToken(bearerMatch?.[1] || '', env, injectedFetch, now);
      if (!auth.ok) {
        return withCorsHeaders(reply({ ok: false, authRequired: true, message: auth.message }, 401), cors.headers);
      }

      let data;
      try {
        data = await request.json();
      } catch {
        return withCorsHeaders(reply({ ok: false, message: 'Invalid request' }, 400), cors.headers);
      }

      if (
        !data ||
        typeof data.householdId !== 'string' ||
        !/^[A-Za-z0-9_-]{3,128}$/.test(data.householdId.trim()) ||
        !PROVIDERS.has(data.provider) ||
        typeof data.account !== 'string' ||
        !/^[A-Za-z0-9@._+/:, -]{1,80}$/.test(data.account.trim()) ||
        !/^\d{4}-(0[1-9]|1[0-2])$/.test(data.month)
      ) {
        return withCorsHeaders(reply({ ok: false, message: 'Invalid household, account, or month' }, 400), cors.headers);
      }

      if (data.ntlno !== undefined && (typeof data.ntlno !== 'string' || data.ntlno.trim().length > 40)) {
        return withCorsHeaders(reply({ ok: false, message: 'Invalid NTL number' }, 400), cors.headers);
      }

      if (data.password !== undefined && (typeof data.password !== 'string' || data.password.length > 128)) {
        return withCorsHeaders(reply({ ok: false, message: 'Invalid password' }, 400), cors.headers);
      }

      const authz = await authorizeHouseholdBillFetch({
        householdId: data.householdId.trim(),
        idToken: auth.idToken,
        uid: auth.uid,
        email: auth.email,
        env,
        fetcher: injectedFetch
      });
      if (!authz.ok) {
        return withCorsHeaders(reply({ ok: false, message: authz.message }, authz.status), cors.headers);
      }

      const allowLatest = Boolean(data.allowLatest);
      const encodeUserSession = (obj) => encodeSession({ ...obj, uid: auth.uid });
      const decodedSession = data.sessionToken ? decodeSession(data.sessionToken) : null;
      if (decodedSession?.uid && decodedSession.uid !== auth.uid) {
        return withCorsHeaders(reply({ ok: false, message: 'Session does not belong to current user' }, 403), cors.headers);
      }

      const reqPayload = { ...data, allowLatest };
      const finish = (resPromise) => Promise.resolve(resPromise).then((res) => withCorsHeaders(res, cors.headers));

      switch (data.provider) {
        case 'rwasa':
          return finish(fetchRwasaBill(reqPayload, injectedFetch));
        case 'nayatel':
          return finish(fetchNayatelBill(reqPayload, injectedFetch, now()));
        case 'sngpl': {
          if (env?.MYBROWSER) {
            try {
              const s = decodedSession;
              if (data.action === 'cancelCaptcha') {
                await closeBrowserSession(env, s?.sessionId, browserClient);
                return finish(reply({ ok: false, cancelled: true }));
              }
              if (data.action === 'refreshCaptcha' && s?.mode === 'browser' && s.sessionId) {
                const out = await refreshBrowserCaptchaSession({
                  provider: 'sngpl',
                  sessionId: s.sessionId,
                  env,
                  client: browserClient,
                  encodeSession: encodeUserSession
                });
                return finish(reply(out));
              }
              if (typeof data.captcha === 'string' && data.captcha.trim() && s?.mode === 'browser' && s.sessionId) {
                const res = await verifySngplInBrowser({
                  account: data.account,
                  month: data.month,
                  allowLatest,
                  sessionId: s.sessionId,
                  captcha: data.captcha,
                  env,
                  client: browserClient,
                  encodeSession: encodeUserSession,
                  parseSngplBillText,
                  parseSngplBillHtml,
                  parseSngplBillDetails,
                  resolveMonthlyAmount,
                  parseBillingMonth
                });
                return finish(reply(res.body, res.status));
              }
              const initOut = await initBrowserCaptchaSession({
                provider: 'sngpl',
                env,
                client: browserClient,
                encodeSession: encodeUserSession
              });
              return finish(reply(initOut));
            } catch (err) {
              return finish(reply({ ok: false, message: `SNGPL browser session error: ${err.message}` }, 502));
            }
          }

          if (data.action === 'refreshCaptcha' && data.sessionToken) {
            const s = decodedSession;
            if (s?.provider === 'sngpl' && s.cookies) {
              try {
                const imgOut = await fetchSngplCaptchaImage(s.cookies, injectedFetch);
                return finish(
                  reply({
                    ok: false,
                    needsCaptcha: true,
                    provider: 'sngpl',
                    officialUrl: 'https://www.sngpl.com.pk/login.jsp?mdids=85',
                    sessionToken: encodeUserSession({ provider: 'sngpl', cookies: imgOut.cookies }),
                    captchaDataUrl: imgOut.captchaDataUrl
                  })
                );
              } catch {
                // fall through to fresh session
              }
            }
            return finish(initSngplCaptcha(injectedFetch, {}, encodeUserSession));
          }
          if (typeof data.captcha === 'string' && data.captcha.trim() && data.sessionToken) {
            return finish(verifySngplCaptcha(reqPayload, injectedFetch, encodeUserSession));
          }
          return finish(initSngplCaptcha(injectedFetch, {}, encodeUserSession));
        }
        case 'iesco': {
          if (env?.MYBROWSER) {
            try {
              const s = decodedSession;
              if (data.action === 'cancelCaptcha') {
                await closeBrowserSession(env, s?.sessionId, browserClient);
                return finish(reply({ ok: false, cancelled: true }));
              }
              if (data.action === 'refreshCaptcha' && s?.mode === 'browser' && s.sessionId) {
                const out = await refreshBrowserCaptchaSession({
                  provider: 'iesco',
                  sessionId: s.sessionId,
                  env,
                  client: browserClient,
                  encodeSession: encodeUserSession
                });
                return finish(reply(out));
              }
              if (typeof data.captcha === 'string' && data.captcha.trim() && s?.mode === 'browser' && s.sessionId) {
                const res = await verifyIescoInBrowser({
                  account: data.account,
                  month: data.month,
                  allowLatest,
                  sessionId: s.sessionId,
                  captcha: data.captcha,
                  env,
                  client: browserClient,
                  encodeSession: encodeUserSession,
                  parseIescoBillText,
                  parseIescoBillHtml
                });
                return finish(reply(res.body, res.status));
              }
              const initOut = await initBrowserCaptchaSession({
                provider: 'iesco',
                env,
                client: browserClient,
                encodeSession: encodeUserSession
              });
              return finish(reply(initOut));
            } catch (err) {
              return finish(reply({ ok: false, message: `IESCO browser session error: ${err.message}` }, 502));
            }
          }

          if (data.action === 'refreshCaptcha' && data.sessionToken) {
            const s = decodedSession;
            if (s?.provider === 'iesco' && s.cookies) {
              try {
                const captchaDataUrl = await fetchIescoCaptchaImage(s.cookies, null, injectedFetch);
                return finish(
                  reply({
                    ok: false,
                    needsCaptcha: true,
                    provider: 'iesco',
                    officialUrl: 'https://bill.pitc.com.pk/iescobill',
                    sessionToken: data.sessionToken,
                    captchaDataUrl
                  })
                );
              } catch {
                // fall through to fresh session
              }
            }
            return finish(initIescoCaptcha(injectedFetch, {}, encodeUserSession));
          }
          if (typeof data.captcha === 'string' && data.captcha.trim() && data.sessionToken) {
            return finish(verifyIescoCaptcha(reqPayload, injectedFetch, encodeUserSession));
          }
          return finish(initIescoCaptcha(injectedFetch, {}, encodeUserSession));
        }
        default:
          return finish(reply({ ok: false, message: 'Unknown provider' }, 400));
      }
    }
  };
}

export default createWorker();
