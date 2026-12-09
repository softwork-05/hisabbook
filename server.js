import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import worker from './worker.js';
import { FIREBASE_CONFIG } from './public/firebase-config.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(__dirname, 'public');
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

function buildAllowedOrigins(req) {
  const rawEnvOrigins = typeof process.env.ALLOWED_ORIGINS === 'string' ? process.env.ALLOWED_ORIGINS : '';
  const origins = new Set(
    (rawEnvOrigins || 'https://softwork-05.github.io')
      .split(',')
      .map((s) => s.trim().replace(/\/+$/, ''))
      .filter(Boolean)
  );

  const reqOrigin = typeof req.headers.origin === 'string' ? req.headers.origin.trim().replace(/\/+$/, '') : '';
  if (/^https:\/\/ais-(?:dev|pre)-[a-z0-9-]+\.[a-z0-9-]+\.run\.app$/i.test(reqOrigin)) {
    origins.add(reqOrigin);
  }

  return [...origins].join(',');
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', true);

app.use('/api', express.raw({ type: '*/*', limit: '2mb' }));

app.use(async (req, res, next) => {
  if (req.path !== '/api/fetch' && req.path !== '/api/health') {
    return next();
  }

  try {
    const forwardedProto = String(req.headers['x-forwarded-proto'] || '')
      .split(',')[0]
      .trim();
    const host = String(req.headers['x-forwarded-host'] || req.headers.host || `127.0.0.1:${PORT}`)
      .split(',')[0]
      .trim();
    const proto =
      forwardedProto ||
      (req.headers.origin?.startsWith('https://') && req.headers.origin.includes(host) ? 'https' : 'http');

    const fullUrl = `${proto}://${host}${req.originalUrl}`;
    const headers = new Headers();
    for (const [key, value] of Object.entries(req.headers)) {
      if (value === undefined) continue;
      if (Array.isArray(value)) {
        for (const v of value) headers.append(key, v);
      } else {
        headers.set(key, String(value));
      }
    }

    const hasBody = req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS';
    const body = hasBody && Buffer.isBuffer(req.body) && req.body.length > 0 ? req.body : undefined;

    const webRequest = new Request(fullUrl, {
      method: req.method,
      headers,
      body
    });

    const env = {
      FIREBASE_PROJECT_ID: FIREBASE_CONFIG.projectId,
      ALLOWED_ORIGINS: buildAllowedOrigins(req)
    };

    const webResponse = await worker.fetch(webRequest, env);
    res.status(webResponse.status);
    webResponse.headers.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (lower === 'transfer-encoding' || lower === 'content-encoding' || lower === 'content-length') return;
      res.setHeader(key, value);
    });

    const buf = Buffer.from(await webResponse.arrayBuffer());
    res.send(buf);
  } catch (err) {
    console.error('[HisabBook API Error]', err);
    res.status(500).json({ ok: false, message: err?.message || 'Internal server error' });
  }
});

app.use(express.static(publicDir));

app.use((req, res) => {
  if (req.method === 'GET' && !path.extname(req.path)) {
    return res.sendFile(path.join(publicDir, 'index.html'));
  }
  return res.status(404).send('Not found');
});

app.listen(PORT, HOST, () => {
  console.log(`HisabBook listening on http://${HOST}:${PORT}`);
});
