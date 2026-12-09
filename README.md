# HisabBook PWA

Free-tier utility bill reimbursement ledger and live fetcher powered by **GitHub Pages**, **Firebase (Google Sign-In + Cloud Firestore)**, and **Cloudflare Workers + Browser Rendering**.

## Architecture

- **Frontend (`./public`)**: Hosted on GitHub Pages (`.github/workflows/deploy.yml`). Automatically builds and deploys on every push to `main`.
- **Authentication & Database**: Firebase project `hisab-book-33f62` using Google Sign-In (`Firebase Auth`) and per-user Cloud Firestore storage (`users/<uid>/settings/config`, `users/<uid>/months/<YYYY-MM>`, `users/<uid>/history/*`) protected by `firestore.rules`.
- **Backend API (`worker.js` & `browser-providers.js`)**: Cloudflare Worker verifying Firebase ID tokens (`RS256`), enforcing CORS origins (`https://softwork-05.github.io`), fetching RWASA/Nayatel bills, and coordinating human-in-the-loop Browser Rendering CAPTCHA sessions for IESCO & SNGPL.

## Monthly Reimbursement Logic

- The selected dashboard month defaults to the current calendar month and represents the **reimbursement period**.
- Fetching on the current month pulls the latest available invoice per provider (e.g. November IESCO/SNGPL alongside December RWASA) while displaying each bill's true `invoiceMonth`, due date, and payment status separately.
- Previously settled or duplicate invoices across months are excluded from the payable total (`Cousin ko dene hain`). Missing bills stay pending and are never counted as zero.
- Default shares: IESCO `100%`, SNGPL `40%`, Nayatel `50%`, RWASA `50%`, Security Fund `PKR 500 × 50% = PKR 250`.

## Local Development & Deployment

```bash
npm install
npm test
npm run dev
```

Deploy Firestore rules:

```bash
firebase deploy --only firestore:rules --project hisab-book-33f62
```

Deploy Cloudflare Worker (after `npx wrangler login`):

```bash
npm run deploy
```
