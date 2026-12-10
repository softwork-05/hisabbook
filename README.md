# HisabBook PWA

Free-tier **two-user shared household** utility billing & reimbursement web app powered by **GitHub Pages**, **Firebase (Google Sign-In + Cloud Firestore)**, and **Cloudflare Workers + Browser Rendering**.

## Architecture

- **Frontend (`./public`)**: Hosted on GitHub Pages (`.github/workflows/deploy.yml`). Automatically runs `npm test` and deploys `./public` on every push to `main`.
- **Shared Household Database (`hisab-book-33f62`)**:
  - **Household Owner & Cousin Roles**: Members sign in with their own Google accounts (`Firebase Auth`), accept email invitations into `/households/{householdId}`, and sync in real time across desktop and mobile.
  - **Role-Specific Dashboards**: Emerald Green payable dashboard (`Owner`) and Ocean Blue receivable dashboard (`Cousin`), sharing the same verified invoices.
  - **Reimbursements & Confirmations**: Full and partial payments create `pending_confirmation` records under `/households/{hid}/reimbursements`; balances decrease only once the receiving member clicks **Confirm Received**.
  - **Private Personal Expenses**: Stored strictly per UID under `/users/{uid}/personalExpenses` so personal expenses remain completely private and never charge the household.
  - **Security & Android Compatibility**: Enforced by [firestore.rules](file:///c:/Users/Mustajab/Downloads/hisabbook/firestore.rules) (preserves existing household-scoped Android subcollections while disallowing passwords, CAPTCHA tokens, self-confirmation, and unauthorized joins).
- **Backend API (`worker.js` & `browser-providers.js`)**: Cloudflare Worker verifying Firebase ID tokens (`RS256`), enforcing CORS origins (`https://softwork-05.github.io`), fetching RWASA/Nayatel bills, and running Browser Rendering human CAPTCHA verification for IESCO & SNGPL.

## Default Split Configuration

| Provider | My Share (Owner) | Cousin Share |
|---|---:|---:|
| IESCO Electricity | 100% | 0% |
| SNGPL Gas | 40% | 60% |
| Nayatel Internet | 50% | 50% |
| RWASA Water | 50% | 50% |
| Security Fund (`Rs. 500`) | 50% (`Rs. 250`) | 50% (`Rs. 250`) |

Shares remain editable by the household owner and must sum to `100%`. Missing bills stay pending and are never treated as zero.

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

Deploy Cloudflare Worker (after `npx wrangler login` and `workers.dev` subdomain onboarding):

```bash
npm run deploy
```
Cloudflare automatic deployment enabled.
