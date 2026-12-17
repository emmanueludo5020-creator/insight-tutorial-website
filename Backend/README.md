# Insight Tutorial Portal (Frontend + Backend)

## Project Structure
- `server.js` — Express backend with PostgreSQL, JWT auth, email OTP via Nodemailer, and Paystack payment verification/webhooks.
- `schema.sql` — PostgreSQL database tables (`users`, `email_otps`, `payments`, `enrollments`, `unlocked_compilations`).
- `package.json` — Dependencies and start scripts.
- `.env.example` — Environment variables template.
- `public/index.html` — Production frontend (with developer preview bar removed and live API wiring snippet included).

## Quick Setup
1. Copy `.env.example` to `.env` and fill in your `DATABASE_URL`, `JWT_SECRET`, `PAYSTACK_SECRET_KEY`, `PAYSTACK_PUBLIC_KEY`, and SMTP credentials.
2. Run `schema.sql` in your PostgreSQL database (Supabase, Neon, Render Postgres, or Railway Postgres).
3. Run `npm install`.
4. Place your original `index.html` (without the `#dev-preview-bar` and `#dev-preview-reopen` elements) inside `public/index.html`.
5. Run `npm start`.

## Cloud Deployment (Render / Railway)
- **Build Command:** `npm install`
- **Start Command:** `npm start`
- **Paystack Webhook URL:** `https://your-domain.com/api/payments/webhook`
