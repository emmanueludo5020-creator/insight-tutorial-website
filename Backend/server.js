require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';

// PostgreSQL Pool
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

// Nodemailer Transporter
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 465),
  secure: process.env.SMTP_SECURE !== 'false',
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});

// Raw body capture for Paystack Webhook signature verification
app.use(express.json({
  limit: '5mb',
  verify: (req, res, buf) => {
    req.rawBody = buf.toString();
  }
}));
app.use(cors());
app.use(express.static(path.join(__dirname, 'public')));

// Helper: Generate JWT
function signToken(user) {
  return jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}

// Middleware: Require Auth
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ ok: false, message: 'Authentication required' });

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ ok: false, message: 'Invalid or expired token' });
  }
}

// Helper: Format DB user row for frontend
function formatUser(u) {
  return {
    id: u.id,
    firstName: u.first_name,
    lastName: u.last_name,
    email: u.email,
    status: u.status,
    university: u.university,
    level: u.level,
    gender: u.gender,
    dob: u.dob,
    phone: u.phone,
    faculty: u.faculty,
    department: u.department,
    attendanceMode: u.attendance_mode,
    avatarUrl: u.avatar_url,
    regNo: u.reg_no,
    profileCompleted: u.profile_completed
  };
}

// Helper: Authoritative price lookup (never trust client-sent prices)
const PRICE_CATALOG = {
  'bundle:100 Level-online': { amount: 5000, level: '100 Level', mode: 'Online' },
  'bundle:100 Level-onsite': { amount: 10000, level: '100 Level', mode: 'On-site' },
  'bundle:200 Level-online': { amount: 6000, level: '200 Level', mode: 'Online' },
  'bundle:200 Level-onsite': { amount: 12000, level: '200 Level', mode: 'Physical' },
  'hardcopy:comp-100l-hard': { amount: 12000 },
  'hardcopy:comp-200l-hard': { amount: 12700 },
  'softcopy:comp-100l': { amount: 6500 },
  'softcopy:comp-200l': { amount: 7000 }
};

// ==================== HEALTH CHECK ====================
app.get('/api/health', (req, res) => res.json({ ok: true, status: 'running' }));

// ==================== 1. SEND EMAIL OTP ====================
app.post('/api/auth/send-otp', async (req, res) => {
  try {
    const email = (req.body.email || '').trim().toLowerCase();
    const purpose = req.body.purpose || 'signup';
    if (!email || !email.includes('@')) {
      return res.status(400).json({ ok: false, message: 'Valid email is required.' });
    }

    const otpCode = String(Math.floor(100000 + Math.random() * 900000));
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes

    await pool.query(
      'INSERT INTO email_otps (email, otp_code, purpose, expires_at) VALUES ($1, $2, $3, $4)',
      [email, otpCode, purpose, expiresAt]
    );

    if (process.env.SMTP_HOST && process.env.SMTP_USER) {
      await transporter.sendMail({
        from: process.env.EMAIL_FROM || process.env.SMTP_USER,
        to: email,
        subject: 'Insight Tutorial — Your Verification OTP',
        html: `
          <div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #eee;border-radius:12px;">
            <h2 style="color:#1E0E3E;margin:0 0 8px;">Insight Tutorial</h2>
            <p style="color:#444;font-size:14px;">Use the 6-digit OTP below to verify your email address:</p>
            <div style="font-size:28px;font-weight:bold;letter-spacing:6px;color:#1E0E3E;background:#F3EEFF;padding:14px;text-align:center;border-radius:8px;margin:16px 0;">
              ${otpCode}
            </div>
            <p style="color:#777;font-size:12px;">This code expires in 10 minutes.</p>
          </div>
        `
      });
    } else {
      console.log(`[DEV OTP] ${email} -> ${otpCode}`);
    }

    res.json({ ok: true, message: `OTP sent to ${email}` });
  } catch (err) {
    console.error('send-otp error:', err);
    res.status(500).json({ ok: false, message: 'Failed to send OTP.' });
  }
});

// ==================== 2. VERIFY EMAIL OTP ====================
app.post('/api/auth/verify-otp', async (req, res) => {
  try {
    const email = (req.body.email || '').trim().toLowerCase();
    const code = (req.body.code || '').trim();

    const result = await pool.query(
      `SELECT id FROM email_otps
       WHERE email = $1 AND otp_code = $2 AND expires_at > NOW()
       ORDER BY created_at DESC LIMIT 1`,
      [email, code]
    );

    if (result.rows.length === 0) {
      return res.status(400).json({ ok: false, verified: false, message: 'Invalid or expired OTP.' });
    }

    await pool.query('UPDATE email_otps SET verified = TRUE WHERE id = $1', [result.rows[0].id]);
    res.json({ ok: true, verified: true });
  } catch (err) {
    console.error('verify-otp error:', err);
    res.status(500).json({ ok: false, message: 'OTP verification failed.' });
  }
});

// ==================== 3. REGISTER ACCOUNT (STEP 1) ====================
app.post('/api/auth/register', async (req, res) => {
  try {
    const { firstName, lastName, status, password } = req.body;
    const email = (req.body.email || '').trim().toLowerCase();

    if (!firstName || !lastName || !email || !password) {
      return res.status(400).json({ ok: false, message: 'All required fields must be provided.' });
    }

    const otpCheck = await pool.query(
      `SELECT id FROM email_otps WHERE email = $1 AND verified = TRUE ORDER BY created_at DESC LIMIT 1`,
      [email]
    );
    if (otpCheck.rows.length === 0) {
      return res.status(400).json({ ok: false, message: 'Please verify your email OTP first.' });
    }

    const exists = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
    if (exists.rows.length > 0) {
      return res.status(409).json({ ok: false, message: 'An account with this email already exists.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const inserted = await pool.query(
      `INSERT INTO users (first_name, last_name, email, password_hash, status)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING *`,
      [firstName.trim(), lastName.trim(), email, passwordHash, status || 'Student']
    );

    const user = inserted.rows[0];
    const token = signToken(user);
    res.status(201).json({ ok: true, token, user: formatUser(user) });
  } catch (err) {
    console.error('register error:', err);
    res.status(500).json({ ok: false, message: 'Registration failed.' });
  }
});

// ==================== 4. COMPLETE PROFILE (STEP 2) ====================
app.post('/api/auth/complete-profile', requireAuth, async (req, res) => {
  try {
    const { university, level, gender, dob, phone, faculty, department, attendanceMode, avatarUrl } = req.body;
    const lvlCode = (level || '100 Level').startsWith('200') ? '200' : '100';
    const yearCode = String(new Date().getFullYear()).slice(-2);
    const regNo = `INS/${yearCode}/${lvlCode}/${String(req.user.id).padStart(4, '0')}`;

    const safeMode = university === 'University of Calabar' ? (attendanceMode || 'Online') : 'Online';

    const updated = await pool.query(
      `UPDATE users
       SET university = $1, level = $2, gender = $3, dob = $4, phone = $5,
           faculty = $6, department = $7, attendance_mode = $8, avatar_url = $9,
           reg_no = COALESCE(reg_no, $10), profile_completed = TRUE
       WHERE id = $11
       RETURNING *`,
      [university, level, gender, dob, phone, faculty, department, safeMode, avatarUrl || null, regNo, req.user.id]
    );

    res.json({ ok: true, user: formatUser(updated.rows[0]) });
  } catch (err) {
    console.error('complete-profile error:', err);
    res.status(500).json({ ok: false, message: 'Failed to save profile.' });
  }
});

// ==================== 5. SIGN IN ====================
app.post('/api/auth/signin', async (req, res) => {
  try {
    const identifier = (req.body.identifier || '').trim().toLowerCase();
    const password = req.body.password || '';

    const result = await pool.query(
      `SELECT * FROM users WHERE LOWER(email) = $1 OR REPLACE(phone, ' ', '') LIKE '%' || REPLACE($1, ' ', '') LIMIT 1`,
      [identifier]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({ ok: false, message: 'Account not found.' });
    }

    const user = result.rows[0];
    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      return res.status(401).json({ ok: false, message: 'Incorrect password.' });
    }

    const token = signToken(user);
    res.json({ ok: true, token, user: formatUser(user) });
  } catch (err) {
    console.error('signin error:', err);
    res.status(500).json({ ok: false, message: 'Sign-in failed.' });
  }
});

// ==================== 6. GET CURRENT USER + PURCHASES ====================
app.get('/api/auth/me', requireAuth, async (req, res) => {
  try {
    const userRes = await pool.query('SELECT * FROM users WHERE id = $1', [req.user.id]);
    if (userRes.rows.length === 0) return res.status(404).json({ ok: false, message: 'User not found' });

    const enrollRes = await pool.query(
      'SELECT level, mode FROM enrollments WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1',
      [req.user.id]
    );
    const compRes = await pool.query(
      'SELECT compilation_id FROM unlocked_compilations WHERE user_id = $1',
      [req.user.id]
    );

    res.json({
      ok: true,
      user: formatUser(userRes.rows[0]),
      activeBundle: enrollRes.rows[0] || null,
      unlockedSoftCopies: compRes.rows.map(r => r.compilation_id)
    });
  } catch (err) {
    console.error('me error:', err);
    res.status(500).json({ ok: false, message: 'Failed to load account.' });
  }
});

// ==================== 7. FORGOT PASSWORD ====================
app.post('/api/auth/forgot-password', async (req, res) => {
  res.json({ ok: true, message: 'If that account exists, a recovery OTP has been sent.' });
});

// ==================== 8. INITIALIZE PAYSTACK PAYMENT ====================
app.post('/api/payments/initialize', requireAuth, async (req, res) => {
  try {
    const { kind, id, label } = req.body;
    const catalogItem = PRICE_CATALOG[`${kind}:${id}`];
    if (!catalogItem) {
      return res.status(400).json({ ok: false, message: 'Invalid payment item.' });
    }

    const userRes = await pool.query('SELECT email FROM users WHERE id = $1', [req.user.id]);
    const email = userRes.rows[0].email;
    const reference = `INS_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;

    await pool.query(
      `INSERT INTO payments (user_id, reference, kind, item_id, label, amount_ngn, status)
       VALUES ($1, $2, $3, $4, $5, $6, 'pending')`,
      [req.user.id, reference, kind, id, label, catalogItem.amount]
    );

    const psRes = await fetch('https://api.paystack.co/transaction/initialize', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        email,
        amount: catalogItem.amount * 100,
        reference,
        callback_url: `${process.env.CLIENT_URL || ''}/?payment_ref=${reference}`,
        metadata: { userId: req.user.id, kind, itemId: id }
      })
    });

    const psData = await psRes.json();
    if (!psData.status) {
      return res.status(502).json({ ok: false, message: psData.message || 'Paystack init failed' });
    }

    res.json({
      ok: true,
      reference,
      authorizationUrl: psData.data.authorization_url,
      accessCode: psData.data.access_code
    });
  } catch (err) {
    console.error('payments/initialize error:', err);
    res.status(500).json({ ok: false, message: 'Payment initialization failed.' });
  }
});

// Helper: Fulfill verified payment
async function fulfillPayment(reference) {
  const payRes = await pool.query('SELECT * FROM payments WHERE reference = $1', [reference]);
  if (payRes.rows.length === 0) return null;
  const p = payRes.rows[0];
  if (p.status === 'success') return p;

  await pool.query(
    `UPDATE payments SET status = 'success', verified_at = NOW() WHERE reference = $1`,
    [reference]
  );

  if (p.kind === 'bundle') {
    const info = PRICE_CATALOG[`bundle:${p.item_id}`];
    if (info) {
      await pool.query(
        `INSERT INTO enrollments (user_id, level, mode, payment_reference)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (user_id, level) DO UPDATE SET mode = EXCLUDED.mode, payment_reference = EXCLUDED.payment_reference`,
        [p.user_id, info.level, info.mode, reference]
      );
    }
  } else if (p.kind === 'softcopy') {
    await pool.query(
      `INSERT INTO unlocked_compilations (user_id, compilation_id, payment_reference)
       VALUES ($1, $2, $3)
       ON CONFLICT (user_id, compilation_id) DO NOTHING`,
      [p.user_id, p.item_id, reference]
    );
  }
  return p;
}

// ==================== 9. VERIFY PAYSTACK PAYMENT ====================
app.get('/api/payments/verify/:reference', requireAuth, async (req, res) => {
  try {
    const { reference } = req.params;
    const psRes = await fetch(`https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`, {
      headers: { Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}` }
    });
    const psData = await psRes.json();

    if (psData.status && psData.data.status === 'success') {
      const fulfilled = await fulfillPayment(reference);
      return res.json({ ok: true, status: 'success', payment: fulfilled });
    }
    res.status(400).json({ ok: false, status: 'failed', message: 'Payment not verified.' });
  } catch (err) {
    console.error('payments/verify error:', err);
    res.status(500).json({ ok: false, message: 'Verification error.' });
  }
});

// ==================== 10. PAYSTACK WEBHOOK ====================
app.post('/api/payments/webhook', async (req, res) => {
  const hash = crypto
    .createHmac('sha512', process.env.PAYSTACK_SECRET_KEY || '')
    .update(req.rawBody || '')
    .digest('hex');

  if (hash !== req.headers['x-paystack-signature']) {
    return res.sendStatus(401);
  }

  const event = req.body;
  if (event && event.event === 'charge.success') {
    await fulfillPayment(event.data.reference);
  }
  res.sendStatus(200);
});

// Fallback: serve frontend for any non-API route
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Insight Tutorial server running on port ${PORT}`);
});
