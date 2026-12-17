CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  first_name VARCHAR(100) NOT NULL,
  last_name VARCHAR(100) NOT NULL,
  email VARCHAR(255) UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'Student',
  university VARCHAR(150),
  level VARCHAR(20),
  gender VARCHAR(20),
  dob DATE,
  phone VARCHAR(30),
  faculty VARCHAR(150),
  department VARCHAR(150),
  attendance_mode VARCHAR(30) DEFAULT 'Online',
  avatar_url TEXT,
  reg_no VARCHAR(40) UNIQUE,
  profile_completed BOOLEAN DEFAULT FALSE,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS email_otps (
  id SERIAL PRIMARY KEY,
  email VARCHAR(255) NOT NULL,
  otp_code VARCHAR(6) NOT NULL,
  purpose VARCHAR(30) NOT NULL DEFAULT 'signup',
  verified BOOLEAN DEFAULT FALSE,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS payments (
  id SERIAL PRIMARY KEY,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  reference VARCHAR(120) UNIQUE NOT NULL,
  kind VARCHAR(30) NOT NULL,       -- 'bundle', 'softcopy', 'hardcopy'
  item_id VARCHAR(80) NOT NULL,    -- e.g., '100 Level-online', 'comp-100l'
  label VARCHAR(255) NOT NULL,
  amount_ngn INTEGER NOT NULL,
  status VARCHAR(20) DEFAULT 'pending', -- 'pending', 'success', 'failed'
  created_at TIMESTAMPTZ DEFAULT NOW(),
  verified_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS enrollments (
  id SERIAL PRIMARY KEY,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  level VARCHAR(20) NOT NULL,
  mode VARCHAR(40) NOT NULL,
  payment_reference VARCHAR(120),
  created_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, level)
);

CREATE TABLE IF NOT EXISTS unlocked_compilations (
  id SERIAL PRIMARY KEY,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  compilation_id VARCHAR(50) NOT NULL, -- 'comp-100l', 'comp-200l'
  payment_reference VARCHAR(120),
  created_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, compilation_id)
);
