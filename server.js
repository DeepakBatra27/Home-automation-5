// server.js
require('dotenv').config();
const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const nodemailer = require('nodemailer');
const axios = require('axios');
const path = require('path');

const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static(__dirname)); // serve index.html if present

// --- DB connection ---
const db = mysql.createConnection({
  host: process.env.MYSQL_HOST || 'localhost',
  user: process.env.MYSQL_USER || 'root',
  password: process.env.MYSQL_PASS || '',
  database: process.env.MYSQL_DB || 'rakshak_db',
});
db.connect(err => {
  if (err) {
    console.error('❌ MySQL Connection Failed:', err);
    process.exit(1);
  }
  console.log('✅ MySQL Connected');
});

// --- mailer ---
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_SERVER,
  port: parseInt(process.env.SMTP_PORT || '465'),
  secure: true,
  auth: {
    user: process.env.SENDER_EMAIL,
    pass: process.env.SENDER_PASS,
  },
});

transporter
  .verify()
  .then(() => console.log('📧 SMTP ready'))
  .catch(e => console.warn('⚠ SMTP verify failed', e));

// --- config ---
const JWT_SECRET = process.env.JWT_SECRET || 'rakshak_secret';
const BLYNK_AUTH = process.env.BLYNK_AUTH || process.env.BLYNK_TOKEN;

// helper for datetime
function mysqlDateTime(d = new Date()) {
  return d.toISOString().slice(0, 19).replace('T', ' ');
}

// --- email helper ---
async function sendUnauthorizedEmail(details = '') {
  const mailOptions = {
    from: `"Rakshak Security" <${process.env.SENDER_EMAIL}>`,
    to: process.env.RECIPIENT_EMAIL,
    subject: '⚠ Rakshak — Unauthorized fingerprint attempt',
    text:
      `An unauthorized fingerprint unlock attempt was detected.\n\n` +
      `${details}\n\n` +
      `If this was legitimate, please sign in to the Rakshak web app to enable fingerprint access.`,
  };
  try {
    const info = await transporter.sendMail(mailOptions);
    console.log('📧 Alert email sent:', info.response || info);
  } catch (e) {
    console.error('❌ Failed to send email:', e);
  }
}

// --- API endpoints ---

// Register user
app.post('/api/register', async (req, res) => {
  const { username, password, email } = req.body;
  if (!username || !password || !email)
    return res.status(400).json({ success: false, message: 'Missing fields' });

  try {
    const hashed = await bcrypt.hash(password, 10);
    db.query(
      'INSERT INTO users (username, password, email) VALUES (?, ?, ?)',
      [username, hashed, email],
      err => {
        if (err) return res.status(500).json({ success: false, message: 'DB error' });
        res.json({ success: true, message: 'User registered' });
      }
    );
  } catch (e) {
    res.status(500).json({ success: false, message: 'Hash error' });
  }
});

// Login -> returns JWT
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res.status(400).json({ success: false, message: 'Missing credentials' });

  db.query('SELECT * FROM users WHERE username = ?', [username], async (err, rows) => {
    if (err) return res.status(500).json({ success: false, message: 'DB error' });
    if (rows.length === 0) return res.status(401).json({ success: false, message: 'User not found' });

    const user = rows[0];
    const match = user.password.startsWith('$2')
      ? await bcrypt.compare(password, user.password)
      : password === user.password;

    if (!match) return res.status(401).json({ success: false, message: 'Invalid password' });

    const token = jwt.sign({ userId: user.id, username: user.username }, JWT_SECRET, { expiresIn: '2h' });
    const expiresAt = new Date(Date.now() + 2 * 60 * 60 * 1000);

    db.query(
      'INSERT INTO sessions (user_id, token, expires_at, created_at) VALUES (?, ?, ?, ?)',
      [user.id, token, mysqlDateTime(expiresAt), mysqlDateTime()],
      e => {
        if (e) console.warn('Warning: session insert failed', e);
        res.json({ success: true, token });
      }
    );
  });
});

// Verify token middleware
function verifyToken(req, res, next) {
  const auth = req.headers['authorization'];
  const token = auth && auth.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'No token provided' });
  jwt.verify(token, JWT_SECRET, (err, payload) => {
    if (err) return res.status(403).json({ message: 'Invalid token' });
    req.user = payload;
    next();
  });
}

// Access log from ESP32
app.post('/api/access-log', (req, res) => {
  const { device_id, method, user_id, timestamp, success } = req.body;
  const ts = timestamp || mysqlDateTime();
  db.query(
    'INSERT INTO access_logs (device_id, method, user_id, timestamp, success) VALUES (?, ?, ?, ?, ?)',
    [device_id || 'DOOR_001', method || 'unknown', user_id || null, ts, success === false ? 0 : 1],
    async err => {
      if (err) return res.status(500).json({ success: false, message: 'DB error' });
      if (success === false) {
        await sendUnauthorizedEmail(`Method: ${method}\nTime: ${ts}`);
      }
      res.json({ success: true });
    }
  );
});

// --- ✅ UNLOCK DOOR (instant Blynk trigger + DB log) ---
app.post('/api/unlock', verifyToken, async (req, res) => {
  try {
    const blynkUrl = `https://blynk.cloud/external/api/update?token=${BLYNK_AUTH}&V4=1`;
    await axios.get(blynkUrl);
    console.log('🚪 Door unlock signal sent via Blynk');

    db.query(
      'INSERT INTO commands (device_id, command, authorized_by) VALUES (?, ?, ?)',
      ['DOOR_001', 'unlock', req.user.userId],
      err => {
        if (err) console.warn('DB insert failed for unlock:', err);
      }
    );
    res.json({ success: true, message: 'Door unlock signal sent to Blynk' });
  } catch (err) {
    console.error('❌ Failed to unlock via Blynk:', err.message);
    res.status(500).json({ success: false, message: 'Blynk unlock failed' });
  }
});

// ESP32 polls for queued commands
app.get('/api/check-command', (req, res) => {
  const device = req.query.device || 'DOOR_001';
  db.query(
    'SELECT * FROM commands WHERE device_id=? AND executed=FALSE ORDER BY id DESC LIMIT 1',
    [device],
    (err, rows) => {
      if (err) return res.status(500).json({ success: false, message: 'DB error' });
      if (rows.length > 0) {
        const cmd = rows[0];
        db.query('UPDATE commands SET executed=TRUE WHERE id=?', [cmd.id], () => {
          res.json({ command: cmd.command });
        });
      } else {
        res.json({ command: 'none' });
      }
    }
  );
});

// --- Authorization check for fingerprint ---
app.get('/api/is-authorized', (req, res) => {
  db.query('SELECT * FROM sessions WHERE expires_at > NOW() ORDER BY expires_at DESC LIMIT 1', async (err, rows) => {
    if (err) {
      console.error('is-authorized DB error', err);
      return res.status(500).json({ authorized: false });
    }
    if (rows.length > 0) {
      return res.json({ authorized: true, user_id: rows[0].user_id });
    } else {
      await sendUnauthorizedEmail('Fingerprint attempt while no one signed in.');
      db.query(
        'INSERT INTO access_logs (device_id, method, user_id, timestamp, success) VALUES (?, ?, ?, NOW(), ?)',
        ['DOOR_001', 'Fingerprint - Unauthorized', null, 0]
      );
      return res.json({ authorized: false });
    }
  });
});

// fetch access logs
app.get('/api/access-logs', verifyToken, (req, res) => {
  db.query('SELECT * FROM access_logs ORDER BY id DESC LIMIT 50', (err, rows) => {
    if (err) return res.status(500).json({ success: false, message: 'DB error' });
    res.json(rows);
  });
});

// start server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 Rakshak server running on http://localhost:${PORT}`));
