const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const Database = require('better-sqlite3');
const fs = require('fs');
const path = require('path');

const envPath = path.join(__dirname, '.env');
if (fs.existsSync(envPath)) {
  const envLines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of envLines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const separatorIndex = trimmed.indexOf('=');
    if (separatorIndex === -1) continue;

    const key = trimmed.slice(0, separatorIndex).trim();
    const value = trimmed.slice(separatorIndex + 1).trim();

    if (key && process.env[key] === undefined) {
      process.env[key] = value;
    }
  }
}

const app = express();
const isProduction = process.env.NODE_ENV === 'production';
const SESSION_COOKIE_NAME = 'safealert.sid';
const LOCATION_SMS_INTERVAL_MS = 60 * 1000;
const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || 'admin@demo.com').trim().toLowerCase();
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || 'admin123');
const PUBLIC_DOMAIN = process.env.RAILWAY_PUBLIC_DOMAIN;
const APP_BASE_URL = process.env.APP_BASE_URL
  || (PUBLIC_DOMAIN ? `https://${PUBLIC_DOMAIN}` : 'http://localhost:3000');
const DB_PATH = process.env.DB_PATH
  || (process.env.RAILWAY_VOLUME_MOUNT_PATH
    ? path.join(process.env.RAILWAY_VOLUME_MOUNT_PATH, 'sos.db')
    : path.join(__dirname, 'sos.db'));

// Trust Railway/Render reverse proxy so secure cookies work over HTTPS.
app.set('trust proxy', 1);

const db = new Database(DB_PATH);

// Database setup
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    emergency_status INTEGER DEFAULT 0,
    latitude REAL,
    longitude REAL,
    last_updated DATETIME,
    last_sms_alert_at DATETIME
  );

  CREATE TABLE IF NOT EXISTS contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    phone TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS sos_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    user_name TEXT NOT NULL,
    latitude REAL,
    longitude REAL,
    action TEXT NOT NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  );
`);

const userColumns = db.prepare('PRAGMA table_info(users)').all();
if (!userColumns.some(column => column.name === 'last_sms_alert_at')) {
  db.exec('ALTER TABLE users ADD COLUMN last_sms_alert_at DATETIME');
}

// Middleware
app.use(express.json({ limit: '100kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
  secret: process.env.SESSION_SECRET || 'sos-demo-secret-key-2024',
  name: SESSION_COOKIE_NAME,
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 24 * 60 * 60 * 1000,
    sameSite: isProduction ? 'none' : 'lax',
    secure: isProduction,
    httpOnly: true
  }
}));

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function normalizeName(name) {
  return String(name || '').trim().replace(/\s+/g, ' ');
}

function normalizePhoneNumber(phone) {
  return String(phone || '').replace(/[^\d+]/g, '');
}

function parseCoordinate(value) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isValidPassword(password) {
  return typeof password === 'string' && password.length >= 6;
}

function isValidPhoneNumber(phone) {
  return /^\+?\d{7,15}$/.test(phone);
}

function isValidLatitude(latitude) {
  return Number.isFinite(latitude) && latitude >= -90 && latitude <= 90;
}

function isValidLongitude(longitude) {
  return Number.isFinite(longitude) && longitude >= -180 && longitude <= 180;
}

function getPublicAppUrl(req) {
  return APP_BASE_URL || `${req.protocol}://${req.get('host')}`;
}

function shouldSendLocationSms(lastSmsAlertAt) {
  if (!lastSmsAlertAt) return true;
  return Date.now() - new Date(`${lastSmsAlertAt} UTC`).getTime() >= LOCATION_SMS_INTERVAL_MS;
}

function requireAuth(req, res, next) {
  if (req.session.userId === undefined || req.session.userId === null) {
    return res.status(401).json({ error: 'Not authenticated' });
  }
  next();
}

function requireUser(req, res, next) {
  if (req.session.userId === undefined || req.session.userId === null || req.session.isAdmin) {
    return res.status(403).json({ error: 'User access required' });
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.isAdmin) {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
}

function buildEmergencySms(userName, latitude, longitude, req, type = 'alert') {
  const locationLink = `https://maps.google.com/?q=${latitude},${longitude}`;
  const intro = type === 'update'
    ? `SafeAlert update: ${userName}'s live location has changed.`
    : `SafeAlert SOS: ${userName} has triggered an emergency alert.`;

  return [
    intro,
    `Location: ${locationLink}`,
    `Open dashboard: ${getPublicAppUrl(req)}/admin.html`
  ].join(' ');
}

function formatTwilioError(data) {
  const code = data && data.code ? Number(data.code) : null;
  const message = data && data.message ? data.message : 'Failed to send SMS';

  if (code === 63038) {
    return 'Twilio daily SMS limit reached for this account. Wait for the limit to reset or upgrade the account.';
  }

  if (code === 21608) {
    return 'Twilio trial accounts can only send SMS to verified recipient numbers.';
  }

  if (code === 21408) {
    return 'SMS permissions for the destination region are not enabled in Twilio.';
  }

  if (code === 21614) {
    return 'The destination phone number is invalid or cannot receive SMS.';
  }

  return code ? `${message} (Twilio ${code})` : message;
}

async function sendSms(to, body) {
  const accountSid = process.env.TWILIO_ACCOUNT_SID;
  const authToken = process.env.TWILIO_AUTH_TOKEN;
  const from = process.env.TWILIO_PHONE_NUMBER;

  if (!accountSid || !authToken || !from) {
    throw new Error('SMS service is not configured');
  }

  const response = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${accountSid}/Messages.json`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${Buffer.from(`${accountSid}:${authToken}`).toString('base64')}`,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: new URLSearchParams({
      To: to,
      From: from,
      Body: body
    })
  });

  const data = await response.json();
  if (!response.ok) {
    const details = formatTwilioError(data);
    throw new Error(details);
  }

  return data;
}

async function notifyEmergencyContacts(user, contacts, latitude, longitude, req, type = 'alert') {
  const message = buildEmergencySms(user.name, latitude, longitude, req, type);
  const validContacts = contacts.filter(contact => isValidPhoneNumber(normalizePhoneNumber(contact.phone)));

  const results = await Promise.allSettled(
    validContacts.map(contact => sendSms(normalizePhoneNumber(contact.phone), message))
  );

  const invalidContacts = contacts
    .filter(contact => !isValidPhoneNumber(normalizePhoneNumber(contact.phone)))
    .map(contact => `${contact.name}: invalid phone number`);

  return {
    sent: results.filter(result => result.status === 'fulfilled').length,
    failed: results.filter(result => result.status === 'rejected').length + invalidContacts.length,
    failures: [
      ...results
        .map((result, index) => ({ result, contact: validContacts[index] }))
        .filter(item => item.result.status === 'rejected')
        .map(item => `${item.contact.name}: ${item.result.reason.message}`),
      ...invalidContacts
    ]
  };
}

// Auth routes
app.post('/register', async (req, res) => {
  const name = normalizeName(req.body.name);
  const email = normalizeEmail(req.body.email);
  const password = req.body.password;

  if (!name || !email || !password) {
    return res.status(400).json({ error: 'All fields required' });
  }
  if (!isValidEmail(email)) {
    return res.status(400).json({ error: 'Enter a valid email address' });
  }
  if (!isValidPassword(password)) {
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  }

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) {
    return res.status(409).json({ error: 'Email already registered' });
  }

  const hashed = await bcrypt.hash(password, 10);
  db.prepare('INSERT INTO users (name, email, password) VALUES (?, ?, ?)').run(name, email, hashed);

  res.json({ success: true, message: 'Registered successfully' });
});

app.post('/login', async (req, res) => {
  const email = normalizeEmail(req.body.email);
  const password = req.body.password;

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password required' });
  }

  if (email === ADMIN_EMAIL && password === ADMIN_PASSWORD) {
    req.session.isAdmin = true;
    req.session.userId = 0;
    req.session.userName = 'Admin';

    return req.session.save(err => {
      if (err) return res.status(500).json({ error: 'Failed to start session' });
      res.json({ success: true, role: 'admin' });
    });
  }

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const match = await bcrypt.compare(password, user.password);
  if (!match) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  req.session.userId = user.id;
  req.session.userName = user.name;
  req.session.isAdmin = false;

  req.session.save(err => {
    if (err) return res.status(500).json({ error: 'Failed to start session' });
    res.json({ success: true, role: 'user', name: user.name });
  });
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie(SESSION_COOKIE_NAME);
    res.json({ success: true });
  });
});

app.get('/me', requireAuth, (req, res) => {
  if (req.session.isAdmin) {
    return res.json({ isAdmin: true });
  }

  const user = db.prepare(`
    SELECT id, name, email, emergency_status, latitude, longitude
    FROM users
    WHERE id = ?
  `).get(req.session.userId);

  if (!user) {
    return res.status(401).json({ error: 'User not found' });
  }

  res.json(user);
});

app.get('/health', (req, res) => {
  res.json({
    ok: true,
    appBaseUrl: APP_BASE_URL,
    dbPath: DB_PATH
  });
});

// User routes
app.get('/contacts', requireUser, (req, res) => {
  const contacts = db.prepare('SELECT * FROM contacts WHERE user_id = ? ORDER BY id DESC').all(req.session.userId);
  res.json(contacts);
});

app.post('/add-contact', requireUser, (req, res) => {
  const name = normalizeName(req.body.name);
  const phone = normalizePhoneNumber(req.body.phone);

  if (!name || !phone) {
    return res.status(400).json({ error: 'Name and phone required' });
  }
  if (!isValidPhoneNumber(phone)) {
    return res.status(400).json({ error: 'Enter a valid phone number' });
  }

  const count = db.prepare('SELECT COUNT(*) as cnt FROM contacts WHERE user_id = ?').get(req.session.userId);
  if (count.cnt >= 3) {
    return res.status(400).json({ error: 'Maximum 3 contacts allowed' });
  }

  db.prepare('INSERT INTO contacts (user_id, name, phone) VALUES (?, ?, ?)').run(req.session.userId, name, phone);
  res.json({ success: true });
});

app.delete('/delete-contact/:id', requireUser, (req, res) => {
  const contactId = Number.parseInt(req.params.id, 10);
  if (!Number.isInteger(contactId) || contactId <= 0) {
    return res.status(400).json({ error: 'Invalid contact id' });
  }

  db.prepare('DELETE FROM contacts WHERE id = ? AND user_id = ?').run(contactId, req.session.userId);
  res.json({ success: true });
});

app.post('/activate-sos', requireUser, async (req, res) => {
  const latitude = parseCoordinate(req.body.latitude);
  const longitude = parseCoordinate(req.body.longitude);

  if (latitude === null || longitude === null) {
    return res.status(400).json({ error: 'Location required' });
  }
  if (!isValidLatitude(latitude) || !isValidLongitude(longitude)) {
    return res.status(400).json({ error: 'Invalid location coordinates' });
  }

  db.prepare(`
    UPDATE users
    SET emergency_status = 1, latitude = ?, longitude = ?, last_updated = CURRENT_TIMESTAMP, last_sms_alert_at = NULL
    WHERE id = ?
  `).run(latitude, longitude, req.session.userId);

  const user = db.prepare('SELECT id, name FROM users WHERE id = ?').get(req.session.userId);
  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  db.prepare(`
    INSERT INTO sos_log (user_id, user_name, latitude, longitude, action)
    VALUES (?, ?, ?, ?, 'ACTIVATED')
  `).run(req.session.userId, user.name, latitude, longitude);

  const contacts = db.prepare('SELECT name, phone FROM contacts WHERE user_id = ?').all(req.session.userId);
  if (contacts.length === 0) {
    return res.json({
      success: true,
      smsSent: 0,
      warning: 'SOS activated, but no emergency contacts are saved yet.'
    });
  }

  try {
    const sms = await notifyEmergencyContacts(user, contacts, latitude, longitude, req);
    if (sms.sent > 0) {
      db.prepare('UPDATE users SET last_sms_alert_at = CURRENT_TIMESTAMP WHERE id = ?').run(req.session.userId);
    }

    res.json({
      success: true,
      smsSent: sms.sent,
      smsFailed: sms.failed,
      warning: sms.failed ? `Some SMS notifications failed: ${sms.failures.join('; ')}` : null
    });
  } catch (error) {
    res.json({
      success: true,
      smsSent: 0,
      smsFailed: contacts.length,
      warning: `SOS activated, but SMS could not be sent: ${error.message}`
    });
  }
});

app.post('/deactivate-sos', requireUser, (req, res) => {
  const user = db.prepare('SELECT name, latitude, longitude FROM users WHERE id = ?').get(req.session.userId);
  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  db.prepare('UPDATE users SET emergency_status = 0, last_sms_alert_at = NULL WHERE id = ?').run(req.session.userId);

  db.prepare(`
    INSERT INTO sos_log (user_id, user_name, latitude, longitude, action)
    VALUES (?, ?, ?, ?, 'CANCELLED')
  `).run(req.session.userId, user.name, user.latitude, user.longitude);

  res.json({ success: true });
});

app.post('/update-location', requireUser, async (req, res) => {
  const latitude = parseCoordinate(req.body.latitude);
  const longitude = parseCoordinate(req.body.longitude);

  if (latitude === null || longitude === null) {
    return res.status(400).json({ success: false, error: 'Location required' });
  }
  if (!isValidLatitude(latitude) || !isValidLongitude(longitude)) {
    return res.status(400).json({ success: false, error: 'Invalid location coordinates' });
  }

  const user = db.prepare(`
    SELECT id, name, emergency_status, last_sms_alert_at
    FROM users
    WHERE id = ?
  `).get(req.session.userId);

  if (!user || user.emergency_status !== 1) {
    return res.json({ success: false });
  }

  db.prepare(`
    UPDATE users
    SET latitude = ?, longitude = ?, last_updated = CURRENT_TIMESTAMP
    WHERE id = ? AND emergency_status = 1
  `).run(latitude, longitude, req.session.userId);

  if (!shouldSendLocationSms(user.last_sms_alert_at)) {
    return res.json({ success: true, smsUpdated: false });
  }

  const contacts = db.prepare('SELECT name, phone FROM contacts WHERE user_id = ?').all(req.session.userId);
  if (contacts.length === 0) {
    return res.json({ success: true, smsUpdated: false });
  }

  try {
    const sms = await notifyEmergencyContacts(user, contacts, latitude, longitude, req, 'update');
    if (sms.sent > 0) {
      db.prepare('UPDATE users SET last_sms_alert_at = CURRENT_TIMESTAMP WHERE id = ?').run(req.session.userId);
    }

    res.json({
      success: true,
      smsUpdated: sms.sent > 0,
      smsSent: sms.sent,
      smsFailed: sms.failed,
      warning: sms.failed ? `Some SMS updates failed: ${sms.failures.join('; ')}` : null
    });
  } catch (error) {
    res.json({
      success: true,
      smsUpdated: false,
      warning: `Location was updated, but SMS update failed: ${error.message}`
    });
  }
});

// Admin routes
app.get('/admin/emergencies', requireAdmin, (req, res) => {
  const active = db.prepare(`
    SELECT id, name, latitude, longitude, last_updated
    FROM users
    WHERE emergency_status = 1
    ORDER BY last_updated DESC
  `).all();

  res.json(active);
});

app.get('/admin/log', requireAdmin, (req, res) => {
  const logs = db.prepare(`
    SELECT *
    FROM sos_log
    ORDER BY timestamp DESC
    LIMIT 100
  `).all();

  res.json(logs);
});

app.get('/admin/users', requireAdmin, (req, res) => {
  const users = db.prepare(`
    SELECT
      u.id,
      u.name,
      u.email,
      u.emergency_status,
      u.last_updated,
      COUNT(c.id) as contact_count
    FROM users u
    LEFT JOIN contacts c ON c.user_id = u.id
    GROUP BY u.id, u.name, u.email, u.emergency_status, u.last_updated
    ORDER BY u.name COLLATE NOCASE ASC
  `).all();

  res.json(users);
});

app.get('/admin/stats', requireAdmin, (req, res) => {
  const totalUsers = db.prepare('SELECT COUNT(*) as count FROM users').get().count;
  const activeEmergencies = db.prepare('SELECT COUNT(*) as count FROM users WHERE emergency_status = 1').get().count;
  const totalActivations = db.prepare("SELECT COUNT(*) as count FROM sos_log WHERE action = 'ACTIVATED'").get().count;

  res.json({ totalUsers, activeEmergencies, totalActivations });
});

// Error handling
app.use((err, req, res, next) => {
  console.error('Unhandled server error:', err);

  if (res.headersSent) {
    return next(err);
  }

  res.status(500).json({ error: 'Internal server error' });
});

// Start server
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';

const server = app.listen(PORT, HOST, () => {
  console.log(`\nSafeAlert server running at http://localhost:${PORT}`);
  console.log(`   Admin login: ${ADMIN_EMAIL} / ${ADMIN_PASSWORD}\n`);
});

server.on('error', error => {
  if (error.code === 'EADDRINUSE') {
    console.error(`Port ${PORT} is already in use on ${HOST}. Stop the running server first or set a different PORT.`);
    return;
  }

  console.error('Server failed to start:', error);
});
