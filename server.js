// server.js
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const { v4: uuidv4 } = require('uuid');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 8080;

// config (dev only)
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-key-change-me';
const ACCESS_EXP_SECONDS = process.env.ACCESS_EXP_SECONDS ? parseInt(process.env.ACCESS_EXP_SECONDS) : 60; // 1 min
const REFRESH_TTL_SECONDS = process.env.REFRESH_TTL_SECONDS ? parseInt(process.env.REFRESH_TTL_SECONDS) : 600; // 10 min

// CORS for Angular dev on 4200
app.use(cors({
  origin: ['http://localhost:4200'],
  credentials: true,
}));
app.use(express.json());

// multer setup (store in temp dir)
const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => {
      const dir = path.join(__dirname, 'uploads');
      if (!fs.existsSync(dir)) fs.mkdirSync(dir);
      cb(null, dir);
    },
    filename: (req, file, cb) => cb(null, `${Date.now()}-${file.originalname}`)
  }),
  limits: {
    fileSize: 10 * 1024 * 1024 // 10 MB
  }
});

// In-memory refresh token store: { refreshToken: { username, expiresAt } }
const refreshStore = new Map();

// Helper: create access token (JWT)
function createAccessToken(username) {
  const payload = { sub: username };
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: ACCESS_EXP_SECONDS + 's' });
  return token;
}

// Helper: create refresh token (uuid) and store it with expiry
function createRefreshToken(username) {
  const token = uuidv4();
  const expiresAt = Date.now() + REFRESH_TTL_SECONDS * 1000;
  refreshStore.set(token, { username, expiresAt });
  return token;
}

// Simple auth: one demo user
const DEMO_USER = { email: 'upload@document.com', password: 'FeUpload2025' };

// Utility: clean expired refresh tokens periodically (optional)
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of refreshStore.entries()) {
    if (v.expiresAt < now) refreshStore.delete(k);
  }
}, 60 * 1000);

// Optional: simulate one-time 401 on upload to test refresh flow
let failUploadOnce = true;

/**
 * LOGIN
 * POST /api/auth/login
 * Body: { email, password, remember }
 */
app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: 'Missing email or password' });
  }
  if (email !== DEMO_USER.email || password !== DEMO_USER.password) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const accessToken = createAccessToken(email);
  const refreshToken = createRefreshToken(email);

  // small artificial delay to simulate network
  setTimeout(() => {
    res.json({
      accessToken,
      refreshToken,
      expiresIn: ACCESS_EXP_SECONDS
    });
  }, 300);
});

/**
 * REFRESH
 * POST /api/auth/refresh
 * Body: { refreshToken }
 */
app.post('/api/auth/refresh', (req, res) => {
  const { refreshToken } = req.body || {};
  if (!refreshToken) return res.status(400).json({ error: 'Missing refreshToken' });

  const entry = refreshStore.get(refreshToken);
  if (!entry) return res.status(401).json({ error: 'Invalid or expired refresh token' });

  // rotate refresh token: revoke old, create new
  refreshStore.delete(refreshToken);
  const newRefresh = createRefreshToken(entry.username);
  const newAccess = createAccessToken(entry.username);

  setTimeout(() => {
    res.json({ accessToken: newAccess, refreshToken: newRefresh, expiresIn: ACCESS_EXP_SECONDS });
  }, 300);
});

/**
 * UPLOAD
 * POST /api/upload  (multipart/form-data, field name 'file')
 * Expects Authorization: Bearer <token>
 */
app.post('/api/upload', upload.single('file'), (req, res) => {
  // AUTH check (simple)
  const auth = req.headers['authorization'];
  if (!auth || !auth.startsWith('Bearer ')) {
    // no token → unauthenticated
    // return 401 (client should call refresh and/or logout)
    return res.status(401).json({ error: 'Missing Authorization header' });
  }
  const token = auth.substring(7);
  try {
    jwt.verify(token, JWT_SECRET);
  } catch (e) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }

  // Simulate one-time 401 if flag set (to test interceptor behavior)
  if (failUploadOnce) {
    failUploadOnce = false;
    // remove uploaded file (multer already saved it)
    if (req.file && req.file.path) {
      try { fs.unlinkSync(req.file.path); } catch {}
    }
    // respond 401
    return res.status(401).json({ error: 'Mock expired token during upload' });
  }

  if (!req.file) {
    return res.status(400).json({ error: 'No file uploaded' });
  }

  // Optionally check mime/type: req.file.mimetype
  const allowed = ['application/pdf', 'text/plain', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'];
  if (!allowed.includes(req.file.mimetype)) {
    // delete file
    try { fs.unlinkSync(req.file.path); } catch {}
    return res.status(400).json({ error: 'Unsupported file type' });
  }

  // Already limited by multer to 10MB. Return success after a simulated delay
  setTimeout(() => {
    res.json({
      fileName: req.file.originalname,
      size: req.file.size,
      message: 'Uploaded (mock)'
    });
  }, Math.min(2000, Math.round(req.file.size / 1000))); // delay proportional to size
});

// Simple endpoint to list stored refresh tokens (debug only - remove in prod)
app.get('/_debug/refresh-tokens', (req, res) => {
  const out = Array.from(refreshStore.entries()).map(([k, v]) => ({ refreshToken: k, username: v.username, expiresAt: v.expiresAt }));
  res.json(out);
});

// start server
app.listen(PORT, () => {
  console.log(`Mock Express server listening on http://localhost:${PORT}`);
  console.log('CORS allowed for http://localhost:4200');
});
