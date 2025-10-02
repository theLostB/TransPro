require('dotenv').config();
const express = require('express');
const fs = require('fs');
const path = require('path');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 4000;
// Serve all static files (css, js, images, fonts, etc.) from project root, but block admin.html and data.json
app.use((req, res, next) => {
  if (req.path === '/admin.html' || req.path === '/data.json' || req.path === '/admin') {
    return next();
  }
  express.static(path.join(__dirname, '..'))(req, res, next);
});
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const JWT_SECRET = process.env.JWT_SECRET || 'changeme';
const DATA_FILE = path.join(__dirname, 'data.json');

// Security middlewares
app.use(helmet());
app.use(express.json({ limit: '100kb' }));
app.use(rateLimit({ windowMs: 5 * 60 * 1000, max: 20 })); // 20 req/5min
app.use(cors({
  origin: process.env.ALLOWED_ORIGIN || 'http://localhost:5500', // Set your admin panel origin
  methods: ['POST'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));

// JWT Auth middleware
function authenticate(req, res, next) {
  const auth = req.headers['authorization'];
  if (!auth || !auth.startsWith('Bearer ')) return res.status(401).json({ error: 'Unauthorized' });
  const token = auth.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    // Optionally, you can check decoded.role or decoded.admin === true
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// Input validation
function validateBlog(blog) {
  if (!blog) return false;
  if (typeof blog.title !== 'string' || !blog.title.trim()) return false;
  if (typeof blog.category !== 'string' || !blog.category.trim()) return false;
  if (!Array.isArray(blog.blocks)) return false;
  for (const b of blog.blocks) {
    if (!['heading','paragraph','quote'].includes(b.type)) return false;
    if (typeof b.content !== 'string' || !b.content.trim()) return false;
  }
  return true;
}

// Login endpoint (rate limited)
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 5, message: {error:'Too many login attempts, try again later.'} });
app.post('/api/login', loginLimiter, async (req, res) => {
  try {
    const { username, password } = req.body;
    if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Invalid credentials' });
    }
    if (username !== process.env.ADMIN_USERNAME) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    const passwordMatch = await bcrypt.compare(password, process.env.ADMIN_PASSWORD_HASH);
    if (!passwordMatch) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    const token = jwt.sign({ admin: true, username }, JWT_SECRET, { expiresIn: '2h' });
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// API endpoint
app.post('/api/blogs', authenticate, (req, res) => {
  const blog = req.body;
  if (!validateBlog(blog)) return res.status(400).json({ error: 'Invalid blog data' });

  let blogs = [];
  if (fs.existsSync(DATA_FILE)) {
    try {
      blogs = JSON.parse(fs.readFileSync(DATA_FILE, 'utf-8'));
      if (!Array.isArray(blogs)) blogs = [];
    } catch (e) { blogs = []; }
  }
  blogs.push({ ...blog, date: new Date().toISOString() });
  fs.writeFileSync(DATA_FILE, JSON.stringify(blogs, null, 2));
  res.json({ success: true });
});

// Do NOT serve data.json statically!
// Serve index.html at root
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'index.html'));
});

// JWT-protected admin.html route
app.get('/admin.html', (req, res, next) => {
  let token = null;
  // Try to get JWT from Authorization header (Bearer) or cookie
  if (req.headers['authorization'] && req.headers['authorization'].startsWith('Bearer ')) {
    token = req.headers['authorization'].split(' ')[1];
  } else if (req.cookies && req.cookies.jwt) {
    token = req.cookies.jwt;
  } else if (req.query && req.query.token) {
    token = req.query.token;
  }
  if (!token) {
    return res.sendFile(path.join(__dirname, '..', 'admin-login.html'));
  }
  try {
    jwt.verify(token, JWT_SECRET);
    return res.sendFile(path.join(__dirname, '..', 'admin.html'));
  } catch (e) {
    return res.sendFile(path.join(__dirname, '..', 'admin-login.html'));
  }
});

// Serve all static files (css, js, images, html, etc.)
app.use(express.static(path.join(__dirname, '..')));

// Serve index.html at root
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'index.html'));
});

// JWT-protected admin.html route
app.get('/admin.html', (req, res, next) => {
  let token = null;
  if (req.headers['authorization'] && req.headers['authorization'].startsWith('Bearer ')) {
    token = req.headers['authorization'].split(' ')[1];
  } else if (req.cookies && req.cookies.jwt) {
    token = req.cookies.jwt;
  } else if (req.query && req.query.token) {
    token = req.query.token;
  }
  if (!token) {
    return res.sendFile(path.join(__dirname, '..', 'admin-login.html'));
  }
  try {
    jwt.verify(token, JWT_SECRET);
    return res.sendFile(path.join(__dirname, '..', 'admin.html'));
  } catch (e) {
    return res.sendFile(path.join(__dirname, '..', 'admin-login.html'));
  }
});

// 404 fallback for non-existent files
app.use((req, res) => {
  res.status(404);
  if (req.accepts('html')) {
    res.sendFile(path.join(__dirname, '..', '404.html'));
  } else {
    res.json({ error: 'Not found' });
  }
});

app.listen(PORT, () => {
  console.log(`Secure Blog API running on port ${PORT}`);
});
