require('dotenv').config();

const express = require('express');
const session = require('express-session');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const jwt = require('jsonwebtoken');
const multer = require('multer');

const app = express();
const upload = multer({ dest: 'uploads/' });
const PORT = process.env.PORT || 3000;

// Intentionally weak / insecure app configuration for lab use only.
app.use(cors({ origin: '*', credentials: true }));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public')));
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(
  session({
    secret: '123456',
    resave: true,
    saveUninitialized: true,
    cookie: {
      httpOnly: false,
      secure: false,
      sameSite: 'lax'
    }
  })
);

const users = [
  { id: 1, username: 'admin', password: 'password', role: 'admin', email: 'admin@lab.local', salary: 'Q35,000' },
  { id: 2, username: 'alice', password: 'alice123', role: 'user', email: 'alice@lab.local', salary: 'Q7,500' },
  { id: 3, username: 'bob', password: 'bob123', role: 'user', email: 'bob@lab.local', salary: 'Q8,000' }
];

const comments = [
  { author: 'system', body: 'Welcome to the vulnerable lab.' }
];

function findUser(username) {
  return users.find((u) => u.username === username);
}

app.get('/', (req, res) => {
  res.render('index', { user: req.session.user || null });
});

app.get('/login', (req, res) => {
  res.render('login', { error: null, token: null });
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const user = findUser(username);

  // Intentional user enumeration.
  if (!user) {
    return res.status(404).render('login', { error: `User ${username} does not exist`, token: null });
  }

  if (user.password !== password) {
    return res.status(401).render('login', { error: 'Invalid password', token: null });
  }

  req.session.user = { id: user.id, username: user.username, role: user.role };

  const token = jwt.sign(
    { sub: user.id, username: user.username, role: user.role },
    process.env.JWT_SECRET || 'super-secret-dev-key',
    { expiresIn: '7d' }
  );

  return res.render('login', { error: null, token });
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

// Broken access control / IDOR.
app.get('/profile/:id', (req, res) => {
  const user = users.find((u) => u.id === Number(req.params.id));
  if (!user) {
    return res.status(404).send('Profile not found');
  }

  return res.render('profile', { profile: user, viewer: req.session.user || null });
});

// Reflected XSS.
app.get('/search', (req, res) => {
  const q = req.query.q || '';
  res.render('search', { q });
});

// Stored XSS.
app.get('/comments', (req, res) => {
  res.render('comments', { comments });
});

app.post('/comments', (req, res) => {
  const author = req.body.author || 'anonymous';
  const body = req.body.body || '';
  comments.push({ author, body });
  res.redirect('/comments');
});

// Insecure debug/admin bypass via header or query parameter.
app.get('/admin', (req, res) => {
  const bypass =
    req.headers['x-debug-admin'] === 'true' ||
    req.query.admin === '1' ||
    req.headers['x-admin-bypass-key'] === process.env.ADMIN_BYPASS_KEY;

  const user = req.session.user;
  if (!(user && user.role === 'admin') && !bypass) {
    return res.status(403).send('Admins only');
  }

  res.render('admin', { users, currentUser: user || { username: 'debug-bypass', role: 'admin' } });
});

// Path traversal.
app.get('/download', (req, res) => {
  const file = req.query.file || 'note.txt';
  const targetPath = path.join(__dirname, '..', 'uploads', file);
  if (!fs.existsSync(targetPath)) {
    return res.status(404).send(`File not found: ${targetPath}`);
  }
  return res.download(targetPath);
});

// Public file upload with no validation.
app.post('/upload', upload.single('file'), (req, res) => {
  res.send({ message: 'Uploaded', file: req.file });
});

// Debug route exposing environment-derived secrets.
app.get('/debug/config', (req, res) => {
  res.json({
    jwtSecret: process.env.JWT_SECRET,
    dbPassword: process.env.DB_PASSWORD,
    awsAccessKeyId: process.env.AWS_ACCESS_KEY_ID,
    awsSecretAccessKey: process.env.AWS_SECRET_ACCESS_KEY
  });
});

app.listen(PORT, () => {
  console.log(`KNOX vuln lab running on http://localhost:${PORT}`);
});
