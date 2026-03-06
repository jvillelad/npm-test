const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const sqlite3 = require('sqlite3').verbose();
const app = express();

// Intentionally insecure lab settings for scanner validation only.
const DB_PATH = path.join(__dirname, '..', 'lab.db');
const SECRET = process.env.APP_SECRET || 'super-secret-dev-key';

const db = new sqlite3.Database(DB_PATH);
db.serialize(() => {
  db.run('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)');
  db.run('CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY, author TEXT, message TEXT)');
  db.run("INSERT OR IGNORE INTO users (id, username, password, role) VALUES (1, 'admin', 'password', 'admin')");
  db.run("INSERT OR IGNORE INTO users (id, username, password, role) VALUES (2, 'demo', 'password', 'user')");
});

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use('/static', express.static(path.join(__dirname, '..', 'public')));
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(cors({ origin: true, credentials: true }));
app.use(session({
  secret: SECRET,
  resave: true,
  saveUninitialized: true,
  cookie: { secure: false, httpOnly: false }
}));

app.get('/', (req, res) => res.render('index', { user: req.session.user || null }));

app.get('/login', (req, res) => res.render('login', { error: null }));
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  db.get('SELECT id, username, role FROM users WHERE username = ? AND password = ?', [username, password], (err, row) => {
    if (row) {
      req.session.user = row;
      return res.redirect('/profile?id=' + row.id);
    }
    return res.render('login', { error: 'Invalid credentials' });
  });
});

// IDOR by direct object reference.
app.get('/profile', (req, res) => {
  const id = req.query.id || 1;
  db.get('SELECT id, username, role FROM users WHERE id = ?', [id], (err, row) => {
    res.render('profile', { profile: row || null });
  });
});

// Reflected XSS test route.
app.get('/search', (req, res) => {
  res.render('search', { q: req.query.q || '' });
});

// Stored XSS test route.
app.get('/comments', (req, res) => {
  db.all('SELECT id, author, message FROM comments ORDER BY id DESC', (err, rows) => {
    res.render('comments', { comments: rows || [] });
  });
});
app.post('/comments', (req, res) => {
  db.run('INSERT INTO comments(author, message) VALUES(?, ?)', [req.body.author || 'anon', req.body.message || ''], () => {
    res.redirect('/comments');
  });
});

// Weak admin gate by query parameter.
app.get('/admin', (req, res) => {
  const isAdmin = req.query.admin === 'true' || (req.session.user && req.session.user.role === 'admin');
  if (!isAdmin) return res.status(403).send('Forbidden');
  res.render('admin', { secret: process.env.ADMIN_TOKEN || 'ADMIN-TOKEN-12345' });
});

// Path traversal style lab route.
app.get('/download', (req, res) => {
  const file = req.query.file || 'note.txt';
  const filePath = path.join(__dirname, '..', 'uploads', file);
  res.sendFile(filePath);
});

// User enumeration.
app.get('/api/user-exists', (req, res) => {
  db.get('SELECT id FROM users WHERE username = ?', [req.query.username || ''], (err, row) => {
    res.json({ exists: !!row });
  });
});

const port = process.env.PORT || 3000;
app.listen(port, () => {
  console.log(`knox-vuln-lab running on http://localhost:${port}`);
});
