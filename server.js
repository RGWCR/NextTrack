const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const root = __dirname;
const usersFile = path.join(root, 'users.json');
const port = Number(process.env.PORT || 8001);

function readUsers() {
  try {
    return JSON.parse(fs.readFileSync(usersFile, 'utf8'));
  } catch {
    return {};
  }
}

function writeUsers(users) {
  fs.writeFileSync(usersFile, JSON.stringify(users, null, 2));
}

function hashPassword(password, salt) {
  return crypto.createHash('sha256').update(`${salt}:${password}`).digest('hex');
}

function send(res, status, body, type = 'application/json') {
  res.writeHead(status, {
    'Content-Type': type,
    'Cache-Control': 'no-store'
  });
  res.end(type === 'application/json' ? JSON.stringify(body) : body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', chunk => {
      data += chunk;
      if (data.length > 10000) req.destroy();
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(data || '{}'));
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function publicUser(record) {
  return { name: record.name, since: Date.now() };
}

async function handleApi(req, res) {
  const body = await readBody(req);
  const name = String(body.name || '').trim().replace(/\s+/g, ' ').slice(0, 18);
  const password = String(body.password || '');
  const key = name.toLowerCase();

  if (name.length < 2) return send(res, 400, { ok: false, error: 'Nazwa musi mieć minimum 2 znaki.' });
  if (password.length < 4) return send(res, 400, { ok: false, error: 'Hasło musi mieć minimum 4 znaki.' });

  const users = readUsers();

  if (req.url === '/api/register') {
    if (users[key]) return send(res, 409, { ok: false, error: 'Takie konto już istnieje.' });
    const salt = crypto.randomBytes(16).toString('hex');
    users[key] = {
      name,
      salt,
      passwordHash: hashPassword(password, salt),
      created: Date.now(),
      best: 0
    };
    writeUsers(users);
    return send(res, 200, { ok: true, user: publicUser(users[key]) });
  }

  if (req.url === '/api/login') {
    const record = users[key];
    if (!record || record.passwordHash !== hashPassword(password, record.salt)) {
      return send(res, 401, { ok: false, error: 'Nieprawidłowa nazwa lub hasło.' });
    }
    return send(res, 200, { ok: true, user: publicUser(record) });
  }

  send(res, 404, { ok: false, error: 'Not found' });
}

function serveFile(req, res) {
  const requested = req.url === '/' ? '/index.html' : req.url.split('?')[0];
  const filePath = path.normalize(path.join(root, requested));
  if (!filePath.startsWith(root)) return send(res, 403, 'Forbidden', 'text/plain');

  fs.readFile(filePath, (err, data) => {
    if (err) return send(res, 404, 'Not found', 'text/plain');
    const ext = path.extname(filePath).toLowerCase();
    const types = {
      '.html': 'text/html; charset=utf-8',
      '.js': 'application/javascript; charset=utf-8',
      '.css': 'text/css; charset=utf-8',
      '.json': 'application/json; charset=utf-8'
    };
    send(res, 200, data, types[ext] || 'application/octet-stream');
  });
}

const server = http.createServer((req, res) => {
  if (req.method === 'POST' && req.url.startsWith('/api/')) {
    handleApi(req, res).catch(() => send(res, 400, { ok: false, error: 'Bad request' }));
    return;
  }
  if (req.method === 'GET') {
    serveFile(req, res);
    return;
  }
  send(res, 405, { ok: false, error: 'Method not allowed' });
});

server.listen(port, '127.0.0.1', () => {
  console.log(`NextTrack running at http://127.0.0.1:${port}`);
});
