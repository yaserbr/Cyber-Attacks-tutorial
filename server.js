// Classroom demo: plain HTTP login form. Do not use real credentials.
const express = require('express');
const os = require('os');
const app = express();

const HOST = '0.0.0.0';
const PORT = 3000;

function getLanIp() {
  const interfaces = os.networkInterfaces();
  for (const name of Object.keys(interfaces)) {
    for (const iface of interfaces[name]) {
      if (iface.family === 'IPv4' && !iface.internal) {
        return iface.address;
      }
    }
  }
  return null;
}

app.use(express.urlencoded({ extended: false }));

const DUMMY_USER = 'student_demo';
const DUMMY_PASS = 'demo1234';

const HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const escapeHtml = (str) => String(str).replace(/[&<>"']/g, (c) => HTML_ESCAPES[c]);

const page = (bodyHtml) => `
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Classroom Login Demo</title>
  <style>
    body {
      font-family: Arial, sans-serif;
      background: #f2f2f2;
      display: flex;
      justify-content: center;
      align-items: center;
      height: 100vh;
      margin: 0;
    }
    .card {
      background: #fff;
      padding: 2rem 2.5rem;
      border-radius: 8px;
      box-shadow: 0 2px 10px rgba(0,0,0,0.15);
      width: 300px;
      text-align: center;
    }
    h1 {
      font-size: 1.3rem;
      margin-bottom: 0.25rem;
    }
    .warning {
      color: #b00020;
      font-size: 0.8rem;
      margin-bottom: 1.5rem;
    }
    label {
      display: block;
      text-align: left;
      font-size: 0.85rem;
      margin-bottom: 0.25rem;
      color: #333;
    }
    input {
      width: 100%;
      padding: 0.5rem;
      margin-bottom: 1rem;
      border: 1px solid #ccc;
      border-radius: 4px;
      box-sizing: border-box;
    }
    button {
      width: 100%;
      padding: 0.6rem;
      background: #2563eb;
      color: #fff;
      border: none;
      border-radius: 4px;
      cursor: pointer;
      font-size: 1rem;
    }
    button:hover {
      background: #1d4ed8;
    }
    a {
      display: inline-block;
      margin-top: 1rem;
      font-size: 0.85rem;
      color: #2563eb;
    }
  </style>
</head>
<body>
  <div class="card">
    ${bodyHtml}
  </div>
</body>
</html>
`;

app.get('/login', (req, res) => {
  res.send(page(`
    <h1>Classroom Login Demo</h1>
    <div class="warning">Plain HTTP — do not enter real credentials</div>
    <form method="POST" action="/login">
      <label for="username">Username</label>
      <input type="text" id="username" name="username" autocomplete="off" required>
      <label for="password">Password</label>
      <input type="password" id="password" name="password" autocomplete="off" required>
      <button type="submit">Log in</button>
    </form>
  `));
});

app.post('/login', (req, res) => {
  const { username, password } = req.body || {};
  const timestamp = new Date().toISOString();
  console.log(`[LOGIN ATTEMPT] time=${timestamp} username=${username} password=${password}`);

  const ok = username === DUMMY_USER && password === DUMMY_PASS;
  res.send(page(`
    <h1>${ok ? 'Login successful' : 'Login failed'}</h1>
    <p>${ok ? `Welcome, ${escapeHtml(username)}.` : 'Invalid username or password.'}</p>
    <a href="/login">Back to login</a>
  `));
});

app.listen(PORT, HOST, () => {
  const lanIp = getLanIp();
  console.log(`Demo server running at http://localhost:${PORT}/login`);
  if (lanIp) {
    console.log(`Reachable on the LAN at http://${lanIp}:${PORT}/login`);
    console.log(`(share this IP with the sniff.py attacker script)`);
  } else {
    console.log('Could not detect a LAN IP address — check your network adapter.');
  }
});
