'use strict';
/**
 * Drift King multiplayer server
 * - Serves the game (public/)
 * - WebSocket rooms (create/join/start/state)
 * - Google Sign-In (ID token verify)
 * - Cloud saves + roles/bans per Google account
 *
 * Env:
 *   PORT=3000
 *   GOOGLE_CLIENT_ID=xxxxx.apps.googleusercontent.com
 *   OWNER_EMAIL=you@gmail.com   (optional bootstrap owner)
 *   DATA_DIR=/var/data          (Render Disk mount path, keeps users.json between deploys)
 */

const fs = require('fs');
const path = require('path');
const http = require('http');
const express = require('express');
const { WebSocketServer } = require('ws');
const { OAuth2Client } = require('google-auth-library');

const PORT = process.env.PORT || 3000;
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const OWNER_EMAIL = (process.env.OWNER_EMAIL || '').toLowerCase();
// On Render: attach a Disk and set DATA_DIR=/var/data so accounts survive restarts
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_PATH = path.join(DATA_DIR, 'users.json');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

const googleClient = GOOGLE_CLIENT_ID ? new OAuth2Client(GOOGLE_CLIENT_ID) : null;

// ---------- persistent users ----------
function loadDB() {
  try {
    return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  } catch {
    return { users: {}, bans: [], roles: { owner: ['all'], mod: ['ban', 'unban', 'give', 'kick'], player: [] } };
  }
}
function saveDB() {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}
const db = loadDB();
if (!db.users) db.users = {};
if (!db.bans) db.bans = [];
if (!db.roles) db.roles = { owner: ['all'], mod: ['ban', 'unban', 'give', 'kick'], player: [] };

function userKey(googleId) {
  return String(googleId);
}
function isBanned(emailOrId) {
  const s = String(emailOrId || '').toLowerCase();
  return db.bans.some((b) => String(b).toLowerCase() === s);
}
function hasPerm(user, perm) {
  if (!user) return false;
  if (user.role === 'owner') return true;
  const list = db.roles[user.role] || [];
  return list.includes('all') || list.includes(perm);
}
function publicUser(u) {
  if (!u) return null;
  return {
    id: u.googleId,
    name: u.name,
    email: u.email,
    role: u.role,
    picture: u.picture || '',
    save: u.save || null,
  };
}

async function verifyGoogleToken(idToken) {
  if (!googleClient || !GOOGLE_CLIENT_ID) {
    throw new Error('Server missing GOOGLE_CLIENT_ID — set it in environment');
  }
  const ticket = await googleClient.verifyIdToken({
    idToken,
    audience: GOOGLE_CLIENT_ID,
  });
  const payload = ticket.getPayload();
  if (!payload || !payload.sub) throw new Error('Invalid Google token');
  return {
    googleId: payload.sub,
    email: (payload.email || '').toLowerCase(),
    name: payload.name || (payload.email || 'Driver').split('@')[0],
    picture: payload.picture || '',
  };
}

function upsertGoogleUser(info) {
  if (isBanned(info.email) || isBanned(info.googleId)) {
    const err = new Error('This account is banned');
    err.code = 'banned';
    throw err;
  }
  const key = userKey(info.googleId);
  let u = db.users[key];
  const firstEver = Object.keys(db.users).length === 0;
  if (!u) {
    let role = 'player';
    if (firstEver || (OWNER_EMAIL && info.email === OWNER_EMAIL)) role = 'owner';
    u = {
      googleId: info.googleId,
      email: info.email,
      name: sanitizeName(info.name),
      picture: info.picture,
      role,
      created: Date.now(),
      save: defaultSave(),
    };
    db.users[key] = u;
    saveDB();
  } else {
    u.email = info.email || u.email;
    u.picture = info.picture || u.picture;
    if (OWNER_EMAIL && info.email === OWNER_EMAIL) u.role = 'owner';
    // keep chosen display name unless empty
    if (!u.name) u.name = sanitizeName(info.name);
    saveDB();
  }
  return u;
}

function sanitizeName(n) {
  return String(n || 'Driver')
    .replace(/[^\w\- ]/g, '')
    .trim()
    .slice(0, 16) || 'Driver';
}
function defaultSave() {
  return {
    points: 0,
    total: 0,
    bestDrift: 0,
    cars: [0],
    colors: [0, 1, 4],
    maps: [0, 1],
    up: {},
    best: {},
    sel: { car: 0, color: 0, map: 0 },
  };
}

// ---------- HTTP API ----------
const app = express();
app.use(express.json({ limit: '256kb' }));
// Works with either layout: index.html next to server.js, or inside a public/ folder.
// Only the game page is served from the project root, so server.js and data/ are never exposed.
const PUBLIC_DIR = path.join(__dirname, 'public');
const INDEX_FILE = fs.existsSync(path.join(PUBLIC_DIR, 'index.html')) ? path.join(PUBLIC_DIR, 'index.html') : path.join(__dirname, 'index.html');
if (fs.existsSync(PUBLIC_DIR)) app.use(express.static(PUBLIC_DIR));
app.get(['/', '/index.html'], (_req, res) => res.sendFile(INDEX_FILE));
app.get('/healthz', (_req, res) => res.send('ok'));

app.get('/api/config', (_req, res) => {
  res.json({
    googleClientId: GOOGLE_CLIENT_ID || null,
    googleEnabled: !!GOOGLE_CLIENT_ID,
  });
});

// is this username free? (case-insensitive, checks every registered account)
app.get('/api/name-check', (req, res) => {
  res.set('Access-Control-Allow-Origin', '*');
  const n = String(req.query.name || '').trim().toLowerCase();
  if (!/^[a-z0-9_]{3,16}$/.test(n)) return res.json({ ok: true, available: false, reason: 'invalid' });
  const taken = Object.values(db.users).some((u) => String(u.name || '').toLowerCase() === n);
  res.json({ ok: true, available: !taken });
});

app.post('/api/auth/google', async (req, res) => {
  try {
    const { credential } = req.body || {};
    if (!credential) return res.status(400).json({ ok: false, error: 'Missing credential' });
    const info = await verifyGoogleToken(credential);
    const user = upsertGoogleUser(info);
    res.json({ ok: true, user: publicUser(user) });
  } catch (e) {
    res.status(401).json({ ok: false, error: e.message || 'Auth failed' });
  }
});

app.post('/api/save', async (req, res) => {
  try {
    const { credential, save, name } = req.body || {};
    if (!credential) return res.status(401).json({ ok: false, error: 'Not signed in' });
    const info = await verifyGoogleToken(credential);
    const user = upsertGoogleUser(info);
    if (save && typeof save === 'object') {
      user.save = {
        ...defaultSave(),
        ...save,
        cars: Array.isArray(save.cars) ? save.cars : user.save.cars,
        maps: Array.isArray(save.maps) ? save.maps : user.save.maps,
        colors: Array.isArray(save.colors) ? save.colors : user.save.colors,
      };
    }
    if (name) user.name = sanitizeName(name);
    saveDB();
    res.json({ ok: true, user: publicUser(user) });
  } catch (e) {
    res.status(401).json({ ok: false, error: e.message || 'Save failed' });
  }
});

app.get('/api/me', async (req, res) => {
  try {
    const credential = req.headers['x-google-credential'] || req.query.credential;
    if (!credential) return res.status(401).json({ ok: false, error: 'Not signed in' });
    const info = await verifyGoogleToken(String(credential));
    const user = upsertGoogleUser(info);
    res.json({ ok: true, user: publicUser(user) });
  } catch (e) {
    res.status(401).json({ ok: false, error: e.message || 'Auth failed' });
  }
});

// admin REST helpers (owner only, via Google token)
app.post('/api/admin', async (req, res) => {
  try {
    const { credential, cmd, args } = req.body || {};
    const info = await verifyGoogleToken(credential);
    const actor = upsertGoogleUser(info);
    if (!hasPerm(actor, 'give') && !hasPerm(actor, 'ban') && !hasPerm(actor, 'role')) {
      return res.status(403).json({ ok: false, error: 'No permission' });
    }
    const result = runAdmin(actor, cmd, args || {});
    res.json({ ok: true, result });
  } catch (e) {
    res.status(400).json({ ok: false, error: e.message || 'Admin failed' });
  }
});

function findUserByNameOrEmail(q) {
  const s = String(q || '').toLowerCase();
  return Object.values(db.users).find(
    (u) => u.name.toLowerCase() === s || (u.email && u.email.toLowerCase() === s) || u.googleId === q
  );
}

function runAdmin(actor, cmd, args) {
  const need = (p) => {
    if (!hasPerm(actor, p)) throw new Error('Permission denied: ' + p);
  };
  switch (cmd) {
    case 'ban': {
      need('ban');
      const t = findUserByNameOrEmail(args.user);
      if (!t) throw new Error('User not found');
      if (t.role === 'owner') throw new Error('Cannot ban owner');
      if (!db.bans.includes(t.email)) db.bans.push(t.email);
      if (!db.bans.includes(t.googleId)) db.bans.push(t.googleId);
      saveDB();
      return 'Banned ' + t.name;
    }
    case 'unban': {
      need('unban');
      const q = String(args.user || '').toLowerCase();
      db.bans = db.bans.filter((b) => String(b).toLowerCase() !== q);
      saveDB();
      return 'Unbanned ' + args.user;
    }
    case 'mod': {
      need('mod');
      const t = findUserByNameOrEmail(args.user);
      if (!t) throw new Error('User not found');
      if (t.role === 'owner') throw new Error('Owner stays owner');
      t.role = 'mod';
      saveDB();
      return t.name + ' is now mod';
    }
    case 'demote': {
      need('demote');
      const t = findUserByNameOrEmail(args.user);
      if (!t) throw new Error('User not found');
      if (t.role === 'owner') throw new Error('Cannot demote owner');
      t.role = 'player';
      saveDB();
      return t.name + ' demoted to player';
    }
    case 'give_points': {
      need('give');
      const t = findUserByNameOrEmail(args.user);
      if (!t) throw new Error('User not found');
      const n = parseInt(args.amount, 10);
      if (!(n >= 0)) throw new Error('Bad amount');
      t.save = t.save || defaultSave();
      t.save.points = (t.save.points || 0) + n;
      t.save.total = (t.save.total || 0) + n;
      saveDB();
      return 'Gave ' + n + ' points to ' + t.name;
    }
    case 'give_all_cars': {
      need('give');
      const t = findUserByNameOrEmail(args.user);
      if (!t) throw new Error('User not found');
      t.save = t.save || defaultSave();
      const n = parseInt(args.count || '40', 10);
      t.save.cars = Array.from({ length: n }, (_, i) => i);
      saveDB();
      return 'Unlocked cars for ' + t.name;
    }
    case 'give_all_maps': {
      need('give');
      const t = findUserByNameOrEmail(args.user);
      if (!t) throw new Error('User not found');
      t.save = t.save || defaultSave();
      const n = parseInt(args.count || '10', 10);
      t.save.maps = Array.from({ length: n }, (_, i) => i);
      saveDB();
      return 'Unlocked maps for ' + t.name;
    }
    case 'users': {
      return Object.values(db.users).map((u) => ({
        name: u.name,
        email: u.email,
        role: u.role,
      }));
    }
    default:
      throw new Error('Unknown admin cmd');
  }
}

// ---------- WebSocket multiplayer ----------
const server = http.createServer(app);
const wss = new WebSocketServer({ server });

let nextId = 1;
const clients = new Map(); // id -> { ws, id, name, user, roomCode }
const rooms = new Map(); // code -> room

function roomPublic(room, youId) {
  return {
    t: 'room',
    code: room.code,
    host: room.host,
    size: room.size,
    map: room.map,
    started: room.started,
    players: room.players.map((p) => ({ id: p.id, name: p.name, slot: p.slot })),
    you: youId,
  };
}

function leaveRoom(client) {
  if (!client.roomCode) return;
  const room = rooms.get(client.roomCode);
  client.roomCode = null;
  if (!room) return;
  room.players = room.players.filter((p) => p.id !== client.id);
  broadcastRoom(room, { t: 'left', id: client.id });
  if (!room.players.length) {
    rooms.delete(room.code);
    return;
  }
  if (room.host === client.id) room.host = room.players[0].id;
  broadcastRoom(room, roomPublic(room));
}

function broadcastRoom(room, msg, exceptId) {
  const data = JSON.stringify(msg);
  for (const p of room.players) {
    if (exceptId && p.id === exceptId) continue;
    const c = clients.get(p.id);
    if (c && c.ws.readyState === 1) c.ws.send(data);
  }
}

function send(ws, obj) {
  if (ws.readyState === 1) ws.send(JSON.stringify(obj));
}

wss.on('connection', (ws) => {
  const id = String(nextId++);
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  const client = { ws, id, name: 'Player', user: null, roomCode: null, googleId: null };
  clients.set(id, client);
  send(ws, { t: 'hello', name: 'Drift King Server', id });

  ws.on('message', async (raw) => {
    let m;
    try {
      m = JSON.parse(String(raw));
    } catch {
      return;
    }
    try {
      await handleMsg(client, m);
    } catch (e) {
      send(ws, { t: 'err', e: e.message || 'Error' });
    }
  });

  ws.on('close', () => {
    leaveRoom(client);
    clients.delete(id);
  });
});

async function handleMsg(client, m) {
  switch (m.t) {
    case 'auth_google': {
      const info = await verifyGoogleToken(m.credential);
      const user = upsertGoogleUser(info);
      client.user = user;
      client.googleId = user.googleId;
      client.name = user.name;
      send(client.ws, { t: 'auth', ok: true, user: publicUser(user) });
      break;
    }
    case 'hi': {
      // optional local name override for the session
      if (m.name) client.name = sanitizeName(m.name);
      if (client.user) {
        client.user.name = client.name;
        saveDB();
      }
      break;
    }
    case 'create': {
      const code = String(m.code || '').toUpperCase();
      if (!/^[A-Z0-9_-]{3,16}$/.test(code)) throw new Error('Bad group code');
      if (rooms.has(code)) throw new Error('Code already in use');
      const pass = String(m.pass || '');
      if (pass.length < 3) throw new Error('Password too short');
      leaveRoom(client);
      const size = Math.min(8, Math.max(4, parseInt(m.size, 10) || 4));
      const room = {
        code,
        pass,
        host: client.id,
        size,
        map: m.map | 0,
        started: false,
        players: [{ id: client.id, name: client.name, slot: 0 }],
      };
      rooms.set(code, room);
      client.roomCode = code;
      send(client.ws, roomPublic(room, client.id));
      break;
    }
    case 'join': {
      const code = String(m.code || '').toUpperCase();
      const room = rooms.get(code);
      if (!room) throw new Error('Group not found');
      if (String(m.pass || '') !== room.pass) throw new Error('Wrong password');
      if (room.players.length >= room.size) throw new Error('Group full');
      if (room.players.some((p) => p.id === client.id)) break;
      leaveRoom(client);
      const slot = room.players.length;
      room.players.push({ id: client.id, name: client.name, slot });
      client.roomCode = code;
      // Give the joining player their own connection id in the room snapshot.
      send(client.ws, roomPublic(room, client.id));
      // Existing players receive the updated roster, each with their own id.
      for (const p of room.players) {
        if (p.id === client.id) continue;
        const peer = clients.get(p.id);
        if (peer) send(peer.ws, roomPublic(room, p.id));
      }
      break;
    }
    case 'leave': {
      leaveRoom(client);
      send(client.ws, { t: 'left_room' });
      break;
    }
    case 'map': {
      const room = rooms.get(client.roomCode);
      if (!room || room.host !== client.id) throw new Error('Only host can change map');
      room.map = m.map | 0;
      broadcastRoom(room, roomPublic(room));
      break;
    }
    case 'start': {
      const room = rooms.get(client.roomCode);
      if (!room) throw new Error('You are not in a group');
      if (room.host !== client.id) throw new Error('Only the group host can start the race');
      if (room.started) throw new Error('Race has already started');
      room.started = true;
      // Send a personalized snapshot to every player. This ensures every client
      // knows its own server id and spawn slot before the race begins.
      for (const p of room.players) {
        const peer = clients.get(p.id);
        if (peer) send(peer.ws, { ...roomPublic(room, p.id), t: 'start' });
      }
      console.log(`[multiplayer] race started: ${room.code} (${room.players.length} players)`);
      break;
    }
    case 'st': {
      const room = rooms.get(client.roomCode);
      if (!room || !room.started) return;
      broadcastRoom(room, { ...m, t: 'st', id: client.id }, client.id);
      break;
    }
    default:
      break;
  }
}

// keep WebSocket connections alive through Render's proxy (it closes idle sockets after ~60s)
setInterval(() => {
  for (const c of clients.values()) {
    if (c.ws.isAlive === false) { try { c.ws.terminate() } catch {} continue; }
    c.ws.isAlive = false;
    try { c.ws.ping(); } catch {}
  }
}, 25000);

server.listen(PORT, '0.0.0.0', () => {
  console.log('Drift King server on port', PORT);
  console.log('Google Sign-In:', GOOGLE_CLIENT_ID ? 'enabled' : 'DISABLED (set GOOGLE_CLIENT_ID)');
  if (OWNER_EMAIL) console.log('Owner email bootstrap:', OWNER_EMAIL);
});
