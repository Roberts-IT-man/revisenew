////HEY! 
///dafuq u doin here 🤨🤨🤨
////this is protected code 😡

// © 2026 [trsites]. All rights reserved.
// Unauthorized copying, modification, or distribution
// of this code is strictly prohibited.
// For questions, contact: [copyright@trcloud.dev]-->


//trcloud copyright
// All /api/* requests land here.
// Bindings needed: DB (D1 database). Optional: AI (Workers AI) for card scanning.
const MAX_USERS = 100;
const ITER = 100000; // Cloudflare's maximum for PBKDF2
const AVATARS = ['🦊','🐱','🐶','🐼','🐸','🦁','🐯','🐵','🦄','🐙','🦉','🐧','🐢','🐳','🦋','🐝','🌸','🍕','🚀','⚡','🎧','🎨','🌈','🍓'];
// ---- AI limits (protect your free Cloudflare allowance) ----
const CHAT_LIMIT_DEFAULT = 10; // AI tutor messages per person per day (admins can change this in Settings)
const CHECK_LIMIT = 40;        // AI sentence checks per person per day
const GLOBAL_AI_LIMIT = 500;   // total AI calls per day across everyone
const TEXT_MODELS = [
  '@cf/meta/llama-4-scout-17b-16e-instruct',
  '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
  '@cf/meta/llama-3.1-8b-instruct',
];
const TUTOR_PROMPT = "You are Révise's friendly French tutor for students. Help with French vocabulary, grammar, pronunciation tips, translations and revision. Keep answers short (under 120 words), give French examples with English translations, and gently steer off-topic questions back to learning French. Never write anything unsafe or inappropriate.";
const POINTS = { good: 4, near: 2, bad: 0 }; // baguettes per answer: right, half right, wrong
const DAILY_CAP = 500;                        // most baguettes one person can earn per day
const REFUND = { common: 10, uncommon: 25, rare: 60, epic: 150, legendary: 400 }; // for duplicate skins
const SKINS = [
  { id: 'classic', name: 'Classic', rarity: 'common', free: true },
  { id: 'graphite', name: 'Graphite', rarity: 'common' },
  { id: 'chalk', name: 'Chalkboard', rarity: 'common' },
  { id: 'parchment', name: 'Parchment', rarity: 'common' },
  { id: 'steel', name: 'Brushed Steel', rarity: 'common' },
  { id: 'sunset', name: 'Sunset', rarity: 'uncommon' },
  { id: 'ocean', name: 'Deep Ocean', rarity: 'uncommon' },
  { id: 'mint', name: 'Mint Fizz', rarity: 'uncommon' },
  { id: 'blueprint', name: 'Blueprint', rarity: 'uncommon' },
  { id: 'neon', name: 'Neon Grid', rarity: 'rare' },
  { id: 'galaxy', name: 'Galaxy', rarity: 'rare' },
  { id: 'arcade', name: 'Retro Arcade', rarity: 'rare' },
  { id: 'holo', name: 'Holo Foil', rarity: 'epic' },
  { id: 'magma', name: 'Magma', rarity: 'epic' },
  { id: 'aurora', name: 'Aurora', rarity: 'epic' },
  { id: 'gold', name: 'Golden Baguette', rarity: 'legendary' },
  { id: 'paris', name: 'Paris by Night', rarity: 'legendary' },
];
// odds are percentages and each crate adds up to 100
const PACKS = [
  { id: 'starter', name: 'Starter Crate', price: 100, odds: { common: 70, uncommon: 27.5, rare: 2.5 } },
  { id: 'bistro', name: 'Bistro Crate', price: 250, odds: { common: 40, uncommon: 40, rare: 17, epic: 3 } },
  { id: 'paris', name: 'Paris Crate', price: 600, odds: { uncommon: 45, rare: 40, epic: 13, legendary: 2 } },
  { id: 'gold', name: 'Golden Crate', price: 1500, odds: { rare: 50, epic: 38, legendary: 12 } },
];
const DEFAULT_FOOTER = '© Révise · Made with love in the UK';
// Scanning tries these vision models in order until one reads the photo. Reorder or swap them to change the AI.
const VISION_MODELS = [
  '@cf/meta/llama-4-scout-17b-16e-instruct',
  '@cf/mistralai/mistral-small-3.1-24b-instruct',
  '@cf/meta/llama-3.2-11b-vision-instruct',
];
const SCAN_PROMPT = `You are reading a photo of a French revision flashcard or vocabulary notes. The writing may be messy handwriting. Give the card's title if it has one (otherwise a short 2 to 4 word title). Then transcribe every sentence or line you can read as its own card: the French and its English meaning. If only one language is written, add the missing translation. Keep French accents exactly (é è ê à â ç ù û ô î ï). If a word is unclear, give your best guess. Never refuse and never explain. Reply with ONLY this JSON: {"title":"Food and drink","cards":[{"front":"le chat","back":"the cat"}]}`;
const SCAN_WHOLE_PROMPT = `This is a photo of ONE French revision flashcard. Treat the whole photo as a single card and do NOT split it into separate cards. Read the card's title if it has one (otherwise make up a short 2 to 4 word title). Then write ALL the French text on the card, one sentence or line per line, and ALL the English meaning, one sentence or line per line in the same order. If only one language is written, add the missing translation. Keep French accents exactly (é è ê à â ç ù û ô î ï). If a word is unclear, give your best guess. Never refuse and never explain. Reply with ONLY this JSON: {"title":"Food and drink","french":"Je mange une pomme.\nJ'aime le fromage.","english":"I eat an apple.\nI like cheese."}`;

const enc = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', ...headers } });

async function derive(password, salt, iter) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, key, 256));
}
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `${ITER}$${b64(salt)}$${await derive(password, salt, ITER)}`;
}
async function checkPassword(password, stored) {
  const [iter, salt, hash] = stored.split('$');
  return (await derive(password, unb64(salt), Number(iter))) === hash;
}
async function sha(text) {
  return b64(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}
async function startSession(env, userId) {
  const token = b64(crypto.getRandomValues(new Uint8Array(32))).replace(/[^A-Za-z0-9]/g, '');
  await env.DB.prepare('INSERT INTO sessions VALUES (?, ?, ?)')
    .bind(await sha(token), userId, Date.now() + 30 * 864e5).run();
  return `session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`;
}
async function currentUser(env, request) {
  const m = (request.headers.get('cookie') || '').match(/(?:^|; )session=([^;]+)/);
  if (!m) return null;
  return env.DB.prepare(
    `SELECT u.id, u.username, u.avatar, u.role, u.baguettes, u.points_total, u.pace, u.skin FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0`
  ).bind(await sha(m[1]), Date.now()).first();
}

// ---- rate limiting (stored in the attempts table) ----
async function tooMany(env, key, max, windowMs) {
  const r = await env.DB.prepare('SELECT COUNT(*) AS n FROM attempts WHERE key = ? AND ts > ?').bind(key, Date.now() - windowMs).first();
  return r.n >= max;
}
async function hit(env, key) {
  await env.DB.prepare('INSERT INTO attempts (key, ts) VALUES (?, ?)').bind(key, Date.now()).run();
  await env.DB.prepare('DELETE FROM attempts WHERE ts < ?').bind(Date.now() - 864e5).run();
}
const clip = (v, n) => String(v || '').trim().slice(0, n);
async function getSetting(env, key, def) {
  const r = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first();
  return r ? r.value : def;
}
async function countHits(env, key) {
  const r = await env.DB.prepare('SELECT COUNT(*) AS n FROM attempts WHERE key = ? AND ts > ?').bind(key, Date.now() - 864e5).first();
  return r.n;
}
// Counts one AI use against the person's daily limit and the global limit. Returns an error Response if over.
async function aiGuard(env, userKey, max, label) {
  if (await tooMany(env, userKey, max, 864e5)) return json({ error: `You've used all ${max} ${label} for today. Come back tomorrow.` }, 429);
  if (await tooMany(env, 'ai:global', GLOBAL_AI_LIMIT, 864e5)) return json({ error: 'The AI has reached its free limit for today. Try again tomorrow.' }, 429);
  await hit(env, userKey); await hit(env, 'ai:global');
  return null;
}
// Revision timing is in MINUTES and never longer than 10. Wrong answers come back in 1 minute.
function nextStep(minutes, grade, pace = 1, diff = 0.5) {
  let m = 0;
  if (grade === 'good') m = Math.min(10, Math.max(2 * pace, minutes * (1.4 + 0.6 * pace))); // hard = slower steps, easy = bigger jumps
  else if (grade === 'near') m = Math.min(10, Math.max(1, minutes * pace));
  if (m) m = Math.min(10, Math.max(1, m * (1.3 - 0.6 * (diff ?? 0.5)))); // harder cards come back sooner, easier ones later
  m = Math.round(m * 10) / 10;
  return { minutes: m, due: Date.now() + (grade === 'good' || grade === 'near' ? m : 1) * 6e4 };
}
// Each card has a difficulty from 0 (easy) to 1 (hard). It learns from every answer, and from the Easy / Medium / Hard buttons.
const clamp = (x) => Math.round(Math.max(0.02, Math.min(0.98, x)) * 1000) / 1000;
const learnDiff = (d, grade) => { d = d ?? 0.5; return clamp(grade === 'good' ? d * 0.8 : grade === 'near' ? d + 0.05 : d + (1 - d) * 0.35); };
const rateDiff = (d, r) => { d = d ?? 0.5; return clamp(r === 'hard' ? d + (1 - d) * 0.5 : r === 'easy' ? d * 0.5 : d * 0.5 + 0.25); };
// How many cards a quiz shows: fewer if the person finds it hard, more if it's easy.
const sessionSize = (pace) => Math.max(6, Math.min(24, Math.round(12 * (pace || 1))));
function rand() { return crypto.getRandomValues(new Uint32Array(1))[0] / 4294967296; }
function rollSkin(pack) {
  let r = rand() * 100;
  let rarity = Object.keys(pack.odds)[0];
  for (const [k, v] of Object.entries(pack.odds)) { if (r < v) { rarity = k; break; } r -= v; }
  const pool = SKINS.filter((s) => s.rarity === rarity && !s.free);
  return pool[Math.floor(rand() * pool.length)];
}
// Gives baguettes for an answer, up to the daily cap.
async function award(env, user, grade) {
  const want = POINTS[grade] || 0;
  const row = await env.DB.prepare('SELECT baguettes, points_total, earn_day, earn_today FROM users WHERE id = ?').bind(user.id).first();
  if (!want) return { points: 0, balance: row.baguettes, total: row.points_total, capped: false };
  const day = new Date().toISOString().slice(0, 10);
  const today = row.earn_day === day ? row.earn_today : 0;
  const pts = Math.max(0, Math.min(want, DAILY_CAP - today));
  await env.DB.prepare('UPDATE users SET baguettes = baguettes + ?, points_total = points_total + ?, earn_day = ?, earn_today = ? WHERE id = ?')
    .bind(pts, pts, day, today + pts, user.id).run();
  return { points: pts, balance: row.baguettes + pts, total: row.points_total + pts, capped: pts < want };
}
const slowDown = (when) => json({ error: `Too many tries. Please wait ${when} and try again.` }, 429);

function textOf(out) {
  if (typeof out === 'string') return out;
  if (out && typeof out.response === 'string') return out.response;
  if (out && out.response && typeof out.response === 'object') return JSON.stringify(out.response);
  const c = out && out.choices && out.choices[0] && out.choices[0].message && out.choices[0].message.content;
  if (typeof c === 'string') return c;
  if (Array.isArray(c)) return c.map((p) => p.text || '').join('');
  return JSON.stringify(out || '');
}

function parseCards(out) {
  const text = textOf(out).replace(/```json|```/g, '');
  let list = [];
  const obj = text.match(/\{[\s\S]*\}/);
  if (obj) { try { const d = JSON.parse(obj[0]); list = Array.isArray(d.cards) ? d.cards : Array.isArray(d) ? d : []; } catch (e) {} }
  if (!list.length) {
    const arr = text.match(/\[[\s\S]*\]/);
    if (arr) { try { list = JSON.parse(arr[0]); } catch (e) {} }
  }
  if (!list.length) { // last resort: lines like "le chat - the cat"
    list = text.split('\n')
      .map((l) => l.replace(/^[\s\-*\d.)]+/, '').split(/\s+(?:-|–|—|=)\s+|\s*[=→|]\s*/))
      .filter((p) => p.length >= 2 && p[0].trim() && p[1].trim())
      .map((p) => ({ front: p[0], back: p[1] }));
  }
  return list
    .map((c) => ({ front: String((c && (c.front ?? c.french)) ?? '').trim().slice(0, 150), back: String((c && (c.back ?? c.english)) ?? '').trim().slice(0, 150) }))
    .filter((c) => c.front && c.back).slice(0, 40);
}

async function runModel(env, model, image, prompt) {
  const input = {
    messages: [{ role: 'user', content: [{ type: 'text', text: prompt }, { type: 'image_url', image_url: { url: image } }] }],
    max_tokens: 1200,
    temperature: 0,
  };
  try {
    return await env.AI.run(model, input);
  } catch (e) {
    if (!/agree|licen[sc]e/i.test(String(e))) throw e;
    await env.AI.run(model, { prompt: 'agree' }); // some Llama models ask you to accept the licence once
    return env.AI.run(model, input);
  }
}

function parseScan(out, mode) {
  const text = textOf(out).replace(/```json|```/g, '');
  const obj = text.match(/\{[\s\S]*\}/);
  let d = null;
  if (obj) { try { d = JSON.parse(obj[0]); } catch (e) { d = null; } }
  const title = d ? clip(d.title, 60) : '';
  if (mode === 'whole') {
    if (!d) return { title: '', cards: [] };
    const join = (v) => (Array.isArray(v) ? v.join('\n') : String(v || ''));
    const front = clip(join(d.french ?? d.front), 1500), back = clip(join(d.english ?? d.back), 1500);
    return { title, cards: front && back ? [{ front, back }] : [] };
  }
  return { title, cards: parseCards(out) };
}

// mode 'whole' = the entire photo is ONE flashcard, 'split' = one card per sentence
async function readScan(env, image, mode) {
  let reason = '';
  for (const model of VISION_MODELS) {
    try {
      const r = parseScan(await runModel(env, model, image, mode === 'whole' ? SCAN_WHOLE_PROMPT : SCAN_PROMPT), mode);
      if (r.cards.length) return r;
      reason = `${model.split('/').pop()} found no cards`;
    } catch (e) {
      reason = `${model.split('/').pop()}: ${String((e && e.message) || e).slice(0, 120)}`;
    }
  }
  throw new Error(reason);
}

async function askText(env, messages, maxTokens) {
  let reason = '';
  for (const model of TEXT_MODELS) {
    try {
      return textOf(await env.AI.run(model, { messages, max_tokens: maxTokens, temperature: 0.3 }));
    } catch (e) { reason = String((e && e.message) || e).slice(0, 120); }
  }
  throw new Error(reason);
}

async function checkSentence(env, mode, prompt, expected, answer) {
  const rules = `Reply with ONLY JSON: {"verdict":"good|minor|wrong","corrected":"the student's sentence fixed with the fewest changes","tip":"one short friendly tip in English, empty if perfect"}. "good" = fully correct, "minor" = small slips (accents, spelling, gender, agreement, tense), "wrong" = meaning or grammar mostly wrong. Keep the student's own wording where it is already correct.`;
  const task = mode === 'translate'
    ? `The student translated an English sentence into French.\nEnglish: "${prompt}"\nModel answer: "${expected}"\nStudent: "${answer}"\nDifferent wording is fine if it is correct French with the same meaning.`
    : `The student wrote their own French sentence about or using: "${prompt}".\nStudent: "${answer}"\nIt must be correct, natural French. If it does not use the given word or topic, say so in the tip.`;
  const text = await askText(env, [{ role: 'system', content: 'You are a kind but accurate French teacher marking a student.' }, { role: 'user', content: `${task}\n${rules}` }], 300);
  const match = text.match(/\{[\s\S]*\}/);
  if (!match) throw new Error('no json');
  const d = JSON.parse(match[0]);
  return {
    verdict: ['good', 'minor', 'wrong'].includes(d.verdict) ? d.verdict : 'wrong',
    corrected: clip(d.corrected || answer, 300),
    tip: clip(d.tip, 240),
  };
}

export async function onRequest({ request, env, params }) {
  const path = [].concat(params.route || []).join('/');
  const method = request.method;
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const body = method === 'POST' ? await request.json().catch(() => ({})) : {};
  const user = await currentUser(env, request);
  const need = (admin) => (!user ? json({ error: 'Please log in.' }, 401) : admin && user.role !== 'admin' ? json({ error: 'Admins only.' }, 403) : null);
  const ownsDeck = (id) => env.DB.prepare('SELECT 1 FROM decks WHERE id = ? AND user_id = ?').bind(id, user.id).first();
  let m;

  try {
    if (path === 'footer') {
      const row = await env.DB.prepare("SELECT value FROM settings WHERE key = 'footer'").first();
      return json({ text: row ? row.value : DEFAULT_FOOTER });
    }

    if (path === 'signup' && method === 'POST') {
      if (await tooMany(env, `signup:${ip}`, 5, 36e5)) return slowDown('an hour');
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      const avatar = AVATARS.includes(body.avatar) ? body.avatar : AVATARS[0];
      if (!/^[A-Za-z0-9_.-]{3,20}$/.test(username))
        return json({ error: 'Username must be 3 to 20 letters, numbers, dots, dashes or underscores.' }, 400);
      if (password.length < 8) return json({ error: 'Password must be at least 8 characters.' }, 400);
      const { n } = await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();
      if (n >= MAX_USERS) return json({ error: 'Sign-ups are full right now.' }, 403);
      if (await env.DB.prepare('SELECT 1 FROM users WHERE username = ?').bind(username).first())
        return json({ error: 'That username is taken.' }, 409);
      const role = n === 0 ? 'admin' : 'user'; // the very first account becomes the admin
      const res = await env.DB.prepare('INSERT INTO users (username, pass, avatar, role, created_at) VALUES (?, ?, ?, ?, ?)')
        .bind(username, await hashPassword(password), avatar, role, Date.now()).run();
      await hit(env, `signup:${ip}`);
      return json({ ok: true }, 200, { 'set-cookie': await startSession(env, res.meta.last_row_id) });
    }

    if (path === 'login' && method === 'POST') {
      const username = String(body.username || '').trim();
      const perUser = `login:${ip}:${username.toLowerCase()}`;
      const perIp = `loginip:${ip}`;
      if ((await tooMany(env, perUser, 5, 15 * 6e4)) || (await tooMany(env, perIp, 30, 15 * 6e4))) return slowDown('15 minutes');
      const row = await env.DB.prepare('SELECT * FROM users WHERE username = ?').bind(username).first();
      if (!row || !(await checkPassword(String(body.password || ''), row.pass))) {
        await hit(env, perUser); await hit(env, perIp);
        return json({ error: 'Wrong username or password.' }, 401);
      }
      if (row.disabled) return json({ error: 'This account has been disabled.' }, 403);
      await env.DB.prepare('DELETE FROM attempts WHERE key = ?').bind(perUser).run();
      return json({ ok: true }, 200, { 'set-cookie': await startSession(env, row.id) });
    }

    if (path === 'logout' && method === 'POST') {
      const c = (request.headers.get('cookie') || '').match(/(?:^|; )session=([^;]+)/);
      if (c) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha(c[1])).run();
      return json({ ok: true }, 200, { 'set-cookie': 'session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0' });
    }

    if (path === 'me') return need() || json(user);

    if (path === 'profile' && method === 'POST') {
      const denied = need(); if (denied) return denied;
      if (!AVATARS.includes(body.avatar)) return json({ error: 'Pick one of the emojis.' }, 400);
      await env.DB.prepare('UPDATE users SET avatar = ? WHERE id = ?').bind(body.avatar, user.id).run();
      return json({ ok: true });
    }

    if (path === 'password' && method === 'POST') {
      const denied = need(); if (denied) return denied;
      const key = `pw:${user.id}`;
      if (await tooMany(env, key, 5, 15 * 6e4)) return slowDown('15 minutes');
      const next = String(body.next || '');
      if (next.length < 8) return json({ error: 'New password must be at least 8 characters.' }, 400);
      const row = await env.DB.prepare('SELECT pass FROM users WHERE id = ?').bind(user.id).first();
      if (!(await checkPassword(String(body.current || ''), row.pass))) {
        await hit(env, key);
        return json({ error: 'Your current password is wrong.' }, 401);
      }
      await env.DB.prepare('UPDATE users SET pass = ? WHERE id = ?').bind(await hashPassword(next), user.id).run();
      await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(user.id).run(); // log out other devices
      return json({ ok: true }, 200, { 'set-cookie': await startSession(env, user.id) });
    }

    if (path === 'decks') {
      const denied = need(); if (denied) return denied;
      if (method === 'POST') {
        const name = String(body.name || '').trim().slice(0, 60);
        if (!name) return json({ error: 'Give the deck a name.' }, 400);
        await env.DB.prepare('INSERT INTO decks (user_id, name, created_at) VALUES (?, ?, ?)').bind(user.id, name, Date.now()).run();
      }
      const { results } = await env.DB.prepare(
        'SELECT d.id, d.name, (SELECT COUNT(*) FROM cards c WHERE c.deck_id = d.id) AS cards FROM decks d WHERE d.user_id = ? ORDER BY d.id DESC'
      ).bind(user.id).all();
      return json(results);
    }
    if ((m = path.match(/^decks\/(\d+)$/)) && method === 'DELETE') {
      const denied = need(); if (denied) return denied;
      await env.DB.prepare('DELETE FROM decks WHERE id = ? AND user_id = ?').bind(m[1], user.id).run();
      return json({ ok: true });
    }

    if ((m = path.match(/^decks\/(\d+)\/cards$/))) {
      const denied = need(); if (denied) return denied;
      if (!(await ownsDeck(m[1]))) return json({ error: 'Deck not found.' }, 404);
      if (method === 'POST') {
        const stmts = (Array.isArray(body.cards) ? body.cards.slice(0, 100) : [])
          .map((c) => [clip(c.title, 60), clip(c.front, 1500), clip(c.back, 1500)])
          .filter(([, f, b]) => f && b)
          .map(([t, f, b]) => env.DB.prepare('INSERT INTO cards (deck_id, title, front, back) VALUES (?, ?, ?, ?)').bind(m[1], t, f, b));
        if (!stmts.length) return json({ error: 'Add a front and a back.' }, 400);
        await env.DB.batch(stmts);
      }
      const { results } = await env.DB.prepare('SELECT id, title, front, back, diff FROM cards WHERE deck_id = ? ORDER BY id DESC').bind(m[1]).all();
      return json(results);
    }
    if ((m = path.match(/^decks\/(\d+)\/quiz$/))) {
      const denied = need(); if (denied) return denied;
      if (!(await ownsDeck(m[1]))) return json({ error: 'Deck not found.' }, 404);
      const all = new URL(request.url).searchParams.get('all') === '1';
      const { results } = all
        ? await env.DB.prepare('SELECT id, title, front, back, diff FROM cards WHERE deck_id = ? ORDER BY ((ABS(RANDOM()) % 1000000 + 1) / 1000000.0) * (0.3 + diff * 1.7) DESC LIMIT ?').bind(m[1], sessionSize(user.pace)).all()
        : await env.DB.prepare('SELECT id, title, front, back, diff FROM cards WHERE deck_id = ? AND due_at <= ? ORDER BY due_at, diff DESC LIMIT ?').bind(m[1], Date.now(), sessionSize(user.pace)).all();
      const { n } = await env.DB.prepare('SELECT COUNT(*) AS n FROM cards WHERE deck_id = ?').bind(m[1]).first();
      const pool = (await env.DB.prepare('SELECT front, back FROM cards WHERE deck_id = ? ORDER BY RANDOM() LIMIT 40').bind(m[1]).all()).results;
      return json({ cards: results, total: n, pool });
    }
    if ((m = path.match(/^cards\/(\d+)\/review$/)) && method === 'POST') {
      const denied = need(); if (denied) return denied;
      const card = await env.DB.prepare('SELECT c.interval_days, c.diff FROM cards c JOIN decks d ON d.id = c.deck_id WHERE c.id = ? AND d.user_id = ?').bind(m[1], user.id).first();
      if (!card) return json({ error: 'Card not found.' }, 404);
      if (!body.pointsOnly) { // sentence-by-sentence tests send points per sentence and the schedule once per card
        const step = nextStep(card.interval_days, body.grade, user.pace, card.diff); // interval_days now holds minutes
        await env.DB.prepare('UPDATE cards SET interval_days = ?, due_at = ?, diff = ? WHERE id = ?').bind(step.minutes, step.due, learnDiff(card.diff, body.grade), m[1]).run();
      }
      if (body.scheduleOnly) return json({ ok: true, points: 0, balance: user.baguettes, total: user.points_total, capped: false });
      return json({ ok: true, ...(await award(env, user, body.grade)) });
    }
    if ((m = path.match(/^cards\/(\d+)\/rate$/)) && method === 'POST') {
      const denied = need(); if (denied) return denied;
      if (!['easy', 'medium', 'hard'].includes(body.rating)) return json({ error: 'Pick easy, medium or hard.' }, 400);
      const card = await env.DB.prepare('SELECT c.diff FROM cards c JOIN decks d ON d.id = c.deck_id WHERE c.id = ? AND d.user_id = ?').bind(m[1], user.id).first();
      if (!card) return json({ error: 'Card not found.' }, 404);
      const diff = rateDiff(card.diff, body.rating);
      await env.DB.prepare('UPDATE cards SET diff = ? WHERE id = ?').bind(diff, m[1]).run();
      return json({ diff });
    }
    if ((m = path.match(/^cards\/(\d+)$/)) && method === 'DELETE') {
      const denied = need(); if (denied) return denied;
      await env.DB.prepare('DELETE FROM cards WHERE id = ? AND deck_id IN (SELECT id FROM decks WHERE user_id = ?)').bind(m[1], user.id).run();
      return json({ ok: true });
    }

    if (path === 'scan' && method === 'POST') {
      const denied = need(); if (denied) return denied;
      if (!env.AI) return json({ error: "Scanning isn't switched on yet. Add the Workers AI binding called AI." }, 503);
      const image = String(body.image || '');
      if (!/^data:image\/jpeg;base64,/.test(image) || image.length > 2.5e6) return json({ error: 'That photo is too big or the wrong type.' }, 400);
      const blocked = await aiGuard(env, `scan:${user.id}`, 30, 'photo scans'); if (blocked) return blocked;
      try {
        return json(await readScan(env, image, body.mode === 'whole' ? 'whole' : 'split'));
      } catch (e) {
        return json({ error: `The AI couldn't read that photo. Try a closer, clearer one. (${String((e && e.message) || e).slice(0, 160)})` }, 502);
      }
    }

    if (path === 'pace' && method === 'POST') {
      const denied = need(); if (denied) return denied;
      let p = Number(user.pace) || 1;
      if (body.rating === 'hard') p = Math.max(0.5, p * 0.8);
      else if (body.rating === 'easy') p = Math.min(2, p * 1.25);
      else if (body.rating === 'medium') p = p + (1 - p) / 2;
      else return json({ error: 'Pick hard, medium or easy.' }, 400);
      p = Math.round(p * 100) / 100;
      await env.DB.prepare('UPDATE users SET pace = ? WHERE id = ?').bind(p, user.id).run();
      return json({ pace: p, size: sessionSize(p) });
    }

    if (path === 'shop') {
      const denied = need(); if (denied) return denied;
      const { results } = await env.DB.prepare('SELECT skin_id FROM inventory WHERE user_id = ?').bind(user.id).all();
      const row = await env.DB.prepare('SELECT baguettes, points_total, skin FROM users WHERE id = ?').bind(user.id).first();
      return json({ packs: PACKS, skins: SKINS, refund: REFUND, owned: ['classic', ...results.map((r) => r.skin_id)], equipped: row.skin, balance: row.baguettes, total: row.points_total });
    }
    if (path === 'shop/open' && method === 'POST') {
      const denied = need(); if (denied) return denied;
      const pack = PACKS.find((p) => p.id === body.pack);
      if (!pack) return json({ error: 'Unknown crate.' }, 400);
      const paid = await env.DB.prepare('UPDATE users SET baguettes = baguettes - ? WHERE id = ? AND baguettes >= ?').bind(pack.price, user.id, pack.price).run();
      if (!paid.meta.changes) return json({ error: "You don't have enough baguettes for that crate." }, 400);
      const skin = rollSkin(pack);
      const got = await env.DB.prepare('INSERT OR IGNORE INTO inventory (user_id, skin_id, got_at) VALUES (?, ?, ?)').bind(user.id, skin.id, Date.now()).run();
      const duplicate = !got.meta.changes;
      const refund = duplicate ? REFUND[skin.rarity] : 0;
      if (refund) await env.DB.prepare('UPDATE users SET baguettes = baguettes + ? WHERE id = ?').bind(refund, user.id).run();
      const row = await env.DB.prepare('SELECT baguettes FROM users WHERE id = ?').bind(user.id).first();
      return json({ skin: { id: skin.id, name: skin.name, rarity: skin.rarity }, duplicate, refund, balance: row.baguettes });
    }
    if (path === 'skins/equip' && method === 'POST') {
      const denied = need(); if (denied) return denied;
      const skin = SKINS.find((s) => s.id === body.skin);
      if (!skin) return json({ error: 'Unknown skin.' }, 400);
      if (!skin.free && !(await env.DB.prepare('SELECT 1 FROM inventory WHERE user_id = ? AND skin_id = ?').bind(user.id, skin.id).first()))
        return json({ error: "You don't own that skin yet." }, 403);
      await env.DB.prepare('UPDATE users SET skin = ? WHERE id = ?').bind(skin.id, user.id).run();
      return json({ skin: skin.id });
    }
    if (path === 'leaderboard') {
      const denied = need(); if (denied) return denied;
      const { results } = await env.DB.prepare('SELECT username, avatar, points_total FROM users WHERE disabled = 0 ORDER BY points_total DESC, id LIMIT 20').all();
      const mine = await env.DB.prepare('SELECT points_total FROM users WHERE id = ?').bind(user.id).first();
      const { r } = await env.DB.prepare('SELECT COUNT(*) + 1 AS r FROM users WHERE disabled = 0 AND points_total > ?').bind(mine.points_total).first();
      return json({ top: results, me: { rank: r, total: mine.points_total, username: user.username } });
    }

    if (path === 'shared/summary') {
      const denied = need(); if (denied) return denied;
      const { results } = await env.DB.prepare('SELECT kind, COUNT(*) AS n FROM shared_cards GROUP BY kind').all();
      const out = { phrase: 0, sentence: 0 };
      results.forEach((r) => { out[r.kind] = r.n; });
      return json(out);
    }
    if (path === 'shared/quiz') {
      const denied = need(); if (denied) return denied;
      const q = new URL(request.url).searchParams;
      const kind = ['phrase', 'sentence'].includes(q.get('kind')) ? q.get('kind') : 'all';
      const base = `FROM shared_cards s LEFT JOIN shared_progress p ON p.card_id = s.id AND p.user_id = ? WHERE (? = 'all' OR s.kind = ?)`;
      const { n } = await env.DB.prepare(`SELECT COUNT(*) AS n ${base}`).bind(user.id, kind, kind).first();
      const { results } = q.get('all') === '1'
        ? await env.DB.prepare(`SELECT s.id, '' AS title, s.front, s.back ${base} ORDER BY RANDOM() LIMIT ?`).bind(user.id, kind, kind, sessionSize(user.pace)).all()
        : await env.DB.prepare(`SELECT s.id, '' AS title, s.front, s.back ${base} AND (p.due_at IS NULL OR p.due_at <= ?) ORDER BY COALESCE(p.due_at, 0), COALESCE(p.diff, 0.5) DESC LIMIT ?`).bind(user.id, kind, kind, Date.now(), sessionSize(user.pace)).all();
      const pool = (await env.DB.prepare(`SELECT front, back FROM shared_cards WHERE (? = 'all' OR kind = ?) ORDER BY RANDOM() LIMIT 40`).bind(kind, kind).all()).results;
      return json({ cards: results, total: n, pool });
    }
    if ((m = path.match(/^shared\/(\d+)\/review$/)) && method === 'POST') {
      const denied = need(); if (denied) return denied;
      const row = await env.DB.prepare('SELECT s.id, p.interval_min, p.diff FROM shared_cards s LEFT JOIN shared_progress p ON p.card_id = s.id AND p.user_id = ? WHERE s.id = ?').bind(user.id, m[1]).first();
      if (!row) return json({ error: 'Card not found.' }, 404);
      if (!body.pointsOnly) {
        const step = nextStep(row.interval_min || 0, body.grade, user.pace, row.diff);
        await env.DB.prepare('INSERT INTO shared_progress (user_id, card_id, interval_min, due_at, diff) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, card_id) DO UPDATE SET interval_min = excluded.interval_min, due_at = excluded.due_at, diff = excluded.diff')
          .bind(user.id, m[1], step.minutes, step.due, learnDiff(row.diff, body.grade)).run();
      }
      if (body.scheduleOnly) return json({ ok: true, points: 0, balance: user.baguettes, total: user.points_total, capped: false });
      return json({ ok: true, ...(await award(env, user, body.grade)) });
    }

    if (path === 'check' && method === 'POST') {
      const denied = need(); if (denied) return denied;
      if (!env.AI) return json({ error: "The AI isn't switched on yet. Add the Workers AI binding called AI." }, 503);
      const answer = clip(body.user, 300);
      if (!answer) return json({ error: 'Write something first.' }, 400);
      const blocked = await aiGuard(env, `check:${user.id}`, CHECK_LIMIT, 'AI sentence checks'); if (blocked) return blocked;
      try {
        return json(await checkSentence(env, body.mode === 'write' ? 'write' : 'translate', clip(body.prompt, 200), clip(body.expected, 300), answer));
      } catch (e) {
        return json({ error: "The AI couldn't check that. Try again in a moment." }, 502);
      }
    }

    if (path === 'chat/status') {
      const denied = need(); if (denied) return denied;
      const limit = Number(await getSetting(env, 'chat_limit', CHAT_LIMIT_DEFAULT));
      return json({ limit, left: Math.max(0, limit - (await countHits(env, `chat:${user.id}`))) });
    }
    if (path === 'chat' && method === 'POST') {
      const denied = need(); if (denied) return denied;
      if (!env.AI) return json({ error: "The AI isn't switched on yet. Add the Workers AI binding called AI." }, 503);
      const limit = Number(await getSetting(env, 'chat_limit', CHAT_LIMIT_DEFAULT));
      const msgs = (Array.isArray(body.messages) ? body.messages : []).slice(-8)
        .filter((x) => x && (x.role === 'user' || x.role === 'assistant') && typeof x.content === 'string')
        .map((x) => ({ role: x.role, content: x.content.slice(0, 800) }));
      if (!msgs.length || msgs[msgs.length - 1].role !== 'user') return json({ error: 'Type a question first.' }, 400);
      const blocked = await aiGuard(env, `chat:${user.id}`, limit, 'AI chat messages'); if (blocked) return blocked;
      try {
        const reply = await askText(env, [{ role: 'system', content: TUTOR_PROMPT }, ...msgs], 450);
        return json({ reply: reply.trim().slice(0, 2000), limit, left: Math.max(0, limit - (await countHits(env, `chat:${user.id}`))) });
      } catch (e) {
        return json({ error: "The AI tutor couldn't answer just now. Try again in a moment." }, 502);
      }
    }

    if (path === 'admin/shared') {
      const denied = need(true); if (denied) return denied;
      if (method === 'POST') {
        const rows = (Array.isArray(body.items) ? body.items : [body]).slice(0, 200)
          .map((i) => ({ kind: i.kind === 'sentence' ? 'sentence' : 'phrase', front: clip(i.front, 300), back: clip(i.back, 300) }))
          .filter((r) => r.front && r.back);
        if (!rows.length) return json({ error: 'Add the French and the English.' }, 400);
        for (let i = 0; i < rows.length; i += 50)
          await env.DB.batch(rows.slice(i, i + 50).map((r) => env.DB.prepare('INSERT INTO shared_cards (kind, front, back, created_at) VALUES (?, ?, ?, ?)').bind(r.kind, r.front, r.back, Date.now())));
      }
      const { results } = await env.DB.prepare('SELECT id, kind, front, back FROM shared_cards ORDER BY id DESC LIMIT 1000').all();
      return json(results);
    }
    if ((m = path.match(/^admin\/shared\/(\d+)$/)) && method === 'DELETE') {
      const denied = need(true); if (denied) return denied;
      await env.DB.prepare('DELETE FROM shared_cards WHERE id = ?').bind(m[1]).run();
      return json({ ok: true });
    }
    if (path === 'admin/settings') {
      const denied = need(true); if (denied) return denied;
      if (method === 'POST') {
        const n = Math.max(0, Math.min(200, Math.floor(Number(body.chatLimit) || 0)));
        await env.DB.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').bind('chat_limit', String(n)).run();
      }
      return json({ chatLimit: Number(await getSetting(env, 'chat_limit', CHAT_LIMIT_DEFAULT)) });
    }

    if (path === 'admin/users') {
      const denied = need(true); if (denied) return denied;
      const { results } = await env.DB.prepare(
        `SELECT u.id, u.username, u.avatar, u.role, u.disabled, u.created_at,
         (SELECT COUNT(*) FROM decks d WHERE d.user_id = u.id) AS decks FROM users u ORDER BY u.id`
      ).all();
      return json({ max: MAX_USERS, users: results });
    }
    if ((m = path.match(/^admin\/users\/(\d+)(\/toggle)?$/))) {
      const denied = need(true); if (denied) return denied;
      if (Number(m[1]) === user.id) return json({ error: "You can't change your own account here." }, 400);
      if (m[2] && method === 'POST') {
        await env.DB.prepare('UPDATE users SET disabled = 1 - disabled WHERE id = ?').bind(m[1]).run();
        await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(m[1]).run();
        return json({ ok: true });
      }
      if (!m[2] && method === 'DELETE') {
        await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(m[1]).run();
        await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(m[1]).run();
        return json({ ok: true });
      }
    }
    if (path === 'admin/footer' && method === 'POST') {
      const denied = need(true); if (denied) return denied;
      const text = String(body.text || '').trim().slice(0, 200);
      await env.DB.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').bind('footer', text).run();
      return json({ text });
    }
    return json({ error: 'Not found.' }, 404);
  } catch (e) {
    return json({ error: 'Something went wrong. Try again.' }, 500);
  }
}
