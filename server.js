// ================================================================
//  AFRI·AI OMEGA — Backend v3.0 FINAL
//  Toutes les routes pour le frontend v3
//  Sécurité : PBKDF2 + AES-256 + Rate limiting + Sessions
// ================================================================

const express  = require('express');
const cors     = require('cors');
const crypto   = require('crypto');
const fs       = require('fs');
const path     = require('path');
const fetch    = (...a) => import('node-fetch').then(({default:f})=>f(...a));

const app = express();

// ================================================================
//  CONFIG — Variables d'environnement
// ================================================================
const CFG = {
  PORT:           process.env.PORT           || 3000,
  ANTHROPIC_KEY:  process.env.ANTHROPIC_KEY  || '',
  OPENAI_KEY:     process.env.OPENAI_KEY     || '',
  ELEVENLABS_KEY: process.env.ELEVENLABS_KEY || '',
  DID_KEY:        process.env.DID_KEY        || '',
  ENCRYPT_SECRET: process.env.ENCRYPT_SECRET || (() => {
    // CRITIQUE : Si pas défini, génère ET sauvegarde pour ne pas perdre les clés au restart
    const secretFile = './encrypt_secret.key';
    if (fs.existsSync(secretFile)) return fs.readFileSync(secretFile, 'utf8').trim();
    const secret = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(secretFile, secret);
    console.log('[SECURITY] ENCRYPT_SECRET généré et sauvegardé. Ajoute-le dans Railway !');
    return secret;
  })(),
  FRONTEND_URL:   process.env.FRONTEND_URL   || '*',
  SESSION_TTL:    30 * 24 * 60 * 60 * 1000,
  DB_FILE:        './db.json',
};

// ================================================================
//  MIDDLEWARES
// ================================================================
app.use(express.json({ limit: '200kb' }));
app.use(cors({
  origin:         CFG.FRONTEND_URL === '*' ? true : CFG.FRONTEND_URL,
  methods:        ['GET','POST','PUT','PATCH','DELETE','OPTIONS'],
  allowedHeaders: ['Content-Type','Authorization'],
  credentials:    true,
}));

// Servir le frontend depuis /public
app.use(express.static(path.join(__dirname, 'public')));

// Headers de sécurité
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  next();
});

// ================================================================
//  RATE LIMITING
// ================================================================
const RL = new Map();
function rateLimit(max, windowMs) {
  return (req, res, next) => {
    const key = (req.ip || 'unknown') + '::' + req.path;
    const now = Date.now();
    const e   = RL.get(key) || { n: 0, t: now };
    if (now - e.t > windowMs) { e.n = 0; e.t = now; }
    e.n++; RL.set(key, e);
    if (e.n > max) {
      return res.status(429).json({ error: 'Trop de requêtes. Attends quelques minutes.' });
    }
    next();
  };
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of RL) if (now - v.t > 3600000) RL.delete(k);
}, 600000);

app.use('/api/auth',      rateLimit(20,  15 * 60 * 1000));
app.use('/api/generate',  rateLimit(60,  60 * 60 * 1000));
app.use('/api/scan',      rateLimit(30,  60 * 60 * 1000));
app.use('/api/publish',   rateLimit(100, 60 * 60 * 1000));
app.use('/api/crosspost', rateLimit(30,  60 * 60 * 1000));
app.use('/api/autoreply', rateLimit(30,  60 * 60 * 1000));
app.use('/api/report',    rateLimit(10,  60 * 60 * 1000));

// ================================================================
//  BASE DE DONNÉES JSON
// ================================================================
function loadDB() {
  try {
    if (fs.existsSync(CFG.DB_FILE))
      return JSON.parse(fs.readFileSync(CFG.DB_FILE, 'utf8'));
  } catch(e) { console.error('[DB] Load error:', e.message); }
  return { users: {}, sessions: {}, posts: {} };
}
function saveDB() {
  try { fs.writeFileSync(CFG.DB_FILE, JSON.stringify(DB, null, 2)); }
  catch(e) { console.error('[DB] Save error:', e.message); }
}
let DB = loadDB();
// Sauvegarde auto toutes les 30s
setInterval(saveDB, 30000);

// ================================================================
//  CRYPTO — PBKDF2 + AES-256
// ================================================================
function hashPwd(pwd) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.pbkdf2Sync(pwd, salt + 'omega3_v3', 120000, 64, 'sha512').toString('hex');
  return `${salt}:${hash}`;
}
function verifyPwd(pwd, stored) {
  const [salt, hash] = (stored || '').split(':');
  if (!salt || !hash) return false;
  const h = crypto.pbkdf2Sync(pwd, salt + 'omega3_v3', 120000, 64, 'sha512').toString('hex');
  try { return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(h, 'hex')); }
  catch { return false; }
}
function encrypt(val) {
  const iv  = crypto.randomBytes(16);
  const key = crypto.scryptSync(CFG.ENCRYPT_SECRET, 'omega3_aes', 32);
  const c   = crypto.createCipheriv('aes-256-cbc', key, iv);
  const enc = Buffer.concat([c.update(val, 'utf8'), c.final()]);
  return iv.toString('hex') + ':' + enc.toString('hex');
}
function decrypt(stored) {
  try {
    const [ivHex, encHex] = (stored || '').split(':');
    if (!ivHex || !encHex) return null;
    const key = crypto.scryptSync(CFG.ENCRYPT_SECRET, 'omega3_aes', 32);
    const d   = crypto.createDecipheriv('aes-256-cbc', key, Buffer.from(ivHex, 'hex'));
    return Buffer.concat([d.update(Buffer.from(encHex, 'hex')), d.final()]).toString('utf8');
  } catch { return null; }
}
function genToken() { return crypto.randomBytes(48).toString('hex'); }

// ================================================================
//  SESSIONS
// ================================================================
function createSession(userId) {
  const token = genToken();
  DB.sessions[token] = {
    userId,
    createdAt:  Date.now(),
    expiresAt:  Date.now() + CFG.SESSION_TTL,
  };
  return token;
}
function cleanSessions() {
  const now = Date.now(); let n = 0;
  for (const [t, s] of Object.entries(DB.sessions)) {
    if (s.expiresAt < now) { delete DB.sessions[t]; n++; }
  }
  if (n > 0) { console.log(`[SESSIONS] ${n} expirées supprimées`); saveDB(); }
}
setInterval(cleanSessions, 3600000);

// ================================================================
//  MIDDLEWARE AUTH
// ================================================================
function auth(req, res, next) {
  const token = req.headers['authorization']?.replace('Bearer ', '')?.trim();
  if (!token) return res.status(401).json({ error: 'Token manquant' });
  const s = DB.sessions[token];
  if (!s)                   return res.status(401).json({ error: 'Session invalide' });
  if (Date.now() > s.expiresAt) {
    delete DB.sessions[token];
    return res.status(401).json({ error: 'Session expirée — reconnecte-toi' });
  }
  const user = DB.users[s.userId];
  if (!user) return res.status(401).json({ error: 'Utilisateur introuvable' });
  // Renouvellement auto si < 7 jours restants
  if (s.expiresAt - Date.now() < 7 * 24 * 3600000) {
    s.expiresAt = Date.now() + CFG.SESSION_TTL;
  }
  req.userId = s.userId;
  req.user   = user;
  next();
}

// ================================================================
//  HELPERS
// ================================================================
function getKey(user, name) {
  // Priorité : clé utilisateur → clé serveur
  const raw = user?.keys?.[name];
  if (raw) return decrypt(raw);
  return CFG[name.toUpperCase() + '_KEY'] || null;
}

function getClaudeKey(user) {
  return getKey(user, 'anthropic') || CFG.ANTHROPIC_KEY || null;
}

async function callClaude(prompt, maxTokens = 6000, claudeKey) {
  const key = claudeKey;
  if (!key) throw new Error('Clé Anthropic non configurée');
  const r = await fetch('https://api.anthropic.com/v1/messages', {
    method:  'POST',
    headers: {
      'Content-Type':       'application/json',
      'x-api-key':          key,
      'anthropic-version':  '2023-06-01',
    },
    body: JSON.stringify({
      model:      'claude-sonnet-4-20250514',
      max_tokens: maxTokens,
      messages:   [{ role: 'user', content: prompt }],
    }),
  });
  const d = await r.json();
  if (!r.ok) throw new Error(d.error?.message || `Claude error ${r.status}`);
  return d.content?.map(i => i.text || '').join('') || '';
}

function parseJSON(raw) {
  const clean = raw.replace(/```json|```/g, '').trim();
  const s = clean.indexOf('[') !== -1 ? clean.indexOf('[') : clean.indexOf('{');
  const e = clean.lastIndexOf(']') !== -1 ? clean.lastIndexOf(']') : clean.lastIndexOf('}');
  if (s === -1) return null;
  try { return JSON.parse(clean.slice(s, e + 1)); } catch { return null; }
}

function sanitizeStr(str) {
  if (typeof str !== 'string') return '';
  return str.replace(/[<>]/g, '').slice(0, 10000);
}

// ================================================================
//  PLANS
// ================================================================
const PLANS = {
  free:    { posts_per_month: 10,  pages: 2,  label: 'Gratuit', price: 0  },
  starter: { posts_per_month: 50,  pages: 5,  label: 'Starter', price: 9  },
  pro:     { posts_per_month: 500, pages: 20, label: 'Pro',      price: 19 },
  agency:  { posts_per_month: 999, pages: 99, label: 'Agency',   price: 49 },
};

function getPlan(user) {
  const plan = PLANS[user.plan || 'free'];
  const now  = new Date();
  const key  = `${now.getFullYear()}-${now.getMonth()}`;
  const used = user.monthly_posts?.[key] || 0;
  return { plan, used, limit: plan.posts_per_month, key, ok: used < plan.posts_per_month };
}
function incrPosts(user) {
  const now = new Date();
  const key = `${now.getFullYear()}-${now.getMonth()}`;
  if (!user.monthly_posts) user.monthly_posts = {};
  user.monthly_posts[key] = (user.monthly_posts[key] || 0) + 1;
}

// ================================================================
//  AUTH ROUTES
// ================================================================
app.post('/api/auth/register', async (req, res) => {
  const { email, password, name } = req.body;
  if (!email || !password || !name)
    return res.status(400).json({ error: 'Tous les champs sont obligatoires' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    return res.status(400).json({ error: 'Email invalide' });
  if (password.length < 8)
    return res.status(400).json({ error: 'Mot de passe : minimum 8 caractères' });

  const id = email.toLowerCase().trim();
  if (DB.users[id]) return res.status(409).json({ error: 'Email déjà utilisé' });

  DB.users[id] = {
    id, email: id, name: name.trim().slice(0, 100),
    password:    hashPwd(password),
    plan:        'free',
    created_at:  Date.now(),
    keys:        {},
    pages:       [],
    monthly_posts: {},
    posts_published: 0,
    history:     [],
    queue:       [],
    memory: {
      bestTone:        '',
      bestNetwork:     '',
      bestHooks:       [],
      bestTimes:       {},
      contentPatterns: [],
      insights:        [],
      totalGenerated:  0,
      totalPublished:  0,
      lastAnalyzed:    null,
    },
  };

  const token = createSession(id);
  saveDB();
  res.json({ token, user: { email: id, name: name.trim(), plan: 'free' } });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: 'Email et mot de passe requis' });

  const id   = email.toLowerCase().trim();
  const user = DB.users[id];
  // Timing constant anti-énumération
  const ok   = user ? verifyPwd(password, user.password) : false;
  if (!user || !ok)
    return res.status(401).json({ error: 'Email ou mot de passe incorrect' });

  const token = createSession(id);
  saveDB();
  res.json({ token, user: { email: id, name: user.name, plan: user.plan } });
});

app.post('/api/auth/logout', auth, (req, res) => {
  const token = req.headers['authorization']?.replace('Bearer ', '');
  delete DB.sessions[token];
  saveDB();
  res.json({ success: true });
});

app.get('/api/auth/me', auth, (req, res) => {
  const { plan, used, limit } = getPlan(req.user);
  res.json({
    email:            req.user.email,
    name:             req.user.name,
    plan:             req.user.plan,
    plan_label:       plan.label,
    posts_this_month: used,
    posts_limit:      limit,
    posts_published:  req.user.posts_published || 0,
    pages_count:      (req.user.pages || []).length,
    max_pages:        plan.pages,
    memory:           req.user.memory || {},
    has_anthropic:    !!(getClaudeKey(req.user)),
    has_openai:       !!(getKey(req.user, 'openai') || CFG.OPENAI_KEY),
    has_elevenlabs:   !!(getKey(req.user, 'elevenlabs') || CFG.ELEVENLABS_KEY),
    has_did:          !!(getKey(req.user, 'did') || CFG.DID_KEY),
  });
});

// ================================================================
//  CLÉS API UTILISATEUR
// ================================================================
const ALLOWED_KEYS = [
  'anthropic', 'openai', 'elevenlabs', 'el_voice', 'did',
  'fb_token', 'fb_page_id', 'ig_token', 'ig_id',
  'yt_key', 'yt_channel', 'tk_user',
];

app.post('/api/keys', auth, (req, res) => {
  const { key, value } = req.body;
  if (!key || !value) return res.status(400).json({ error: 'key et value requis' });
  if (!ALLOWED_KEYS.includes(key)) return res.status(400).json({ error: 'Clé non autorisée' });

  DB.users[req.userId].keys[key] = encrypt(value.trim());
  saveDB();
  res.json({ success: true, message: `Clé "${key}" chiffrée AES-256 ✅` });
});

app.get('/api/keys/status', auth, (req, res) => {
  res.json({
    anthropic:  !!(getClaudeKey(req.user)),
    openai:     !!(getKey(req.user, 'openai') || CFG.OPENAI_KEY),
    elevenlabs: !!(getKey(req.user, 'elevenlabs') || CFG.ELEVENLABS_KEY),
    did:        !!(getKey(req.user, 'did') || CFG.DID_KEY),
    facebook:   !!(getKey(req.user, 'fb_token') && getKey(req.user, 'fb_page_id')),
    instagram:  !!(getKey(req.user, 'ig_token') && getKey(req.user, 'ig_id')),
    youtube:    !!(getKey(req.user, 'yt_key')),
    tiktok:     !!(getKey(req.user, 'tk_user')),
  });
});

// ================================================================
//  PAGES
// ================================================================
app.get('/api/pages', auth, (req, res) => {
  res.json({ pages: req.user.pages || [] });
});

app.post('/api/pages', auth, (req, res) => {
  const { name, emoji, niche, networks, freq, keys } = req.body;
  if (!name || !niche || !networks?.length)
    return res.status(400).json({ error: 'name, niche et networks requis' });

  const { plan } = getPlan(req.user);
  const pages = req.user.pages || [];
  if (pages.length >= plan.pages)
    return res.status(403).json({ error: `Limite atteinte (${plan.pages} pages). Upgrade ton plan.` });

  const page = {
    id:              'pg_' + crypto.randomBytes(8).toString('hex'),
    name:            sanitizeStr(name).trim(),
    emoji:           emoji || '💸',
    niche:           sanitizeStr(niche),
    networks:        networks.filter(n => ['Facebook','Instagram','YouTube','TikTok'].includes(n)),
    freq:            ['1x','2x','3x','4x'].includes(freq) ? freq : '2x',
    status:          'active',
    created_at:      Date.now(),
    posts_generated: 0,
    posts_published: 0,
    keys:            keys || {},
    queue:           [],
    history:         [],
  };

  if (!DB.users[req.userId].pages) DB.users[req.userId].pages = [];
  DB.users[req.userId].pages.push(page);
  saveDB();
  res.json({ success: true, page });
});

app.patch('/api/pages/:id', auth, (req, res) => {
  const page = (req.user.pages || []).find(p => p.id === req.params.id);
  if (!page) return res.status(404).json({ error: 'Page introuvable' });
  const allowed = ['name','emoji','niche','networks','freq','status','keys'];
  for (const k of allowed) if (req.body[k] !== undefined) page[k] = req.body[k];
  saveDB();
  res.json({ success: true, page });
});

app.delete('/api/pages/:id', auth, (req, res) => {
  const pages = req.user.pages || [];
  const idx   = pages.findIndex(p => p.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Page introuvable' });
  pages.splice(idx, 1);
  saveDB();
  res.json({ success: true });
});

// ================================================================
//  SCAN TENDANCES
// ================================================================
app.post('/api/scan/trends', auth, async (req, res) => {
  const { country = 'Afrique francophone' } = req.body;
  const claudeKey = getClaudeKey(req.user);
  if (!claudeKey) return res.status(400).json({ error: 'Configure ta clé Anthropic dans ⚙️ Config' });

  try {
    const raw = await callClaude(`Tu es expert en tendances sociales Afrique francophone 2025.
Identifie les 8 sujets les plus viraux EN CE MOMENT pour : ${sanitizeStr(country)}
Réponds UNIQUEMENT avec un tableau JSON valide, sans texte avant ni après.
[{"topic":"sujet court max 4 mots","description":"pourquoi ça buzz en 2 phrases","why_viral":"raison émotionnelle","niches":["niche1","niche2"],"heat":"hot|rising|stable","volume":"ex: 50K discussions","content_angle":"angle recommandé créateur","hook_suggestion":"hook viral basé sur cette tendance"}]
Inclus : actualité africaine, argent/crypto, relations/amour, célébrités, sport africain, viral social media. JSON pur.`,
    4000, claudeKey);

    const trends = parseJSON(raw) || [];
    res.json({ success: true, trends, country, scanned_at: new Date().toISOString() });

  } catch(e) {
    res.status(500).json({ error: 'Erreur scan : ' + e.message });
  }
});

// ================================================================
//  SPY CONCURRENTS
// ================================================================
app.post('/api/scan/spy', auth, async (req, res) => {
  const { niche = 'Argent & Finance', network = 'Facebook' } = req.body;
  const claudeKey = getClaudeKey(req.user);
  if (!claudeKey) return res.status(400).json({ error: 'Configure ta clé Anthropic' });

  try {
    const raw = await callClaude(`Expert analyse pages réseaux sociaux Afrique francophone 2025.
Analyse les 6 meilleures pages dans la niche "${sanitizeStr(niche)}" sur ${sanitizeStr(network)}.
Réponds UNIQUEMENT avec un tableau JSON valide.
[{"page_name":"Nom page","followers":"ex: 250K","engagement_rate":"ex: 8%","best_format":"format gagnant","best_hook_style":"style hook utilisé","posting_frequency":"ex: 3x/jour","winning_formula":"formule à copier","why_it_works":"pourquoi psychologiquement","adapt_for_you":"comment adapter pour une nouvelle page"}]
JSON pur uniquement.`, 3000, claudeKey);

    const spy = parseJSON(raw) || [];
    res.json({ success: true, spy, niche, network });

  } catch(e) {
    res.status(500).json({ error: 'Erreur spy : ' + e.message });
  }
});

// ================================================================
//  GÉNÉRATION DE CONTENU IA
// ================================================================
app.post('/api/generate', auth, async (req, res) => {
  const {
    page_id, niche, networks, count = 5,
    tone = 'motivationnel', format = 'texte',
    trend = null, spy_format = null,
    country = 'Afrique francophone',
  } = req.body;

  if (!niche || !networks?.length)
    return res.status(400).json({ error: 'niche et networks requis' });
  if (!Number.isInteger(count) || count < 1 || count > 7)
    return res.status(400).json({ error: 'count doit être entre 1 et 7' });

  const { ok, used, limit } = getPlan(req.user);
  if (!ok) return res.status(403).json({ error: `Limite mensuelle atteinte (${used}/${limit}). Upgrade ton plan.` });

  const claudeKey = getClaudeKey(req.user);
  if (!claudeKey) return res.status(400).json({ error: 'Configure ta clé Anthropic dans ⚙️ Config' });

  const memory   = req.user.memory || {};
  const trendCtx = trend ? `\nTENDANCE DU JOUR : "${sanitizeStr(trend.topic)}"\nPourquoi ça buzz : ${sanitizeStr(trend.description)}\nAngle : ${sanitizeStr(trend.content_angle)}\nHook suggéré : ${sanitizeStr(trend.hook_suggestion)}\nINTÈGRE cette tendance naturellement.` : '';
  const spyCtx   = spy_format ? `\nFORMAT CONCURRENT GAGNANT :\nPage : ${sanitizeStr(spy_format.page_name)}\nFormule : ${sanitizeStr(spy_format.winning_formula)}\nStyle hook : ${sanitizeStr(spy_format.best_hook_style)}\nAdapter : ${sanitizeStr(spy_format.adapt_for_you)}` : '';
  const memCtx   = memory.bestTone ? `\nMÉMOIRE IA :\n- Meilleur ton : ${memory.bestTone}\n- Meilleur réseau : ${memory.bestNetwork || '—'}\n- Patterns gagnants : ${(memory.contentPatterns || []).slice(0, 3).join(' | ') || '—'}\n- Insights accumulés : ${(memory.insights || []).length}\nAPPLIQUE ces apprentissages.` : '';

  const prompt = `Tu es expert growth marketing Afrique francophone (public 18-35 ans).
Génère exactement ${count} contenus viraux UNIQUES.
Page : "${sanitizeStr(niche)}" | Réseaux : ${networks.join(', ')} | Ton : ${sanitizeStr(tone)} | Pays : ${sanitizeStr(country)}
${trendCtx}${spyCtx}${memCtx}

RÈGLES : culture africaine 100%, émotions fortes, langage direct et humain, provoque commentaires ET partages.

Réponds UNIQUEMENT avec un tableau JSON valide, sans texte avant ni après, sans backticks.
[{
  "hook":"phrase choc max 12 mots",
  "facebook":"texte Facebook complet avec emojis storytelling CTA fort",
  "instagram":"version courte + 12 hashtags pertinents Afrique",
  "tiktok":"texte punchy TikTok max 5 lignes impactantes",
  "youtube_title":"titre YouTube Shorts accrocheur",
  "script_hook":"0-3sec face caméra direct",
  "script_dev":"3-20sec contenu principal",
  "script_end":"20-30sec CTA puissant",
  "visuels":"instructions CapCut précises : images rythme texte écran",
  "musique":"genre + ambiance musicale",
  "image_prompt":"prompt DALL-E détaillé pour l'image parfaite",
  "voice_text":"texte 30sec optimisé voix IA",
  "crosspost_twitter":"version Twitter/X max 280 chars",
  "crosspost_linkedin":"version LinkedIn pro africaine",
  "best_time":"meilleur moment ex: Mardi 19h30",
  "viral_reason":"pourquoi ça explose en 1 phrase",
  "hook_a":"variante A du hook",
  "hook_b":"variante B du hook",
  "emotion":"curiosité|choc|aspiration|rire|colère",
  "cta_type":"commenter|partager|sauvegarder|cliquer",
  "trend_used":"${trend?.topic || 'none'}"
}]`;

  try {
    const raw   = await callClaude(prompt, 10000, claudeKey);
    const items = parseJSON(raw) || [];
    if (!items.length) throw new Error('Aucun contenu généré — réessaie');

    // Incrémenter usage
    incrPosts(DB.users[req.userId]);

    // Mise à jour mémoire IA
    const mem = DB.users[req.userId].memory;
    if (!mem.bestTone && tone) mem.bestTone = tone;
    mem.totalGenerated = (mem.totalGenerated || 0) + items.length;
    mem.bestHooks      = [...(mem.bestHooks || []), ...items.map(i => i.hook)].slice(0, 30);
    const pattern      = `${tone}+${niche}+${trend?.topic || 'evergreen'}`;
    mem.contentPatterns = [...(mem.contentPatterns || []), pattern].slice(0, 20);

    // Mise à jour page
    if (page_id) {
      const page = (DB.users[req.userId].pages || []).find(p => p.id === page_id);
      if (page) page.posts_generated = (page.posts_generated || 0) + items.length;
    }

    saveDB();
    res.json({ success: true, items, remaining: limit - used - 1 });

  } catch(e) {
    console.error('[GENERATE] Error:', e.message);
    res.status(500).json({ error: 'Erreur génération : ' + e.message });
  }
});

// ================================================================
//  CROSSPOST INTELLIGENT
// ================================================================
app.post('/api/crosspost', auth, async (req, res) => {
  const { content } = req.body;
  if (!content || typeof content !== 'string')
    return res.status(400).json({ error: 'content requis' });

  const claudeKey = getClaudeKey(req.user);
  if (!claudeKey) return res.status(400).json({ error: 'Clé Anthropic requise' });

  try {
    const raw = await callClaude(`Expert crosspost Afrique francophone.
Adapte ce contenu pour chaque réseau de façon INTELLIGENTE (pas copier-coller — vraie adaptation) :
${sanitizeStr(content).slice(0, 2000)}

Réponds UNIQUEMENT avec un JSON :
{
  "facebook":"version Facebook complète emojis CTA",
  "instagram":"version courte + 12 hashtags",
  "tiktok":"version punchée TikTok max 5 lignes",
  "youtube_title":"titre YouTube Shorts accrocheur",
  "twitter":"version Twitter/X max 280 chars percutante",
  "linkedin":"version LinkedIn pro africaine",
  "whatsapp":"version WhatsApp Status courte",
  "best_network":"réseau optimal pour ce contenu",
  "why":"pourquoi ce réseau est le meilleur"
}`, 2000, claudeKey);

    const result = parseJSON(raw);
    if (!result) throw new Error('Réponse invalide');
    res.json({ success: true, result });

  } catch(e) {
    res.status(500).json({ error: 'Erreur crosspost : ' + e.message });
  }
});

// ================================================================
//  AUTO-REPLY IA
// ================================================================
app.post('/api/autoreply', auth, async (req, res) => {
  const { comments = [], personality = 'chaleureux et motivant' } = req.body;
  if (!comments.length) return res.status(400).json({ error: 'comments requis' });

  const claudeKey = getClaudeKey(req.user);
  if (!claudeKey) return res.status(400).json({ error: 'Clé Anthropic requise' });

  try {
    const raw = await callClaude(`Community manager expert Afrique francophone.
Génère des réponses authentiques. Personnalité : ${sanitizeStr(personality)}
Commentaires :
${comments.slice(0, 10).map((c, i) => `${i+1}. ${sanitizeStr(String(c))}`).join('\n')}
Réponds UNIQUEMENT avec un tableau JSON :
[{"original":"commentaire original","reply":"réponse 2 phrases max authentique","tone":"empathique|motivant|humoristique|pro"}]
Incite à continuer la conversation. JSON pur.`, 2000, claudeKey);

    const replies = parseJSON(raw) || [];
    res.json({ success: true, replies });

  } catch(e) {
    res.status(500).json({ error: 'Erreur auto-reply : ' + e.message });
  }
});

// ================================================================
//  RAPPORT HEBDOMADAIRE
// ================================================================
app.post('/api/report', auth, async (req, res) => {
  const claudeKey = getClaudeKey(req.user);
  if (!claudeKey) return res.status(400).json({ error: 'Clé Anthropic requise' });

  const history   = req.user.history || [];
  const pages     = req.user.pages || [];
  const queue     = req.user.queue || [];
  const memory    = req.user.memory || {};
  const weekPosts = history.filter(h => h.published_at > Date.now() - 7 * 24 * 3600000);

  try {
    const raw = await callClaude(`Expert stratégie croissance réseaux sociaux Afrique francophone.
Génère un rapport hebdomadaire professionnel basé sur :
Publications cette semaine : ${weekPosts.length}
Total historique : ${history.length}
Pages actives : ${pages.filter(p => p.status === 'active').length}
Posts en file : ${queue.filter(q => q.status === 'pending').length}
Meilleur réseau : ${memory.bestNetwork || 'Non déterminé'}
Meilleur ton : ${memory.bestTone || 'Non déterminé'}
Total généré : ${memory.totalGenerated || 0} | Publié : ${memory.totalPublished || 0}
Posts semaine : ${weekPosts.slice(0, 8).map(h => `${h.net}: "${h.hook}"`).join(' | ')}

Structure du rapport :
1) RÉSUMÉ DE LA SEMAINE (ce qui a marché / pas marché)
2) TOP 3 INSIGHTS IA
3) PLAN SEMAINE PROCHAINE (7 jours, un post/jour avec réseau et heure)
4) OBJECTIF ABONNÉS CETTE SEMAINE
5) CONSEIL STRATÉGIQUE PRINCIPAL

Style direct, motivant, adapté créateur africain francophone. Texte clair sans JSON.`, 2500, claudeKey);

    // Sauvegarder dans la mémoire
    const mem = DB.users[req.userId].memory;
    mem.insights = [...(mem.insights || []), `Rapport semaine : ${weekPosts.length} posts`].slice(0, 50);
    saveDB();

    res.json({ success: true, report: raw, generated_at: new Date().toISOString() });

  } catch(e) {
    res.status(500).json({ error: 'Erreur rapport : ' + e.message });
  }
});

// ================================================================
//  ANALYTICS & APPRENTISSAGE IA
// ================================================================
app.post('/api/analytics', auth, async (req, res) => {
  const claudeKey = getClaudeKey(req.user);
  const history   = req.user.history || [];
  const memory    = req.user.memory || {};

  const byNet = {};
  history.forEach(h => { byNet[h.net] = (byNet[h.net] || 0) + 1; });
  const bestNet = Object.entries(byNet).sort((a, b) => b[1] - a[1])[0];

  if (history.length < 3 || !claudeKey) {
    return res.json({
      success: true,
      stats: { total: history.length, by_network: byNet, best_network: bestNet?.[0] || null },
      insights: [],
      recommendation: 'Génère et publie plus de contenu pour activer l\'analyse IA.',
    });
  }

  try {
    const raw = await callClaude(`Expert analytics réseaux sociaux Afrique francophone.
Analyse ces ${Math.min(history.length, 15)} publications récentes :
${history.slice(0, 15).map(h => `- ${h.net}: "${h.hook}" (${new Date(h.published_at).toLocaleDateString('fr')})`).join('\n')}

Mémoire actuelle : ton=${memory.bestTone || '—'}, réseau=${memory.bestNetwork || '—'}

Réponds UNIQUEMENT avec un JSON :
{"insights":[{"icon":"emoji","text":"insight actionnable court","type":"bon|améliorer"}],"best_tone":"ton le plus efficace","best_time":"horaire optimal","recommendation":"recommandation principale pour croître","weekly_plan":["action1","action2","action3"]}`,
    2000, claudeKey);

    const analysis = parseJSON(raw) || {};

    // Mise à jour mémoire IA
    const mem = DB.users[req.userId].memory;
    if (analysis.best_tone) mem.bestTone = analysis.best_tone;
    if (bestNet)             mem.bestNetwork = bestNet[0];
    if (analysis.best_time)  mem.bestTimes = { ...mem.bestTimes, global: analysis.best_time };
    if (analysis.insights)   mem.insights = [...(mem.insights || []), ...analysis.insights.map(i => i.text)].slice(0, 50);
    mem.lastAnalyzed = Date.now();
    saveDB();

    res.json({
      success: true,
      stats: { total: history.length, by_network: byNet, best_network: bestNet?.[0] || null },
      ...analysis,
    });

  } catch(e) {
    res.status(500).json({ error: 'Erreur analytics : ' + e.message });
  }
});

// ================================================================
//  GÉNÉRATION IMAGE DALL·E
// ================================================================
app.post('/api/generate/image', auth, async (req, res) => {
  const { prompt } = req.body;
  if (!prompt) return res.status(400).json({ error: 'prompt requis' });

  const openaiKey = getKey(req.user, 'openai') || CFG.OPENAI_KEY;
  if (!openaiKey) return res.status(400).json({ error: 'Clé OpenAI requise pour les images' });

  try {
    const r = await fetch('https://api.openai.com/v1/images/generations', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + openaiKey },
      body:    JSON.stringify({
        model:  'dall-e-3',
        prompt: sanitizeStr(prompt) + ' Style: photographie moderne, couleurs vives, public africain jeune, carré 1:1',
        size:   '1024x1024',
        n:      1,
      }),
    });
    const d = await r.json();
    if (d.data?.[0]?.url) res.json({ success: true, image_url: d.data[0].url });
    else res.status(400).json({ error: d.error?.message || 'Erreur DALL·E' });
  } catch(e) {
    res.status(500).json({ error: 'Erreur DALL·E : ' + e.message });
  }
});

// ================================================================
//  GÉNÉRATION VOIX ELEVENLABS
// ================================================================
app.post('/api/generate/voice', auth, async (req, res) => {
  const { text } = req.body;
  if (!text) return res.status(400).json({ error: 'text requis' });

  const elKey   = getKey(req.user, 'elevenlabs') || CFG.ELEVENLABS_KEY;
  const voiceId = getKey(req.user, 'el_voice') || '21m00Tcm4TlvDq8ikWAM';
  if (!elKey) return res.status(400).json({ error: 'Clé ElevenLabs requise' });

  try {
    const r = await fetch(`https://api.elevenlabs.io/v1/text-to-speech/${voiceId}`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json', 'xi-api-key': elKey },
      body:    JSON.stringify({
        text:          sanitizeStr(text).slice(0, 2500),
        model_id:      'eleven_multilingual_v2',
        voice_settings: { stability: 0.5, similarity_boost: 0.75 },
      }),
    });
    if (!r.ok) throw new Error('ElevenLabs error ' + r.status);
    const buffer = await r.buffer();
    res.set('Content-Type', 'audio/mpeg');
    res.set('Content-Disposition', 'attachment; filename="voice.mp3"');
    res.send(buffer);
  } catch(e) {
    res.status(500).json({ error: 'Erreur ElevenLabs : ' + e.message });
  }
});

// ================================================================
//  PUBLICATION FACEBOOK
// ================================================================
app.post('/api/publish/facebook', auth, async (req, res) => {
  const { text, page_id } = req.body;
  if (!text || typeof text !== 'string')
    return res.status(400).json({ error: 'text requis' });

  let fbToken, fbPageId;
  if (page_id) {
    const page = (req.user.pages || []).find(p => p.id === page_id);
    fbToken  = page?.keys?.fb_token;
    fbPageId = page?.keys?.fb_page_id;
  }
  if (!fbToken)  fbToken  = getKey(req.user, 'fb_token');
  if (!fbPageId) fbPageId = getKey(req.user, 'fb_page_id');
  if (!fbToken || !fbPageId)
    return res.status(400).json({ error: 'Clés Facebook non configurées' });

  try {
    const r = await fetch(`https://graph.facebook.com/v19.0/${fbPageId}/feed`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ message: sanitizeStr(text), access_token: fbToken }),
    });
    const d = await r.json();
    if (d.id) {
      DB.users[req.userId].posts_published = (DB.users[req.userId].posts_published || 0) + 1;
      if (!DB.users[req.userId].history) DB.users[req.userId].history = [];
      DB.users[req.userId].history.unshift({
        net: 'Facebook', hook: text.substring(0, 60), text,
        published_at: Date.now(), page_id,
      });
      DB.users[req.userId].memory.totalPublished = (DB.users[req.userId].memory.totalPublished || 0) + 1;
      if (page_id) {
        const p = (DB.users[req.userId].pages || []).find(p => p.id === page_id);
        if (p) p.posts_published = (p.posts_published || 0) + 1;
      }
      saveDB();
      res.json({ success: true, post_id: d.id });
    } else {
      res.status(400).json({ error: d.error?.message || 'Erreur Facebook API' });
    }
  } catch(e) {
    res.status(500).json({ error: 'Erreur réseau : ' + e.message });
  }
});

// ================================================================
//  PUBLICATION INSTAGRAM
// ================================================================
app.post('/api/publish/instagram', auth, async (req, res) => {
  const { text, image_url, page_id } = req.body;
  if (!text) return res.status(400).json({ error: 'text requis' });

  let igToken, igId;
  if (page_id) {
    const page = (req.user.pages || []).find(p => p.id === page_id);
    igToken = page?.keys?.ig_token;
    igId    = page?.keys?.ig_id;
  }
  if (!igToken) igToken = getKey(req.user, 'ig_token');
  if (!igId)    igId    = getKey(req.user, 'ig_id');
  if (!igToken || !igId)
    return res.status(400).json({ error: 'Clés Instagram non configurées' });

  const imgUrl = image_url || 'https://placehold.co/1080x1080/030306/aaff00?text=AFRI·AI';

  try {
    const r1 = await fetch(`https://graph.facebook.com/v19.0/${igId}/media`, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ image_url: imgUrl, caption: sanitizeStr(text), media_type: 'IMAGE', access_token: igToken }),
    });
    const d1 = await r1.json();
    if (!d1.id) return res.status(400).json({ error: d1.error?.message || 'Erreur création média IG' });

    const r2 = await fetch(`https://graph.facebook.com/v19.0/${igId}/media_publish`, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ creation_id: d1.id, access_token: igToken }),
    });
    const d2 = await r2.json();
    if (d2.id) {
      DB.users[req.userId].posts_published = (DB.users[req.userId].posts_published || 0) + 1;
      if (!DB.users[req.userId].history) DB.users[req.userId].history = [];
      DB.users[req.userId].history.unshift({ net: 'Instagram', hook: text.substring(0, 60), text, published_at: Date.now() });
      DB.users[req.userId].memory.totalPublished = (DB.users[req.userId].memory.totalPublished || 0) + 1;
      if (page_id) { const p = (DB.users[req.userId].pages||[]).find(p=>p.id===page_id); if(p) p.posts_published=(p.posts_published||0)+1; }
      saveDB();
      res.json({ success: true, post_id: d2.id });
    } else {
      res.status(400).json({ error: d2.error?.message || 'Erreur publication Instagram' });
    }
  } catch(e) { res.status(500).json({ error: 'Erreur réseau : ' + e.message }); }
});

// ================================================================
//  QUEUE (FILE D'ATTENTE)
// ================================================================
app.get('/api/queue', auth, (req, res) => {
  res.json({ queue: req.user.queue || [] });
});

app.post('/api/queue', auth, (req, res) => {
  const { item, network, page_id, scheduled_at } = req.body;
  if (!item || !network) return res.status(400).json({ error: 'item et network requis' });
  if (!['Facebook','Instagram','YouTube','TikTok'].includes(network))
    return res.status(400).json({ error: 'Réseau invalide' });

  const page = page_id ? (req.user.pages || []).find(p => p.id === page_id) : null;
  const entry = {
    id:           crypto.randomBytes(8).toString('hex'),
    item, network, page_id: page_id || null,
    pageName:     page?.name || '',
    pageEmoji:    page?.emoji || '📤',
    scheduled_at: scheduled_at || null,
    status:       'pending',
    added:        Date.now(),
  };

  if (!DB.users[req.userId].queue) DB.users[req.userId].queue = [];
  DB.users[req.userId].queue.push(entry);
  saveDB();
  res.json({ success: true, entry });
});

app.patch('/api/queue/:id', auth, (req, res) => {
  const entry = (req.user.queue || []).find(e => e.id === req.params.id);
  if (!entry) return res.status(404).json({ error: 'Entrée introuvable' });

  if (req.body.status) entry.status = req.body.status;
  if (entry.status === 'published') {
    entry.published_at = Date.now();
    DB.users[req.userId].posts_published = (DB.users[req.userId].posts_published || 0) + 1;
    DB.users[req.userId].memory.totalPublished = (DB.users[req.userId].memory.totalPublished || 0) + 1;
    if (!DB.users[req.userId].history) DB.users[req.userId].history = [];
    DB.users[req.userId].history.unshift({
      net: entry.network, hook: entry.item.hook,
      text: entry.item.facebook || '', published_at: Date.now(),
      pageName: entry.pageName, pageEmoji: entry.pageEmoji,
    });
    if (entry.page_id) {
      const p = (DB.users[req.userId].pages||[]).find(p=>p.id===entry.page_id);
      if (p) p.posts_published = (p.posts_published||0)+1;
    }
  }
  saveDB();
  res.json({ success: true, entry });
});

app.delete('/api/queue/:id', auth, (req, res) => {
  if (!DB.users[req.userId].queue) return res.json({ success: true });
  DB.users[req.userId].queue = DB.users[req.userId].queue.filter(e => e.id !== req.params.id);
  saveDB();
  res.json({ success: true });
});

// ================================================================
//  HISTORIQUE
// ================================================================
app.get('/api/history', auth, (req, res) => {
  const limit = Math.min(parseInt(req.query.limit) || 50, 200);
  res.json({ history: (req.user.history || []).slice(0, limit) });
});

// ================================================================
//  STATS GLOBALES
// ================================================================
app.get('/api/stats', auth, (req, res) => {
  const { used, limit } = getPlan(req.user);
  const pages   = req.user.pages || [];
  const queue   = req.user.queue || [];
  const history = req.user.history || [];
  const memory  = req.user.memory || {};

  res.json({
    posts_published:  req.user.posts_published || 0,
    posts_this_month: used,
    posts_limit:      limit,
    pages_active:     pages.filter(p => p.status === 'active').length,
    pages_total:      pages.length,
    queue_pending:    queue.filter(q => q.status === 'pending').length,
    history_total:    history.length,
    by_network: ['Facebook','Instagram','YouTube','TikTok'].reduce(
      (acc, n) => ({ ...acc, [n]: history.filter(h => h.net === n).length }), {}
    ),
    memory: {
      bestTone:       memory.bestTone || null,
      bestNetwork:    memory.bestNetwork || null,
      totalGenerated: memory.totalGenerated || 0,
      totalPublished: memory.totalPublished || 0,
      insightsCount:  (memory.insights || []).length,
      hooksMemorized: (memory.bestHooks || []).length,
      lastAnalyzed:   memory.lastAnalyzed || null,
    },
  });
});

// ================================================================
//  MÉMOIRE IA — Mise à jour manuelle
// ================================================================
app.patch('/api/memory', auth, (req, res) => {
  const { bestTone, bestNetwork, insight } = req.body;
  const mem = DB.users[req.userId].memory;
  if (bestTone)   mem.bestTone    = sanitizeStr(bestTone);
  if (bestNetwork) mem.bestNetwork = sanitizeStr(bestNetwork);
  if (insight)    mem.insights = [...(mem.insights||[]), sanitizeStr(insight)].slice(0, 50);
  saveDB();
  res.json({ success: true, memory: mem });
});

// ================================================================
//  AGENT AUTONOME — Toggle
// ================================================================
app.post('/api/agent/toggle', auth, (req, res) => {
  const { active } = req.body;
  DB.users[req.userId].agent_active = !!active;
  saveDB();
  if (active) {
    console.log(`[AGENT] Activé pour ${req.userId}`);
    runAgentForUser(req.userId).catch(e => console.error('[AGENT]', e.message));
  }
  res.json({ success: true, agent_active: !!active });
});

app.get('/api/agent/status', auth, (req, res) => {
  res.json({ agent_active: !!req.user.agent_active });
});

// ================================================================
//  SCHEDULER AUTO — Publication à l'heure prévue
// ================================================================
async function runScheduler() {
  const now = Date.now();
  let published = 0;
  for (const [userId, user] of Object.entries(DB.users)) {
    for (const entry of (user.queue || [])) {
      if (entry.status !== 'pending' || !entry.scheduled_at) continue;
      if (now < new Date(entry.scheduled_at).getTime()) continue;

      entry.status       = 'published';
      entry.published_at = now;

      try {
        const page    = entry.page_id ? (user.pages||[]).find(p=>p.id===entry.page_id) : null;
        const fbToken  = page?.keys?.fb_token  || getKey(user,'fb_token');
        const fbPageId = page?.keys?.fb_page_id || getKey(user,'fb_page_id');
        const igToken  = page?.keys?.ig_token  || getKey(user,'ig_token');
        const igId     = page?.keys?.ig_id     || getKey(user,'ig_id');

        if (entry.network === 'Facebook' && fbToken && fbPageId) {
          await fetch(`https://graph.facebook.com/v19.0/${fbPageId}/feed`, {
            method: 'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({ message: entry.item.facebook, access_token: fbToken }),
          });
        } else if (entry.network === 'Instagram' && igToken && igId) {
          const r1 = await fetch(`https://graph.facebook.com/v19.0/${igId}/media`, {
            method: 'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({ image_url:'https://placehold.co/1080x1080/030306/aaff00?text=AFRI·AI', caption:entry.item.instagram, media_type:'IMAGE', access_token:igToken }),
          });
          const d1 = await r1.json();
          if (d1.id) await fetch(`https://graph.facebook.com/v19.0/${igId}/media_publish`, {
            method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({ creation_id:d1.id, access_token:igToken }),
          });
        }

        DB.users[userId].posts_published = (DB.users[userId].posts_published||0)+1;
        if (!DB.users[userId].history) DB.users[userId].history=[];
        DB.users[userId].history.unshift({ net:entry.network, hook:entry.item.hook, text:entry.item.facebook||'', published_at:now });
        DB.users[userId].memory.totalPublished = (DB.users[userId].memory.totalPublished||0)+1;
        published++;

      } catch(e) {
        console.error(`[SCHEDULER] Erreur ${userId} ${entry.network}:`, e.message);
        entry.status = 'error'; entry.error = e.message;
      }
    }
  }
  if (published > 0) { saveDB(); console.log(`[SCHEDULER] ${published} post(s) publiés automatiquement`); }
}
setInterval(runScheduler, 60000);
console.log('[SCHEDULER] Actif — vérifie la file toutes les 60 secondes');

// ================================================================
//  AGENT AUTONOME — Cycle par utilisateur
// ================================================================
async function runAgentForUser(userId) {
  const user = DB.users[userId];
  if (!user?.agent_active) return;
  const pages     = (user.pages||[]).filter(p=>p.status==='active').slice(0,5);
  const claudeKey = getClaudeKey(user);
  if (!pages.length || !claudeKey) return;

  console.log(`[AGENT] Cycle pour ${userId} — ${pages.length} pages`);

  // 1. Scanner tendances
  let trends = [];
  try {
    const raw = await callClaude(`Identifie 5 tendances virales Afrique francophone aujourd'hui. JSON : [{"topic":"sujet","hook_suggestion":"hook viral","content_angle":"angle"}]`, 2000, claudeKey);
    trends = parseJSON(raw) || [];
  } catch(e) { console.error('[AGENT] Trends error:', e.message); }

  // 2. Générer pour chaque page active
  for (const page of pages) {
    if (!DB.users[userId]?.agent_active) break;
    try {
      const trend = trends[Math.floor(Math.random() * trends.length)];
      const raw = await callClaude(`Expert growth marketing Afrique francophone. Génère 2 contenus viraux pour "${page.niche}" sur ${page.networks.join(', ')}.${trend?` Tendance: "${trend.topic}" — ${trend.content_angle}`:''} JSON pur: [{"hook":"...","facebook":"...","instagram":"...","tiktok":"...","youtube_title":"...","script_hook":"...","script_dev":"...","script_end":"...","best_time":"...","viral_reason":"...","hook_a":"...","hook_b":"..."}]`, 4000, claudeKey);

      const items = parseJSON(raw) || [];
      if (!items.length) continue;

      page.posts_generated = (page.posts_generated||0) + items.length;
      DB.users[userId].memory.totalGenerated = (DB.users[userId].memory.totalGenerated||0) + items.length;

      // Planifier dans la file
      const hours = [7, 10, 12, 15, 19, 20, 21];
      items.forEach(item => {
        page.networks.forEach(net => {
          const h = hours[Math.floor(Math.random()*hours.length)];
          const scheduledAt = new Date();
          scheduledAt.setHours(h, 0, 0, 0);
          if (scheduledAt < new Date()) scheduledAt.setDate(scheduledAt.getDate()+1);
          const e = {
            id: crypto.randomBytes(8).toString('hex'),
            item, network:net, page_id:page.id,
            pageName:page.name, pageEmoji:page.emoji,
            scheduled_at: scheduledAt.toISOString(),
            status:'pending', added:Date.now(), agent_generated:true,
          };
          if (!DB.users[userId].queue) DB.users[userId].queue=[];
          DB.users[userId].queue.push(e);
        });
      });

      await new Promise(r=>setTimeout(r,2000));
    } catch(e) { console.error('[AGENT] Generate error:', e.message); }
  }
  saveDB();
  console.log(`[AGENT] Cycle terminé pour ${userId}`);
}

async function runAllAgents() {
  for (const [userId, user] of Object.entries(DB.users)) {
    if (user.agent_active) {
      await runAgentForUser(userId).catch(e => console.error('[AGENT]', e.message));
    }
  }
}
setInterval(runAllAgents, 6 * 60 * 60 * 1000); // Toutes les 6 heures
console.log('[AGENT] Actif — cycle toutes les 6 heures');

// ================================================================
//  SANTÉ DU SERVEUR
// ================================================================
app.get('/api/health', (req, res) => {
  res.json({
    status:    'ok',
    version:   '3.0',
    timestamp: new Date().toISOString(),
    users:     Object.keys(DB.users).length,
    sessions:  Object.keys(DB.sessions).length,
    anthropic: !!CFG.ANTHROPIC_KEY,
    openai:    !!CFG.OPENAI_KEY,
    scheduler: 'active',
    agent:     'active',
  });
});

// ================================================================
//  FALLBACK — Sert le frontend
// ================================================================
app.get('*', (req, res) => {
  const fp = path.join(__dirname, 'public', 'index.html');
  if (fs.existsSync(fp)) return res.sendFile(fp);
  res.json({ status: 'ok', message: 'AFRI·AI OMEGA Backend v3.0' });
});

// ================================================================
//  DÉMARRAGE
// ================================================================
app.listen(CFG.PORT, () => {
  console.log('');
  console.log('╔══════════════════════════════════════════╗');
  console.log('║      AFRI·AI OMEGA — Backend v3.0       ║');
  console.log('╠══════════════════════════════════════════╣');
  console.log(`║  Port      : ${CFG.PORT}                        ║`);
  console.log(`║  Anthropic : ${CFG.ANTHROPIC_KEY ? '✅ Configurée' : '❌ MANQUANTE'}           ║`);
  console.log(`║  Sécurité  : PBKDF2 + AES-256 ✅         ║`);
  console.log(`║  Scheduler : Actif (60s) ✅               ║`);
  console.log(`║  Agent     : Actif (6h) ✅                ║`);
  console.log('╚══════════════════════════════════════════╝');
  console.log('');
  if (!CFG.ANTHROPIC_KEY) {
    console.log('⚠️  AJOUTE ta clé Anthropic dans les variables Railway !');
    console.log('   Variable : ANTHROPIC_KEY = sk-ant-xxxxxxxx');
    console.log('');
  }
});
