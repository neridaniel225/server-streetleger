// ════════════════════════════════════════════════════
// STREET LÉGER — SERVEUR ADMIN (fichier unique)
// Garde la clé secrète Supabase côté serveur, jamais exposée
// au navigateur. L'admin appelle ce serveur, pas Supabase
// directement.
// ════════════════════════════════════════════════════

import dotenv from 'dotenv';
dotenv.config();

import express from 'express';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import helmet from 'helmet';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { createClient } from '@supabase/supabase-js';

const app = express();
const PORT = process.env.PORT || 3000;
const sb = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY);

// ════════════════════════════════════════════════════
// SÉCURITÉ DE BASE
// ════════════════════════════════════════════════════
app.use(helmet()); // cache "X-Powered-By: Express", ajoute des en-têtes de sécurité standards
app.use(express.json({ limit: '15mb' })); // 15mb pour les images en base64 uploadées
app.use(cookieParser());
app.use(cors({
  origin: process.env.ALLOWED_ORIGIN || true,
  credentials: true, // nécessaire pour que le cookie de session soit envoyé/reçu
}));

// ════════════════════════════════════════════════════
// AUTHENTIFICATION
// ════════════════════════════════════════════════════
const COOKIE_NAME = 'sl_session';
const COOKIE_OPTS = {
  httpOnly: true, // jamais accessible depuis le JS du navigateur (protège contre le vol par script)
  secure: process.env.NODE_ENV === 'production', // HTTPS obligatoire en production (Render), désactivé en local pour pouvoir tester
  sameSite: 'strict', // protège contre les attaques CSRF
  maxAge: 1000 * 60 * 60 * 12, // 12 heures
};

// Limite anti brute-force simple : trop de tentatives échouées récentes bloque temporairement
const failedAttempts = new Map(); // ip -> { count, lastTry }
const MAX_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000; // 15 minutes

function isLockedOut(ip) {
  const entry = failedAttempts.get(ip);
  if (!entry) return false;
  if (entry.count < MAX_ATTEMPTS) return false;
  const elapsed = Date.now() - entry.lastTry;
  if (elapsed > LOCKOUT_MS) {
    failedAttempts.delete(ip);
    return false;
  }
  return true;
}

function recordFailedAttempt(ip) {
  const entry = failedAttempts.get(ip) || { count: 0, lastTry: 0 };
  entry.count += 1;
  entry.lastTry = Date.now();
  failedAttempts.set(ip, entry);
}

function clearFailedAttempts(ip) {
  failedAttempts.delete(ip);
}

// Récupère le hash du mot de passe actuel — priorité à Supabase (modifiable depuis l'admin),
// repli sur la variable d'environnement si jamais changé depuis l'interface.
async function getCurrentPasswordHash() {
  try {
    const { data, error } = await sb
      .from('site_settings')
      .select('admin_pass_hash')
      .eq('id', 'main')
      .single();
    if (!error && data?.admin_pass_hash) return data.admin_pass_hash;
  } catch (e) {
    console.warn('Impossible de lire le mot de passe depuis Supabase, utilisation du repli env:', e.message);
  }
  // Repli : hash de la variable d'environnement ADMIN_PASSWORD, calculé à la volée
  return bcrypt.hashSync(process.env.ADMIN_PASSWORD || 'changeme', 10);
}

function requireAuth(req, res, next) {
  const token = req.cookies?.[COOKIE_NAME];
  if (!token) {
    return res.status(401).json({ error: 'Non connecté' });
  }
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.user = payload; // { username, iat, exp }
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Session invalide ou expirée' });
  }
}

// ───────── Routes d'authentification ─────────
app.post('/api/auth/login', async (req, res) => {
  const ip = req.ip;
  if (isLockedOut(ip)) {
    return res.status(429).json({ error: 'Trop de tentatives. Réessaie dans 15 minutes.' });
  }

  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: "Nom d'utilisateur et mot de passe requis" });
  }
  if (username !== (process.env.ADMIN_USERNAME || 'admin')) {
    recordFailedAttempt(ip);
    return res.status(401).json({ error: 'Identifiants incorrects' });
  }

  const currentHash = await getCurrentPasswordHash();
  const valid = bcrypt.compareSync(password, currentHash);
  if (!valid) {
    recordFailedAttempt(ip);
    return res.status(401).json({ error: 'Identifiants incorrects' });
  }

  clearFailedAttempts(ip);
  const token = jwt.sign({ username }, process.env.JWT_SECRET, { expiresIn: '12h' });
  res.cookie(COOKIE_NAME, token, COOKIE_OPTS);
  res.json({ ok: true, username });
});

app.post('/api/auth/logout', (req, res) => {
  res.clearCookie(COOKIE_NAME, { httpOnly: true, secure: COOKIE_OPTS.secure, sameSite: 'strict' });
  res.json({ ok: true });
});

app.get('/api/auth/me', (req, res) => {
  const token = req.cookies?.[COOKIE_NAME];
  if (!token) return res.status(401).json({ authenticated: false });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    res.json({ authenticated: true, username: payload.username });
  } catch {
    res.status(401).json({ authenticated: false });
  }
});

// Changer le mot de passe — nécessite d'être déjà connecté
app.post('/api/auth/change-password', async (req, res) => {
  const token = req.cookies?.[COOKIE_NAME];
  if (!token) return res.status(401).json({ error: 'Non connecté' });
  try {
    jwt.verify(token, process.env.JWT_SECRET);
  } catch {
    return res.status(401).json({ error: 'Session invalide' });
  }

  const { currentPassword, newPassword } = req.body || {};
  if (!currentPassword || !newPassword) {
    return res.status(400).json({ error: 'Mot de passe actuel et nouveau requis' });
  }
  if (newPassword.length < 6) {
    return res.status(400).json({ error: 'Le nouveau mot de passe doit faire au moins 6 caractères' });
  }

  const currentHash = await getCurrentPasswordHash();
  const valid = bcrypt.compareSync(currentPassword, currentHash);
  if (!valid) {
    return res.status(401).json({ error: 'Mot de passe actuel incorrect' });
  }

  const newHash = bcrypt.hashSync(newPassword, 10);
  const { error } = await sb
    .from('site_settings')
    .update({ admin_pass_hash: newHash })
    .eq('id', 'main');

  if (error) {
    console.error('Erreur sauvegarde nouveau mot de passe:', error);
    return res.status(500).json({ error: 'Erreur lors de la sauvegarde' });
  }

  res.json({ ok: true });
});

// ════════════════════════════════════════════════════
// VÉRIFICATION DE SANTÉ (pour Render et pour toi)
// ════════════════════════════════════════════════════
app.get('/api/health', (req, res) => {
  res.json({ ok: true, time: new Date().toISOString() });
});

// ════════════════════════════════════════════════════
// DONNÉES — proxy sécurisé vers Supabase (clé secrète jamais exposée)
// ════════════════════════════════════════════════════

// Tables que l'admin a le droit de lire/modifier via ce serveur.
// Toute table absente de cette liste est inaccessible, même avec une session valide —
// ça évite qu'une faille d'un autre endroit du code permette de toucher n'importe quoi.
const ALLOWED_TABLES = new Set([
  'categories', 'fournisseurs', 'products', 'orders', 'members',
  'creators', 'promos', 'transactions', 'slides', 'site_texts',
  'site_settings', 'nav_links', 'supplier_payouts',
]);

function checkTable(req, res, next) {
  const { table } = req.params;
  if (!ALLOWED_TABLES.has(table)) {
    return res.status(403).json({ error: `Table non autorisée : ${table}` });
  }
  next();
}

// GET /api/data/:table — liste tout (avec filtres optionnels en query string)
app.get('/api/data/:table', requireAuth, checkTable, async (req, res) => {
  const { table } = req.params;
  let query = sb.from(table).select('*');

  // Filtres simples optionnels : ?eq_id=123 filtre où id=123
  Object.entries(req.query).forEach(([key, value]) => {
    if (key.startsWith('eq_')) {
      query = query.eq(key.replace('eq_', ''), value);
    }
  });

  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json({ data });
});

// POST /api/data/:table — insère une nouvelle ligne
app.post('/api/data/:table', requireAuth, checkTable, async (req, res) => {
  const { table } = req.params;
  const { data, error } = await sb.from(table).insert(req.body).select();
  if (error) return res.status(500).json({ error: error.message });
  res.json({ data: data?.[0] || null });
});

// PUT /api/data/:table/:id — met à jour une ligne existante par son id
app.put('/api/data/:table/:id', requireAuth, checkTable, async (req, res) => {
  const { table, id } = req.params;
  const { data, error } = await sb.from(table).update(req.body).eq('id', id).select();
  if (error) return res.status(500).json({ error: error.message });
  res.json({ data: data?.[0] || null });
});

// DELETE /api/data/:table/:id — supprime une ligne par son id
app.delete('/api/data/:table/:id', requireAuth, checkTable, async (req, res) => {
  const { table, id } = req.params;
  const { error } = await sb.from(table).delete().eq('id', id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ ok: true });
});

// ════════════════════════════════════════════════════
// DÉMARRAGE
// ════════════════════════════════════════════════════
app.listen(PORT, () => {
  console.log(`✓ Serveur Street Léger démarré sur le port ${PORT}`);
});
