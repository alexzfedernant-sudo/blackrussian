require('dotenv').config();
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');

const { getDb, initDb } = require('./db');
const { sendPrizeClaimEmail, sendEmailVerificationCode } = require('./mailer');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || 'change_me';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '7d';
const CLIENT_BASE_URL = process.env.CLIENT_BASE_URL || `http://localhost:${PORT}`;
const ADMIN_EMAILS = new Set(
  String(process.env.ADMIN_EMAILS || process.env.ADMIN_EMAIL || 'alexzfedernant@gmail.com,alexafedernant@gmail.com')
    .split(',')
    .map((x) => normalizeEmail(x))
    .filter(Boolean)
);
const NICKNAME_REGEX = /^[A-Za-z0-9]+_[A-Za-z0-9]+$/;

const servers = [
  '#1 RED','#2 GREEN','#3 BLUE','#4 YELLOW','#5 ORANGE','#6 PURPLE','#7 LIME','#8 PINK','#9 CHERRY','#10 BLACK',
  '#11 INDIGO','#12 WHITE','#13 MAGENTA','#14 CRIMSON','#15 GOLD','#16 AZURE','#17 PLATINUM','#18 AQUA','#19 GRAY','#20 ICE',
  '#21 CHILLI','#22 CHOCO','#23 MOSCOW','#24 SPB','#25 UFA','#26 SOCHI','#27 KAZAN','#28 SAMARA','#29 ROSTOV','#30 ANAPA',
  '#31 EKB','#32 KRASNODAR','#33 ARZAMAS','#34 NOVOSIB','#35 GROZNY','#36 SARATOV','#37 OMSK','#38 IRKUTSK','#39 VOLGOGRAD','#40 VORONEZH',
  '#41 BELGOROD','#42 MAKHACHKALA','#43 VLADIKAVKAZ','#44 VLADIVOSTOK','#45 KALININGRAD','#46 CHELYABINSK','#47 KRASNOYARSK','#48 CHEBOKSARY','#49 KHABAROVSK','#50 PERM',
  '#51 TULA','#52 RYAZAN','#53 MURMANSK','#54 PENZA','#55 KURSK','#56 ARKHANGELSK','#57 ORENBURG','#58 KIROV','#59 KEMEROVO','#60 TYUMEN',
  '#61 TOLYATTI','#62 IVANOVO','#63 STAVROPOL','#64 SMOLENSK','#65 PSKOV','#66 BRYANSK','#67 OREL','#68 YAROSLAVL','#69 BARNAUL','#70 LIPETSK',
  '#71 ULYANOVSK','#72 YAKUTSK','#73 TAMBOV','#74 BRATSK','#75 ASTRAKHAN','#76 CHITA','#77 KOSTROMA','#78 VLADIMIR','#79 KALUGA','#80 NOVGOROD',
  '#81 TAGANROG','#82 VOLOGDA','#83 TVER','#84 TOMSK','#85 IZHEVSK','#86 SURGUT','#87 PODOLSK','#88 MAGADAN','#89 CHEREPOVETS','#90 NORILSK'
];

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

app.use('/api/auth', rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 80,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Слишком много попыток. Попробуйте позже.' }
}));

const spinLimiter = rateLimit({
  windowMs: 10 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Анти-спам: подождите немного перед следующим действием.' }
});

function sanitizeText(input, maxLen = 64) {
  if (typeof input !== 'string') return '';
  return input.trim().replace(/[<>"'`]/g, '').slice(0, maxLen);
}

function normalizeEmail(value) {
  return sanitizeText(value || '', 120).toLowerCase();
}

function generateVerifyCode() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

function verifyExpiresAt(minutes = 15) {
  return new Date(Date.now() + minutes * 60 * 1000).toISOString();
}

function isFutureIso(value) {
  if (!value) return false;
  const ts = new Date(value).getTime();
  return Number.isFinite(ts) && ts > Date.now();
}

async function ensureVerificationCodeForUser(db, userId) {
  const user = await db.get(
    'SELECT email_verify_code, email_verify_expires FROM users WHERE id = ?',
    [userId]
  );
  if (user && user.email_verify_code && isFutureIso(user.email_verify_expires)) {
    return user.email_verify_code;
  }
  const code = generateVerifyCode();
  const expires = verifyExpiresAt(15);
  await db.run(
    'UPDATE users SET email_verify_code = ?, email_verify_expires = ? WHERE id = ?',
    [code, expires, userId]
  );
  return code;
}

function isAdminEmail(email) {
  return ADMIN_EMAILS.has(normalizeEmail(email));
}

function hashIp(ip) {
  return crypto.createHash('sha256').update(String(ip || '0')).digest('hex').slice(0, 24);
}

function ensureGuestToken(req, res, next) {
  let token = req.cookies && req.cookies.guest_token;
  if (!token || typeof token !== 'string' || token.length < 16) {
    token = crypto.randomBytes(16).toString('hex');
    res.cookie('guest_token', token, {
      httpOnly: true,
      secure: false,
      sameSite: 'strict',
      maxAge: 365 * 24 * 60 * 60 * 1000
    });
  }
  req.guestToken = token;
  req.ipHash = hashIp(req.ip);
  next();
}

app.use(ensureGuestToken);

function tokenFromRequest(req) {
  if (req.cookies && req.cookies.token) return req.cookies.token;
  if (req.query && req.query.token) return req.query.token;
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7);
  return null;
}

function generateToken(user) {
  return jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
}

async function fetchUserById(id) {
  const db = await getDb();
  const user = await db.get(
    'SELECT id,email,nickname,server,realname,is_admin,banned,linked,email_verified FROM users WHERE id = ?',
    [id]
  );
  await db.close();
  return user;
}

async function authOptional(req, _res, next) {
  const token = tokenFromRequest(req);
  if (!token) {
    req.user = null;
    return next();
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = await fetchUserById(payload.id);
  } catch (_e) {
    req.user = null;
  }
  next();
}

async function authRequired(req, res, next) {
  await authOptional(req, res, () => {});
  if (!req.user) return res.status(401).json({ message: 'Требуется вход в аккаунт' });
  if (!req.user.email_verified) return res.status(403).json({ message: 'Подтвердите Email для доступа' });
  return next();
}

function adminRequired(req, res, next) {
  const email = normalizeEmail(req.user && req.user.email);
  if (!req.user || !req.user.is_admin || !isAdminEmail(email)) {
    return res.status(403).json({ message: 'Доступ только для администратора' });
  }
  return next();
}

function prizeTitle(prizeId) {
  return `Приз #${prizeId}`;
}

function rarityRu(rarity) {
  if (rarity === 'legendary') return 'легендарный';
  if (rarity === 'epic') return 'эпический';
  if (rarity === 'rare') return 'редкий';
  return 'обычный';
}

function attemptsLabel(remaining) {
  const n = Number(remaining);
  if (n % 10 === 1 && n % 100 !== 11) return 'попытка';
  if ([2, 3, 4].includes(n % 10) && ![12, 13, 14].includes(n % 100)) return 'попытки';
  return 'попыток';
}

function prizePublic(prize) {
  return {
    id: prize.id,
    title: prizeTitle(prize.id),
    rarity: prize.rarity,
    rarityRu: rarityRu(prize.rarity),
    imageUrl: `/api/prize-image/${prize.id}`
  };
}

function pickWeightedPrize(prizes) {
  const total = prizes.reduce((sum, p) => sum + Number(p.weight || 1), 0);
  let roll = Math.random() * total;
  for (const prize of prizes) {
    roll -= Number(prize.weight || 1);
    if (roll <= 0) return prize;
  }
  return prizes[prizes.length - 1];
}

async function userSpinCountLast24h(db, userId) {
  const row = await db.get(
    `SELECT COUNT(*) AS count FROM spins
     WHERE user_id = ? AND datetime(created_at) >= datetime('now', '-24 hours')`,
    [userId]
  );
  return row ? row.count : 0;
}

async function guestSpinCountLast24h(db, guestToken, ipHash) {
  const row = await db.get(
    `SELECT COUNT(*) AS count FROM guest_spins
     WHERE (guest_token = ? OR ip_hash = ?) AND datetime(created_at) >= datetime('now', '-24 hours')`,
    [guestToken, ipHash]
  );
  return row ? row.count : 0;
}

async function applyGuestPrizeToUser(db, user, guestSpinResultId, guestToken, ipHash) {
  const guestResult = await db.get(
    `SELECT gsr.id, gsr.claimed, gsr.prize_id, p.name
     FROM guest_spin_results gsr
     JOIN prizes p ON p.id = gsr.prize_id
     WHERE gsr.id = ? AND (gsr.guest_token = ? OR gsr.ip_hash = ?)
     LIMIT 1`,
    [guestSpinResultId, guestToken, ipHash]
  );

  if (!guestResult) {
    return { error: 'Выигрыш гостя не найден' };
  }

  if (guestResult.claimed) {
    return { error: 'Этот выигрыш уже был запрошен' };
  }

  const userPrize = await db.run(
    `INSERT INTO user_prizes (user_id, prize_id, status, created_at, updated_at)
     VALUES (?, ?, 'pending', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
    [user.id, guestResult.prize_id]
  );

  await db.run(
    'UPDATE guest_spin_results SET claimed = 1, linked_user_id = ? WHERE id = ?',
    [user.id, guestResult.id]
  );

  await db.run(
    `INSERT INTO delivery_logs (user_prize_id, admin_id, action, details)
     VALUES (?, NULL, 'guest_claim', ?)`,
    [userPrize.lastID, `Гость привязал выигрыш к аккаунту ${user.email || user.nickname}`]
  );

  sendPrizeClaimEmail({
    nickname: user.nickname,
    server: user.server,
    realname: user.realname,
    prizeName: guestResult.name,
    prizeImage: `${CLIENT_BASE_URL}/api/prize-image/${guestResult.prize_id}`
  }).catch(() => null);

  return { userPrizeId: userPrize.lastID };
}

app.get('/api/servers', (_req, res) => res.json({ servers }));

app.get('/api/auth/me', authOptional, async (req, res) => {
  if (!req.user) {
    return res.json({ authenticated: false, canAccessAdmin: false });
  }

  const email = normalizeEmail(req.user.email);
  return res.json({
    authenticated: true,
    canAccessAdmin: !!req.user.is_admin && isAdminEmail(email),
    user: {
      id: req.user.id,
      email: req.user.email,
      nickname: req.user.nickname,
      server: req.user.server,
      realname: req.user.realname,
      linked: !!req.user.linked,
      email_verified: !!req.user.email_verified,
      banned: !!req.user.banned,
      is_admin: !!req.user.is_admin
    }
  });
});

app.get('/api/auth/verify', authOptional, async (req, res) => {
  if (!req.user) {
    return res.json({ valid: false, authenticated: false });
  }
  return res.json({ valid: true, authenticated: true, userId: req.user.id });
});

app.post('/api/auth/register', async (req, res) => {
  const email = normalizeEmail(req.body.email);
  const password = String(req.body.password || '');

  if (!email || !/^\S+@\S+\.\S+$/.test(email)) {
    return res.status(400).json({ message: 'Введите корректный Email' });
  }

  if (password.length < 6 || password.length > 72) {
    return res.status(400).json({ message: 'Пароль должен быть от 6 до 72 символов' });
  }

  const db = await getDb();
  try {
    const exists = await db.get('SELECT id FROM users WHERE email = ?', [email]);
    if (exists) {
      await db.close();
      return res.status(409).json({ message: 'Аккаунт с таким Email уже существует' });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const tempNickname = `Unlinked_${Date.now().toString().slice(-8)}`;
    const isAdmin = isAdminEmail(email) ? 1 : 0;
    const verifyCode = generateVerifyCode();
    const verifyExp = verifyExpiresAt(15);
    const result = await db.run(
      `INSERT INTO users (email, nickname, password_hash, server, realname, linked, email_verified, email_verify_code, email_verify_expires)
       VALUES (?, ?, ?, 'Не выбран', 'Не заполнено', 0, 0, ?, ?)`,
      [email, tempNickname, passwordHash, verifyCode, verifyExp]
    );
    await db.run('UPDATE users SET is_admin = ? WHERE id = ?', [isAdmin, result.lastID]);
    await db.run('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)', [result.lastID, passwordHash]);
    await db.close();
    const sent = await sendEmailVerificationCode({ email, code: verifyCode }).catch(() => ({ sent: false }));
    if (!sent || (!sent.sent && !sent.accepted)) {
      const dbRollback = await getDb();
      await dbRollback.run('DELETE FROM users WHERE id = ?', [result.lastID]);
      await dbRollback.close();
      return res.status(503).json({ message: 'Не удалось отправить код подтверждения. Проверьте SMTP настройки.' });
    }

    return res.status(201).json({
      message: 'Аккаунт создан. Код подтверждения отправлен на почту',
      requiresVerification: true,
      email
    });
  } catch (_e) {
    await db.close();
    return res.status(500).json({ message: 'Ошибка регистрации' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const identifier = sanitizeText(req.body.identifier || req.body.nickname || req.body.email || '', 120);
  const password = String(req.body.password || '');

  if (!identifier || !password) {
    return res.status(400).json({ message: 'Введите Email и пароль' });
  }

  const db = await getDb();
  let user = null;
  const normalized = identifier.toLowerCase();
  if (normalized.includes('@')) {
    user = await db.get('SELECT * FROM users WHERE lower(email) = ?', [normalized]);
  } else {
    user = await db.get('SELECT * FROM users WHERE nickname = ?', [identifier]);
  }
  if (!user) return res.status(401).json({ message: 'Неверные данные для входа' });
  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) {
    await db.close();
    return res.status(401).json({ message: 'Неверные данные для входа' });
  }

  if (!user.email_verified) {
    const verifyCode = await ensureVerificationCodeForUser(db, user.id);
    const sent = await sendEmailVerificationCode({ email: user.email, code: verifyCode }).catch(() => ({ sent: false }));
    await db.close();
    if (!sent || (!sent.sent && !sent.accepted)) {
      return res.status(503).json({ message: 'Не удалось отправить код подтверждения. Проверьте SMTP настройки.' });
    }
    return res.status(403).json({
      message: 'Подтвердите Email кодом из письма',
      requiresVerification: true,
      email: user.email
    });
  }

  await db.close();
  if (isAdminEmail(user.email) && !user.is_admin) {
    const db2 = await getDb();
    await db2.run('UPDATE users SET is_admin = 1 WHERE id = ?', [user.id]);
    await db2.close();
    user.is_admin = 1;
  }

  const token = generateToken(user);
  res.cookie('token', token, {
    httpOnly: true,
    secure: false,
    sameSite: 'strict',
    maxAge: 7 * 24 * 60 * 60 * 1000
  });

  const email = normalizeEmail(user.email);
  return res.json({
    message: 'Вход выполнен',
    token,
    user: {
      id: user.id,
      email: user.email,
      nickname: user.nickname,
      server: user.server,
      realname: user.realname,
      linked: !!user.linked,
      banned: !!user.banned,
      canAccessAdmin: !!user.is_admin && isAdminEmail(email)
    }
  });
});

app.post('/api/auth/verify-email', async (req, res) => {
  const email = normalizeEmail(req.body.email);
  const code = sanitizeText(req.body.code, 12);
  if (!email || !code) return res.status(400).json({ message: 'Укажите Email и код подтверждения' });

  const db = await getDb();
  try {
    const user = await db.get(
      'SELECT * FROM users WHERE email = ?',
      [email]
    );
    if (!user) {
      await db.close();
      return res.status(404).json({ message: 'Пользователь не найден' });
    }
    if (user.email_verified) {
      await db.close();
      const tokenReady = generateToken(user);
      res.cookie('token', tokenReady, {
        httpOnly: true,
        secure: false,
        sameSite: 'strict',
        maxAge: 7 * 24 * 60 * 60 * 1000
      });
      return res.json({
        message: 'Email уже подтвержден',
        token: tokenReady,
        user: {
          id: user.id,
          email: user.email,
          nickname: user.nickname,
          server: user.server,
          realname: user.realname,
          linked: !!user.linked,
          banned: !!user.banned,
          canAccessAdmin: !!user.is_admin && isAdminEmail(user.email)
        }
      });
    }
    if (!user.email_verify_code || user.email_verify_code !== code) {
      await db.close();
      return res.status(400).json({ message: 'Неверный код подтверждения' });
    }
    if (!user.email_verify_expires || new Date(user.email_verify_expires).getTime() < Date.now()) {
      await db.close();
      return res.status(400).json({ message: 'Код подтверждения истёк. Запросите новый' });
    }

    await db.run(
      'UPDATE users SET email_verified = 1, email_verify_code = NULL, email_verify_expires = NULL WHERE id = ?',
      [user.id]
    );
    const fresh = await db.get('SELECT * FROM users WHERE id = ?', [user.id]);
    await db.close();

    const token = generateToken(fresh);
    res.cookie('token', token, {
      httpOnly: true,
      secure: false,
      sameSite: 'strict',
      maxAge: 7 * 24 * 60 * 60 * 1000
    });

    return res.json({
      message: 'Email успешно подтвержден',
      token,
      user: {
        id: fresh.id,
        email: fresh.email,
        nickname: fresh.nickname,
        server: fresh.server,
        realname: fresh.realname,
        linked: !!fresh.linked,
        banned: !!fresh.banned,
        canAccessAdmin: !!fresh.is_admin && isAdminEmail(fresh.email)
      }
    });
  } catch (_e) {
    await db.close();
    return res.status(500).json({ message: 'Не удалось подтвердить Email' });
  }
});

app.post('/api/auth/resend-code', async (req, res) => {
  const email = normalizeEmail(req.body.email);
  if (!email) return res.status(400).json({ message: 'Укажите Email' });

  const db = await getDb();
  try {
    const user = await db.get('SELECT id, email, email_verified FROM users WHERE email = ?', [email]);
    if (!user) {
      await db.close();
      return res.status(404).json({ message: 'Пользователь не найден' });
    }
    if (user.email_verified) {
      await db.close();
      return res.status(400).json({ message: 'Email уже подтвержден' });
    }
    const code = generateVerifyCode();
    const expires = verifyExpiresAt(15);
    await db.run('UPDATE users SET email_verify_code = ?, email_verify_expires = ? WHERE id = ?', [code, expires, user.id]);
    await db.close();
    const sent = await sendEmailVerificationCode({ email: user.email, code }).catch(() => ({ sent: false }));
    if (!sent || (!sent.sent && !sent.accepted)) {
      return res.status(503).json({ message: 'Не удалось отправить код подтверждения. Проверьте SMTP/Resend настройки.' });
    }
    return res.json({ message: 'Код подтверждения отправлен повторно' });
  } catch (_e) {
    await db.close();
    return res.status(500).json({ message: 'Не удалось отправить код' });
  }
});

app.post('/api/auth/logout', (_req, res) => {
  res.clearCookie('token');
  res.json({ message: 'Вы вышли из аккаунта' });
});

app.patch('/api/account/password', authRequired, async (req, res) => {
  const currentPassword = String(req.body.currentPassword || '');
  const newPassword = String(req.body.newPassword || '');
  if (!currentPassword || !newPassword) {
    return res.status(400).json({ message: 'Укажите текущий и новый пароль' });
  }
  if (newPassword.length < 6 || newPassword.length > 72) {
    return res.status(400).json({ message: 'Новый пароль должен быть от 6 до 72 символов' });
  }

  const db = await getDb();
  try {
    const user = await db.get('SELECT id, password_hash FROM users WHERE id = ?', [req.user.id]);
    if (!user) {
      await db.close();
      return res.status(404).json({ message: 'Пользователь не найден' });
    }
    const ok = await bcrypt.compare(currentPassword, user.password_hash);
    if (!ok) {
      await db.close();
      return res.status(401).json({ message: 'Текущий пароль неверный' });
    }
    const same = await bcrypt.compare(newPassword, user.password_hash);
    if (same) {
      await db.close();
      return res.status(400).json({ message: 'Новый пароль должен отличаться от текущего' });
    }

    const newHash = await bcrypt.hash(newPassword, 12);
    await db.run('UPDATE users SET password_hash = ? WHERE id = ?', [newHash, req.user.id]);
    await db.run('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)', [req.user.id, newHash]);
    await db.close();
    return res.json({ message: 'Пароль успешно изменён' });
  } catch (_e) {
    await db.close();
    return res.status(500).json({ message: 'Не удалось изменить пароль' });
  }
});

app.post('/api/account/link', authRequired, async (req, res) => {
  const nickname = sanitizeText(req.body.nickname, 32);
  const server = sanitizeText(req.body.server, 32);
  const realname = sanitizeText(req.body.realname, 64);
  const guestSpinResultId = Number(req.body.guestSpinResultId || 0);

  if (!nickname || !NICKNAME_REGEX.test(nickname)) {
    return res.status(400).json({ message: 'Никнейм должен быть в формате Nick_Name' });
  }

  if (!server || !servers.includes(server)) {
    return res.status(400).json({ message: 'Выберите сервер из списка' });
  }

  if (!realname) {
    return res.status(400).json({ message: 'Укажите ваше реальное имя' });
  }

  const db = await getDb();
  try {
    // check nickname globally (either as main nickname or inside accounts JSON)
    const taken = await db.get('SELECT id, accounts FROM users WHERE id != ?', [req.user.id]);
    // scan all users for nickname collision
    const all = await db.all('SELECT id, nickname, accounts FROM users WHERE id != ?', [req.user.id]);
    for (const u of all) {
      if (u.nickname === nickname) {
        await db.close();
        return res.status(409).json({ message: 'Этот Nick_Name уже занят' });
      }
      if (u.accounts) {
        try {
          const arr = JSON.parse(u.accounts || '[]');
          if (arr.some((a) => a.nickname === nickname)) {
            await db.close();
            return res.status(409).json({ message: 'Этот Nick_Name уже занят' });
          }
        } catch (e) {}
      }
    }

    // load current accounts for user
    const me = await db.get('SELECT accounts FROM users WHERE id = ?', [req.user.id]);
    let accounts = [];
    if (me && me.accounts) {
      try { accounts = JSON.parse(me.accounts || '[]'); } catch (e) { accounts = []; }
    }
    if (accounts.length >= 3) {
      await db.close();
      return res.status(400).json({ message: 'Достигнут максимум связанных аккаунтов (3)' });
    }

    // push new account and set as active (update main fields)
    const newAcc = { nickname, server, realname, created_at: new Date().toISOString() };
    accounts.push(newAcc);
    await db.run(
      `UPDATE users SET accounts = ?, nickname = ?, server = ?, realname = ?, linked = 1 WHERE id = ?`,
      [JSON.stringify(accounts), nickname, server, realname, req.user.id]
    );

    if (guestSpinResultId > 0) {
      await db.exec('BEGIN IMMEDIATE TRANSACTION');
      const freshUser = await db.get('SELECT id,email,nickname,server,realname FROM users WHERE id = ?', [req.user.id]);
      const linked = await applyGuestPrizeToUser(db, freshUser, guestSpinResultId, req.guestToken, req.ipHash);
      if (linked.error) {
        await db.exec('ROLLBACK');
        await db.close();
        return res.status(400).json({ message: linked.error });
      }
      await db.exec('COMMIT');
      await db.close();
      return res.json({ message: 'Аккаунт успешно подключен. Ожидайте, администратор выдаст вам приз' });
    }
    await db.close();
    return res.json({ message: 'Аккаунт успешно подключен' });
  } catch (_e) {
    try { await db.exec('ROLLBACK'); } catch (_ignore) {}
    await db.close();
    return res.status(500).json({ message: 'Не удалось подключить аккаунт' });
  }
});

app.get('/api/accounts', authRequired, async (req, res) => {
  const db = await getDb();
  const row = await db.get('SELECT accounts, nickname, server, realname FROM users WHERE id = ?', [req.user.id]);
  await db.close();
  let accounts = [];
  try { accounts = JSON.parse(row.accounts || '[]'); } catch (e) { accounts = []; }
  res.json({ accounts, active: { nickname: row.nickname, server: row.server, realname: row.realname } });
});

app.post('/api/account/switch', authRequired, async (req, res) => {
  const { nickname } = req.body || {};
  if (!nickname) return res.status(400).json({ message: 'Укажите Nick_Name для переключения' });
  const db = await getDb();
  const row = await db.get('SELECT accounts FROM users WHERE id = ?', [req.user.id]);
  let accounts = [];
  try { accounts = JSON.parse(row.accounts || '[]'); } catch (e) { accounts = []; }
  const found = accounts.find((a) => a.nickname === nickname);
  if (!found) { await db.close(); return res.status(404).json({ message: 'Аккаунт не найден' }); }
  try {
    await db.run('UPDATE users SET nickname = ?, server = ?, realname = ? WHERE id = ?', [found.nickname, found.server, found.realname, req.user.id]);
    await db.close();
    return res.json({ message: 'Активный аккаунт изменён' });
  } catch (e) {
    await db.close();
    return res.status(500).json({ message: 'Не удалось переключить аккаунт' });
  }
});

app.patch('/api/account/nickname', authRequired, async (req, res) => {
  const oldNickname = sanitizeText(req.body.oldNickname, 32);
  const newNickname = sanitizeText(req.body.newNickname, 32);

  if (!oldNickname || !newNickname) {
    return res.status(400).json({ message: 'Укажите текущий и новый Nick_Name' });
  }

  if (!NICKNAME_REGEX.test(newNickname)) {
    return res.status(400).json({ message: 'Никнейм должен быть в формате Nick_Name' });
  }

  const db = await getDb();
  try {
    const me = await db.get('SELECT nickname, server, realname, accounts FROM users WHERE id = ?', [req.user.id]);
    let accounts = [];
    try { accounts = JSON.parse(me.accounts || '[]'); } catch (_e) { accounts = []; }

    const idx = accounts.findIndex((a) => a.nickname === oldNickname);
    if (idx === -1) {
      await db.close();
      return res.status(404).json({ message: 'Аккаунт не найден' });
    }

    const localDup = accounts.some((a, i) => i !== idx && String(a.nickname).toLowerCase() === newNickname.toLowerCase());
    if (localDup) {
      await db.close();
      return res.status(409).json({ message: 'Этот Nick_Name уже занят в вашем профиле' });
    }

    const others = await db.all('SELECT id, nickname, accounts FROM users WHERE id != ?', [req.user.id]);
    for (const u of others) {
      if (String(u.nickname || '').toLowerCase() === newNickname.toLowerCase()) {
        await db.close();
        return res.status(409).json({ message: 'Этот Nick_Name уже занят' });
      }
      if (u.accounts) {
        try {
          const arr = JSON.parse(u.accounts || '[]');
          if (arr.some((a) => String(a.nickname || '').toLowerCase() === newNickname.toLowerCase())) {
            await db.close();
            return res.status(409).json({ message: 'Этот Nick_Name уже занят' });
          }
        } catch (_e) {}
      }
    }

    accounts[idx].nickname = newNickname;
    const activeNeedsUpdate = String(me.nickname || '') === oldNickname;
    if (activeNeedsUpdate) {
      await db.run(
        'UPDATE users SET accounts = ?, nickname = ? WHERE id = ?',
        [JSON.stringify(accounts), newNickname, req.user.id]
      );
    } else {
      await db.run('UPDATE users SET accounts = ? WHERE id = ?', [JSON.stringify(accounts), req.user.id]);
    }

    await db.close();
    return res.json({ message: 'Nick_Name успешно изменён' });
  } catch (_e) {
    await db.close();
    return res.status(500).json({ message: 'Не удалось изменить Nick_Name' });
  }
});

app.delete('/api/account', authRequired, async (req, res) => {
  const nickname = sanitizeText(req.body.nickname, 32);
  if (!nickname) return res.status(400).json({ message: 'Укажите Nick_Name для удаления' });

  const db = await getDb();
  try {
    const me = await db.get('SELECT nickname, server, realname, accounts FROM users WHERE id = ?', [req.user.id]);
    let accounts = [];
    try { accounts = JSON.parse(me.accounts || '[]'); } catch (_e) { accounts = []; }

    const idx = accounts.findIndex((a) => a.nickname === nickname);
    if (idx === -1) {
      await db.close();
      return res.status(404).json({ message: 'Аккаунт не найден' });
    }

    if (accounts.length <= 1) {
      await db.close();
      return res.status(400).json({ message: 'Нельзя удалить последний связанный аккаунт' });
    }

    const removingActive = String(me.nickname || '') === nickname;
    accounts.splice(idx, 1);
    if (removingActive) {
      const next = accounts[0];
      await db.run(
        'UPDATE users SET accounts = ?, nickname = ?, server = ?, realname = ? WHERE id = ?',
        [JSON.stringify(accounts), next.nickname, next.server, next.realname, req.user.id]
      );
    } else {
      await db.run('UPDATE users SET accounts = ? WHERE id = ?', [JSON.stringify(accounts), req.user.id]);
    }

    await db.close();
    return res.json({ message: 'Аккаунт удалён' });
  } catch (_e) {
    await db.close();
    return res.status(500).json({ message: 'Не удалось удалить аккаунт' });
  }
});

// Chat endpoints (simple polling)
app.post('/api/chat/send', authRequired, async (req, res) => {
  const text = sanitizeText(req.body.message || '', 2000);
  if (!text) return res.status(400).json({ message: 'Сообщение пустое' });
  const db = await getDb();
  try {
    const r = await db.run('INSERT INTO messages(user_id, sender, message) VALUES(?,?,?)', [req.user.id, 'user', text]);
    const payload = { id: r.lastID, user_id: req.user.id, sender: 'user', message: text, created_at: new Date().toISOString() };
    // broadcast to SSE clients
    broadcastMessageToUser(req.user.id, { type: 'message', payload });
    await db.close();
    return res.json({ message: 'Отправлено' });
  } catch (e) {
    await db.close();
    return res.status(500).json({ message: 'Не удалось отправить сообщение' });
  }
});

app.get('/api/chat/messages', authRequired, async (req, res) => {
  const db = await getDb();
  const msgs = await db.all('SELECT id, sender, message, created_at FROM messages WHERE user_id = ? ORDER BY id ASC LIMIT 500', [req.user.id]);
  await db.close();
  res.json({ messages: msgs });
});

// Admin endpoints for chat
app.get('/api/admin/chat/:userId/messages', authRequired, adminRequired, async (req, res) => {
  const uid = Number(req.params.userId);
  const db = await getDb();
  const msgs = await db.all('SELECT id, sender, message, created_at FROM messages WHERE user_id = ? ORDER BY id ASC LIMIT 500', [uid]);
  await db.close();
  res.json({ messages: msgs });
});

app.post('/api/admin/chat/:userId/send', authRequired, adminRequired, async (req, res) => {
  const uid = Number(req.params.userId);
  const text = sanitizeText(req.body.message || '', 2000);
  if (!text) return res.status(400).json({ message: 'Сообщение пустое' });
  const db = await getDb();
  try {
    const r = await db.run('INSERT INTO messages(user_id, admin_id, sender, message) VALUES(?,?,?,?)', [uid, req.user.id, 'admin', text]);
    const payload = { id: r.lastID, user_id: uid, sender: 'admin', message: text, created_at: new Date().toISOString() };
    // broadcast to SSE for this user and admins
    broadcastMessageToUser(uid, { type: 'message', payload });
    await db.close();
    return res.json({ message: 'Отправлено' });
  } catch (e) {
    await db.close();
    return res.status(500).json({ message: 'Не удалось отправить сообщение' });
  }
});

// Admin: list recent chat conversations (distinct users)
app.get('/api/admin/chat/list', authRequired, adminRequired, async (req, res) => {
  const db = await getDb();
  const rows = await db.all(
    `SELECT user_id, MAX(created_at) AS last, COUNT(*) AS total
     FROM messages
     GROUP BY user_id
     ORDER BY last DESC
     LIMIT 200`
  );
  await db.close();
  res.json({ list: rows });
});

app.get('/api/prize-image/:id', async (req, res) => {
  const prizeId = Number(req.params.id);
  if (!prizeId) return res.status(404).end();

  const db = await getDb();
  const prize = await db.get('SELECT image_path FROM prizes WHERE id = ?', [prizeId]);
  await db.close();

  if (!prize || !prize.image_path) return res.status(404).end();

  const rel = decodeURIComponent(String(prize.image_path).replace('/black_trade/', '').replace(/^\//, ''));
  const baseDir = path.join(__dirname, 'client', 'black_trade');
  const abs = path.resolve(baseDir, rel);

  if (!abs.startsWith(baseDir) || !fs.existsSync(abs)) return res.status(404).end();
  return res.sendFile(abs);
});

app.get('/api/prizes', async (_req, res) => {
  const db = await getDb();
  const rows = await db.all(
    'SELECT id, name, rarity FROM prizes WHERE active = 1 ORDER BY id DESC'
  );
  await db.close();
  res.json({ prizes: rows.map(prizePublic) });
});

app.get('/api/roulette/quota', authOptional, async (req, res) => {
  const db = await getDb();
  let used = 0;
  let freeSpins = 0;
  if (req.user) {
    used = await userSpinCountLast24h(db, req.user.id);
    const row = await db.get('SELECT free_spins FROM users WHERE id = ?', [req.user.id]);
    freeSpins = Number((row && row.free_spins) || 0);
  } else {
    used = await guestSpinCountLast24h(db, req.guestToken, req.ipHash);
  }
  await db.close();
  const remaining = Math.max(0, (3 - used) + freeSpins);
  res.json({ remaining, used, total: 3, freeSpins, isGuest: !req.user });
});

app.post('/api/roulette/spin', spinLimiter, authOptional, async (req, res) => {
  if (req.user && req.user.banned) {
    return res.status(403).json({ message: 'Ваш аккаунт заблокирован в рулетке' });
  }

  const db = await getDb();
  try {
    const used = req.user
      ? await userSpinCountLast24h(db, req.user.id)
      : await guestSpinCountLast24h(db, req.guestToken, req.ipHash);

    let freeSpins = 0;
    if (req.user) {
      const row = await db.get('SELECT free_spins FROM users WHERE id = ?', [req.user.id]);
      freeSpins = Number((row && row.free_spins) || 0);
    }

    if (used >= 3 && (!req.user || freeSpins <= 0)) {
      await db.close();
      return res.status(429).json({ message: 'На сегодня попытки закончились. Возвращайтесь завтра.', remaining: 0 });
    }

    const pool = await db.all('SELECT id,name,weight,rarity FROM prizes WHERE active = 1');
    if (!pool.length) {
      await db.close();
      return res.status(400).json({ message: 'Пул призов пуст. Обратитесь к администратору.' });
    }

    const prize = pickWeightedPrize(pool);

    let spinResultId = 0;
    let spinKind = 'guest';

    if (req.user) {
      await db.run('INSERT INTO spins (user_id) VALUES (?)', [req.user.id]);
      if (used >= 3 && freeSpins > 0) {
        await db.run('UPDATE users SET free_spins = CASE WHEN free_spins > 0 THEN free_spins - 1 ELSE 0 END WHERE id = ?', [req.user.id]);
        freeSpins -= 1;
      }
      const result = await db.run(
        'INSERT INTO spin_results (user_id, prize_id, claimed) VALUES (?, ?, 0)',
        [req.user.id, prize.id]
      );
      spinResultId = result.lastID;
      spinKind = 'user';
    } else {
      await db.run(
        'INSERT INTO guest_spins (guest_token, ip_hash) VALUES (?, ?)',
        [req.guestToken, req.ipHash]
      );
      const result = await db.run(
        `INSERT INTO guest_spin_results (guest_token, ip_hash, prize_id, claimed)
         VALUES (?, ?, ?, 0)`,
        [req.guestToken, req.ipHash, prize.id]
      );
      spinResultId = result.lastID;
    }

    const remaining = req.user
      ? Math.max(0, (3 - (used + 1)) + freeSpins)
      : Math.max(0, 3 - (used + 1));
    await db.close();

    return res.json({
      message: `У вас осталось ${remaining} ${attemptsLabel(remaining)} на сегодня`,
      remaining,
      spinResultId,
      spinKind,
      prize: prizePublic(prize)
    });
  } catch (_e) {
    await db.close();
    return res.status(500).json({ message: 'Ошибка прокрутки' });
  }
});
app.post('/api/roulette/claim', spinLimiter, authRequired, async (req, res) => {
  const spinResultId = Number(req.body.spinResultId || 0);
  if (!spinResultId) {
    return res.status(400).json({ message: 'Некорректный идентификатор прокрутки' });
  }

  if (!req.user.linked) {
    return res.status(400).json({ message: 'Сначала подключите аккаунт: Nick_Name, Server и Real name' });
  }

  const db = await getDb();
  try {
    await db.exec('BEGIN IMMEDIATE TRANSACTION');

    const spinResult = await db.get(
      `SELECT sr.id, sr.claimed, sr.prize_id, p.name
       FROM spin_results sr
       JOIN prizes p ON p.id = sr.prize_id
       WHERE sr.id = ? AND sr.user_id = ?`,
      [spinResultId, req.user.id]
    );

    if (!spinResult) {
      await db.exec('ROLLBACK');
      await db.close();
      return res.status(404).json({ message: 'Результат прокрутки не найден' });
    }

    if (spinResult.claimed) {
      await db.exec('ROLLBACK');
      await db.close();
      return res.status(409).json({ message: 'Этот приз уже был запрошен' });
    }

    await db.run('UPDATE spin_results SET claimed = 1 WHERE id = ?', [spinResult.id]);

    const userPrize = await db.run(
      `INSERT INTO user_prizes (user_id, prize_id, status, created_at, updated_at)
       VALUES (?, ?, 'pending', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
      [req.user.id, spinResult.prize_id]
    );

    await db.run(
      `INSERT INTO delivery_logs (user_prize_id, admin_id, action, details)
       VALUES (?, NULL, 'created', ?)`,
      [userPrize.lastID, `Заявка создана пользователем ${req.user.email || req.user.nickname}`]
    );

    await db.exec('COMMIT');

    sendPrizeClaimEmail({
      nickname: req.user.nickname,
      server: req.user.server,
      realname: req.user.realname,
      prizeName: spinResult.name,
      prizeImage: `${CLIENT_BASE_URL}/api/prize-image/${spinResult.prize_id}`
    }).catch(() => null);

    await db.close();
    return res.json({ message: 'Ожидайте, администратор выдаст вам приз' });
  } catch (_e) {
    try { await db.exec('ROLLBACK'); } catch (_ignore) {}
    await db.close();
    return res.status(500).json({ message: 'Не удалось сохранить заявку на приз' });
  }
});

app.post('/api/guest/claim-auth', spinLimiter, async (req, res) => {
  const guestSpinResultId = Number(req.body.guestSpinResultId || 0);
  const email = normalizeEmail(req.body.email);
  const password = String(req.body.password || '');

  if (!guestSpinResultId) return res.status(400).json({ message: 'Некорректный выигрыш гостя' });
  if (!email || !/^\S+@\S+\.\S+$/.test(email)) return res.status(400).json({ message: 'Введите корректный Email' });
  if (password.length < 6 || password.length > 72) return res.status(400).json({ message: 'Пароль должен быть от 6 до 72 символов' });

  const db = await getDb();
  try {
    const guestResult = await db.get(
      `SELECT id, claimed FROM guest_spin_results
       WHERE id = ? AND (guest_token = ? OR ip_hash = ?)
       LIMIT 1`,
      [guestSpinResultId, req.guestToken, req.ipHash]
    );

    if (!guestResult) {
      await db.close();
      return res.status(404).json({ message: 'Выигрыш гостя не найден' });
    }

    if (guestResult.claimed) {
      await db.close();
      return res.status(409).json({ message: 'Этот приз уже был запрошен' });
    }

    let user = await db.get('SELECT * FROM users WHERE email = ?', [email]);

    if (user) {
      const ok = await bcrypt.compare(password, user.password_hash);
      if (!ok) {
        await db.close();
        return res.status(401).json({ message: 'Неверный пароль для этого Email' });
      }
      if (isAdminEmail(user.email) && !user.is_admin) {
        await db.run('UPDATE users SET is_admin = 1 WHERE id = ?', [user.id]);
        user.is_admin = 1;
      }
      if (!user.email_verified) {
        const verifyCode = await ensureVerificationCodeForUser(db, user.id);
        const sent = await sendEmailVerificationCode({ email: user.email, code: verifyCode }).catch(() => ({ sent: false }));
        await db.close();
        if (!sent || (!sent.sent && !sent.accepted)) {
          return res.status(503).json({ message: 'Не удалось отправить код подтверждения. Проверьте SMTP настройки.' });
        }
        return res.status(403).json({
          message: 'Подтвердите Email кодом из письма',
          requiresVerification: true,
          email: user.email
        });
      }
    } else {
      const passwordHash = await bcrypt.hash(password, 12);
      const tempNickname = `Unlinked_${Date.now().toString().slice(-8)}`;
      const isAdmin = isAdminEmail(email) ? 1 : 0;
      const verifyCode = generateVerifyCode();
      const verifyExp = verifyExpiresAt(15);
      const created = await db.run(
        `INSERT INTO users (email, nickname, password_hash, server, realname, linked, is_admin, email_verified, email_verify_code, email_verify_expires)
         VALUES (?, ?, ?, 'Не выбран', 'Не заполнено', 0, ?, 0, ?, ?)`,
        [email, tempNickname, passwordHash, isAdmin, verifyCode, verifyExp]
      );
      await db.run('INSERT INTO password_history (user_id, password_hash) VALUES (?, ?)', [created.lastID, passwordHash]);
      user = await db.get('SELECT * FROM users WHERE id = ?', [created.lastID]);
      const sent = await sendEmailVerificationCode({ email: user.email, code: verifyCode }).catch(() => ({ sent: false }));
      await db.close();
      if (!sent || (!sent.sent && !sent.accepted)) {
        const dbRollback = await getDb();
        await dbRollback.run('DELETE FROM users WHERE id = ?', [created.lastID]);
        await dbRollback.close();
        return res.status(503).json({ message: 'Не удалось отправить код подтверждения. Проверьте SMTP настройки.' });
      }
      return res.status(403).json({
        message: 'Код подтверждения отправлен. Подтвердите Email',
        requiresVerification: true,
        email: user.email
      });
    }

    const token = generateToken(user);
    res.cookie('token', token, {
      httpOnly: true,
      secure: false,
      sameSite: 'strict',
      maxAge: 7 * 24 * 60 * 60 * 1000
    });

    await db.close();
    return res.json({
      message: 'Подключаем ваш аккаунт для получения приза',
      requiresLinking: true,
      token,
      user: { email: user.email, linked: !!user.linked }
    });
  } catch (_e) {
    try { await db.exec('ROLLBACK'); } catch (_ignore) {}
    await db.close();
    return res.status(500).json({ message: 'Ошибка обработки гостевого выигрыша' });
  }
});

app.get('/api/profile', authRequired, async (req, res) => {
  const db = await getDb();
  const totalSpinsRow = await db.get('SELECT COUNT(*) AS total FROM spins WHERE user_id = ?', [req.user.id]);
  const usedToday = await userSpinCountLast24h(db, req.user.id);
  const freeRow = await db.get('SELECT free_spins FROM users WHERE id = ?', [req.user.id]);
  const freeSpins = Number((freeRow && freeRow.free_spins) || 0);
  const pendingClaims = await db.all(
    `SELECT sr.id, sr.created_at, p.id AS prize_id, p.name, p.rarity
     FROM spin_results sr
     JOIN prizes p ON p.id = sr.prize_id
     WHERE sr.user_id = ? AND sr.claimed = 0
     ORDER BY datetime(sr.created_at) DESC`,
    [req.user.id]
  );
  await db.close();

  res.json({
    user: {
      id: req.user.id,
      email: req.user.email,
      nickname: req.user.nickname,
      server: req.user.server,
      realname: req.user.realname,
      linked: !!req.user.linked
    },
    totalSpins: totalSpinsRow.total,
    remainingToday: Math.max(0, (3 - usedToday) + freeSpins),
    freeSpins,
    pendingClaims: pendingClaims.map((x) => ({
      id: x.id,
      created_at: x.created_at,
      title: prizeTitle(x.prize_id),
      rarity: x.rarity,
      rarityRu: rarityRu(x.rarity),
      imageUrl: `/api/prize-image/${x.prize_id}`
    }))
  });
});

app.get('/api/history', authRequired, async (req, res) => {
  const db = await getDb();
  const history = await db.all(
    `SELECT up.id, up.status, up.created_at, p.id AS prize_id, p.name, p.rarity
     FROM user_prizes up
     JOIN prizes p ON p.id = up.prize_id
     WHERE up.user_id = ?
     ORDER BY datetime(up.created_at) DESC`,
    [req.user.id]
  );
  await db.close();

  res.json({
    history: history.map((row) => ({
      id: row.id,
      status: row.status,
      created_at: row.created_at,
      title: prizeTitle(row.prize_id),
      rarity: row.rarity,
      rarityRu: rarityRu(row.rarity),
      imageUrl: `/api/prize-image/${row.prize_id}`
    }))
  });
});

app.get('/api/leaderboard', async (_req, res) => {
  const db = await getDb();
  const leaderboard = await db.all(`
    SELECT u.nickname, u.server, COUNT(up.id) AS wins
    FROM user_prizes up
    JOIN users u ON u.id = up.user_id
    WHERE up.status = 'given'
    GROUP BY up.user_id
    ORDER BY wins DESC, u.nickname ASC
    LIMIT 20
  `);
  await db.close();
  res.json({ leaderboard });
});

app.get('/api/admin/users', authRequired, adminRequired, async (_req, res) => {
  const db = await getDb();
  const users = await db.all(
    `SELECT u.id, u.email, u.nickname, u.server, u.realname, u.linked, u.is_admin, u.banned, u.free_spins, u.created_at,
            (SELECT COUNT(*) FROM spins s WHERE s.user_id = u.id) AS spins_total,
            (SELECT COUNT(*) FROM user_prizes up WHERE up.user_id = u.id AND up.status = 'pending') AS pending_prizes,
            (SELECT COUNT(*) FROM user_prizes up WHERE up.user_id = u.id AND up.status = 'given') AS given_prizes,
            (SELECT MAX(created_at) FROM spins s WHERE s.user_id = u.id) AS last_spin_at
      FROM users u
     ORDER BY u.id DESC`
  );
  await db.close();
  res.json({ users });
});

app.post('/api/admin/users/:id/free-spins', authRequired, adminRequired, async (req, res) => {
  const userId = Number(req.params.id);
  const amount = Number(req.body.amount || 0);
  if (!userId || !Number.isInteger(amount) || amount <= 0) {
    return res.status(400).json({ message: 'Укажите корректный user id и количество спинов' });
  }
  const db = await getDb();
  try {
    const exists = await db.get('SELECT id FROM users WHERE id = ?', [userId]);
    if (!exists) {
      await db.close();
      return res.status(404).json({ message: 'Пользователь не найден' });
    }
    await db.run('UPDATE users SET free_spins = free_spins + ? WHERE id = ?', [amount, userId]);
    await db.close();
    return res.json({ message: `Начислено ${amount} дополнительных спинов` });
  } catch (_e) {
    await db.close();
    return res.status(500).json({ message: 'Не удалось начислить спины' });
  }
});

app.get('/api/admin/users/:id/password-history', authRequired, adminRequired, async (req, res) => {
  const userId = Number(req.params.id);
  if (!userId) return res.status(400).json({ message: 'Некорректный user id' });
  const db = await getDb();
  const rows = await db.all(
    'SELECT id, password_hash, changed_at FROM password_history WHERE user_id = ? ORDER BY datetime(changed_at) DESC LIMIT 20',
    [userId]
  );
  await db.close();
  return res.json({
    history: rows.map((row) => ({
      id: row.id,
      changed_at: row.changed_at,
      hash_preview: String(row.password_hash || '').slice(0, 24)
    }))
  });
});

app.patch('/api/admin/users/:id/ban', authRequired, adminRequired, async (req, res) => {
  const userId = Number(req.params.id);
  const banned = req.body.banned ? 1 : 0;
  if (!userId) return res.status(400).json({ message: 'Некорректный user id' });

  const db = await getDb();
  await db.run('UPDATE users SET banned = ? WHERE id = ?', [banned, userId]);
  await db.close();
  res.json({ message: banned ? 'Пользователь заблокирован' : 'Пользователь разблокирован' });
});

app.delete('/api/admin/users/:id', authRequired, adminRequired, async (req, res) => {
  const userId = Number(req.params.id);
  if (!userId) return res.status(400).json({ message: 'Некорректный user id' });
  if (req.user.id === userId) return res.status(400).json({ message: 'Нельзя удалить собственный аккаунт' });

  const db = await getDb();
  try {
    const user = await db.get('SELECT id, is_admin FROM users WHERE id = ?', [userId]);
    if (!user) {
      await db.close();
      return res.status(404).json({ message: 'Пользователь не найден' });
    }
    if (user.is_admin) {
      await db.close();
      return res.status(400).json({ message: 'Нельзя удалить администратора' });
    }
    await db.run('DELETE FROM users WHERE id = ?', [userId]);
    await db.close();
    return res.json({ message: 'Пользователь удален' });
  } catch (_e) {
    await db.close();
    return res.status(500).json({ message: 'Не удалось удалить пользователя' });
  }
});

app.get('/api/admin/requests', authRequired, adminRequired, async (_req, res) => {
  const db = await getDb();
  const requests = await db.all(`
    SELECT up.id, up.status, up.created_at,
           u.id AS user_id, u.email, u.nickname, u.server, u.realname,
           p.id AS prize_id, p.name AS prize_name, p.rarity
    FROM user_prizes up
    JOIN users u ON u.id = up.user_id
    JOIN prizes p ON p.id = up.prize_id
    ORDER BY CASE up.status WHEN 'pending' THEN 0 ELSE 1 END, datetime(up.created_at) DESC
  `);
  await db.close();

  res.json({
    requests: requests.map((r) => ({
      id: r.id,
      status: r.status,
      created_at: r.created_at,
      user_id: r.user_id,
      email: r.email,
      nickname: r.nickname,
      server: r.server,
      realname: r.realname,
      prize_id: r.prize_id,
      prize_title: prizeTitle(r.prize_id),
      rarity: r.rarity,
      rarityRu: rarityRu(r.rarity),
      imageUrl: `/api/prize-image/${r.prize_id}`
    }))
  });
});
app.patch('/api/admin/requests/:id/status', authRequired, adminRequired, async (req, res) => {
  const id = Number(req.params.id);
  const status = sanitizeText(req.body.status, 16).toLowerCase();
  if (!id || !['pending', 'given'].includes(status)) {
    return res.status(400).json({ message: 'Некорректный статус или id' });
  }

  const db = await getDb();
  const exists = await db.get('SELECT id FROM user_prizes WHERE id = ?', [id]);
  if (!exists) {
    await db.close();
    return res.status(404).json({ message: 'Заявка не найдена' });
  }

  await db.run('UPDATE user_prizes SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [status, id]);
  await db.run(
    `INSERT INTO delivery_logs (user_prize_id, admin_id, action, details)
     VALUES (?, ?, 'status_changed', ?)`,
    [id, req.user.id, `Статус изменён на ${status}`]
  );

  await db.close();
  res.json({ message: 'Статус обновлён' });
});

app.get('/api/admin/logs', authRequired, adminRequired, async (_req, res) => {
  const db = await getDb();
  const logs = await db.all(`
    SELECT dl.id, dl.action, dl.details, dl.created_at,
           up.id AS user_prize_id,
           a.email AS admin_email
    FROM delivery_logs dl
    LEFT JOIN user_prizes up ON up.id = dl.user_prize_id
    LEFT JOIN users a ON a.id = dl.admin_id
    ORDER BY datetime(dl.created_at) DESC
    LIMIT 200
  `);
  await db.close();
  res.json({ logs });
});

app.get('/api/admin/stats', authRequired, adminRequired, async (_req, res) => {
  const db = await getDb();
  const users = await db.get('SELECT COUNT(*) AS count FROM users');
  const spins = await db.get('SELECT COUNT(*) AS count FROM spins');
  const guestSpins = await db.get('SELECT COUNT(*) AS count FROM guest_spins');
  const pending = await db.get("SELECT COUNT(*) AS count FROM user_prizes WHERE status = 'pending'");
  const prizes = await db.get('SELECT COUNT(*) AS count FROM prizes WHERE active = 1');
  await db.close();

  res.json({
    stats: {
      users: users.count,
      spins: spins.count,
      guestSpins: guestSpins.count,
      pendingPrizes: pending.count,
      activePrizes: prizes.count
    }
  });
});

app.get('/api/admin/prizes', authRequired, adminRequired, async (_req, res) => {
  const db = await getDb();
  const prizes = await db.all('SELECT id, name, rarity, weight, active FROM prizes ORDER BY id DESC');
  await db.close();
  res.json({
    prizes: prizes.map((p) => ({
      id: p.id,
      title: prizeTitle(p.id),
      rarity: p.rarity,
      rarityRu: rarityRu(p.rarity),
      weight: p.weight,
      active: p.active,
      imageUrl: `/api/prize-image/${p.id}`
    }))
  });
});

app.post('/api/admin/prizes', authRequired, adminRequired, async (req, res) => {
  const name = sanitizeText(req.body.name, 80);
  const rarity = sanitizeText(req.body.rarity || 'common', 16).toLowerCase();
  const weight = Math.max(1, Math.min(100000, Number(req.body.weight || 1)));
  const imagePath = sanitizeText(req.body.image_path, 260);

  if (!name || !imagePath || !['common', 'rare', 'epic', 'legendary'].includes(rarity)) {
    return res.status(400).json({ message: 'Проверьте корректность данных приза' });
  }

  const db = await getDb();
  await db.run(
    'INSERT INTO prizes (name, image_path, weight, rarity, active) VALUES (?, ?, ?, ?, 1)',
    [name, imagePath, weight, rarity]
  );
  await db.close();
  res.status(201).json({ message: 'Приз добавлен в рулетку' });
});

app.delete('/api/admin/prizes/:id', authRequired, adminRequired, async (req, res) => {
  const id = Number(req.params.id);
  if (!id) return res.status(400).json({ message: 'Некорректный id приза' });

  const db = await getDb();
  await db.run('UPDATE prizes SET active = 0 WHERE id = ?', [id]);
  await db.close();
  res.json({ message: 'Приз удалён из пула (деактивирован)' });
});

app.use('/black_trade', express.static(path.join(__dirname, 'client', 'black_trade')));
// serve uploaded files
const uploadsDir = path.join(__dirname, 'uploads');
const uploadsChatDir = path.join(uploadsDir, 'chat');
try { fs.mkdirSync(uploadsDir, { recursive: true }); fs.mkdirSync(uploadsChatDir, { recursive: true }); } catch (e) {}
app.use('/uploads', express.static(uploadsDir));

app.post('/api/chat/upload', authRequired, async (req, res) => {
  const filename = sanitizeText(req.body.filename || '', 160);
  const data = req.body.data || '';
  if (!filename || !data) return res.status(400).json({ message: 'Неверные данные изображения' });
  const m = data.match(/^data:(image\/\w+);base64,(.+)$/);
  let ext = '';
  let b64 = '';
  if (m) { ext = m[1].split('/')[1]; b64 = m[2]; }
  else { const parts = filename.split('.'); ext = parts.length>1?parts.pop():'png'; b64 = data; }

  // limit size ~3MB
  const buf = Buffer.from(b64, 'base64');
  if (buf.length > 3 * 1024 * 1024) return res.status(400).json({ message: 'Файл слишком большой' });

  const safeName = `${Date.now()}_${crypto.randomBytes(6).toString('hex')}.${ext}`;
  const outPath = path.join(uploadsChatDir, safeName);
  try {
    fs.writeFileSync(outPath, buf);
    const url = `/uploads/chat/${safeName}`;
    const db = await getDb();
    const r = await db.run('INSERT INTO messages(user_id, sender, message) VALUES(?,?,?)', [req.user.id, 'user', url]);
    const payload = { id: r.lastID, user_id: req.user.id, sender: 'user', message: url, created_at: new Date().toISOString() };
    await db.close();
    // broadcast
    broadcastMessageToUser(req.user.id, { type: 'message', payload });
    return res.json({ url });
  } catch (e) {
    console.error(e);
    return res.status(500).json({ message: 'Не удалось сохранить файл' });
  }
});

// Simple SSE streaming for chat (per-user)
const sseClients = new Map(); // userId -> Set of res
const adminSseClients = new Set();

function sendSse(res, data) {
  try { res.write(`data: ${JSON.stringify(data)}\n\n`); } catch (e) {}
}

app.get('/api/chat/stream', authRequired, (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders && res.flushHeaders();
  const uid = req.user.id;
  if (!sseClients.has(uid)) sseClients.set(uid, new Set());
  sseClients.get(uid).add(res);
  console.log(`[SSE] user ${uid} connected, clients=${sseClients.get(uid).size}`);
  // keep-alive comment
  const keep = setInterval(() => { try { res.write(': keepalive\n\n'); } catch (e) {} }, 20000);
  req.on('close', () => {
    clearInterval(keep);
    const set = sseClients.get(uid);
    if (set) { set.delete(res); if (!set.size) sseClients.delete(uid); }
    console.log(`[SSE] user ${uid} disconnected`);
  });
});

app.get('/api/admin/chat/stream', authRequired, adminRequired, (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders && res.flushHeaders();
  adminSseClients.add(res);
  console.log('[SSE] admin connected, admins=', adminSseClients.size);
  const keep = setInterval(() => { try { res.write(': keepalive\n\n'); } catch (e) {} }, 20000);
  req.on('close', () => { clearInterval(keep); adminSseClients.delete(res); });
});

// Temporary unauthenticated SSE test endpoint (for debugging)
app.get('/api/chat/stream-test', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders && res.flushHeaders();
  let i = 0;
  const t = setInterval(() => {
    i += 1;
    res.write(`data: ${JSON.stringify({ msg: 'ping', i, ts: Date.now() })}\n\n`);
    if (i >= 5) { clearInterval(t); try { res.end(); } catch (e) {} }
  }, 1000);
  req.on('close', () => { clearInterval(t); });
});

async function broadcastMessageToUser(userId, payload) {
  // send to user SSE clients
  const set = sseClients.get(userId) || new Set();
  for (const r of set) sendSse(r, payload);
  // also send to admins
  for (const r of adminSseClients) sendSse(r, payload);
}

app.get('/', (_req, res) => res.redirect('/black_trade/index.html'));

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ message: 'Внутренняя ошибка сервера' });
});

(async () => {
  await initDb();
  app.listen(PORT, () => {
    console.log(`Server started on http://localhost:${PORT}`);
  });
})();
