require('dotenv').config();
const path = require('path');
const { open } = require('sqlite');
const sqlite3 = require('sqlite3');

const dbPath = path.resolve(process.env.DATABASE_PATH || './database.sqlite');

async function getDb() {
  const db = await open({ filename: dbPath, driver: sqlite3.Database });
  await db.exec('PRAGMA foreign_keys = ON;');
  return db;
}

async function ensureColumn(db, table, column, ddl) {
  const columns = await db.all(`PRAGMA table_info(${table})`);
  const exists = columns.some((c) => c.name === column);
  if (!exists) {
    await db.exec(`ALTER TABLE ${table} ADD COLUMN ${ddl}`);
  }
}

async function initDb() {
  const db = await getDb();
  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      nickname TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      server TEXT NOT NULL,
      realname TEXT NOT NULL,
      is_admin INTEGER NOT NULL DEFAULT 0,
      banned INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS prizes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      image_path TEXT NOT NULL,
      weight INTEGER NOT NULL DEFAULT 1,
      rarity TEXT NOT NULL DEFAULT 'common',
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS user_prizes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      prize_id INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(prize_id) REFERENCES prizes(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS spins (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS spin_results (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      prize_id INTEGER NOT NULL,
      claimed INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(prize_id) REFERENCES prizes(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS guest_spins (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      guest_token TEXT NOT NULL,
      ip_hash TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS guest_spin_results (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      guest_token TEXT NOT NULL,
      ip_hash TEXT NOT NULL,
      prize_id INTEGER NOT NULL,
      claimed INTEGER NOT NULL DEFAULT 0,
      linked_user_id INTEGER,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(prize_id) REFERENCES prizes(id) ON DELETE CASCADE,
      FOREIGN KEY(linked_user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS delivery_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_prize_id INTEGER,
      admin_id INTEGER,
      action TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      details TEXT,
      FOREIGN KEY(user_prize_id) REFERENCES user_prizes(id) ON DELETE SET NULL,
      FOREIGN KEY(admin_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE INDEX IF NOT EXISTS idx_spins_user_created ON spins(user_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_user_prizes_user ON user_prizes(user_id);
    CREATE INDEX IF NOT EXISTS idx_spin_results_user_claimed ON spin_results(user_id, claimed);
    CREATE INDEX IF NOT EXISTS idx_guest_spins_key_created ON guest_spins(guest_token, ip_hash, created_at);
    CREATE INDEX IF NOT EXISTS idx_guest_spin_results_key_claimed ON guest_spin_results(guest_token, ip_hash, claimed);
  `);

  await ensureColumn(db, 'users', 'email', 'email TEXT');
  await ensureColumn(db, 'users', 'linked', 'linked INTEGER NOT NULL DEFAULT 1');
  await ensureColumn(db, 'users', 'accounts', 'accounts TEXT');
  await ensureColumn(db, 'users', 'email_verified', 'email_verified INTEGER NOT NULL DEFAULT 0');
  await ensureColumn(db, 'users', 'email_verify_code', 'email_verify_code TEXT');
  await ensureColumn(db, 'users', 'email_verify_expires', 'email_verify_expires TEXT');
  await ensureColumn(db, 'users', 'free_spins', 'free_spins INTEGER NOT NULL DEFAULT 0');

  await db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique ON users(email) WHERE email IS NOT NULL;');
  await db.exec("UPDATE users SET linked = 1 WHERE linked IS NULL");

  await db.exec(`
    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      admin_id INTEGER,
      sender TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(admin_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS password_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      password_hash TEXT NOT NULL,
      changed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  await db.close();
}

module.exports = { getDb, initDb };
