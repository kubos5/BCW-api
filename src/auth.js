// Sessioni degli account BCW e limite dei tentativi, usati da tutti i gestori.

import { HttpError, unauthorized } from './http.js';
import { newToken, sha256Hex } from './crypto.js';

export const DAY = 24 * 60 * 60 * 1000;
const SESSION_DAYS = 180;

// MARK: - Sessioni

export function publicUser(row) {
  return { id: row.id, username: row.username, createdAt: row.created_at };
}

export async function createSession(db, userID, client, now) {
  const token = newToken();
  await db.batch([
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND expires_at < ?').bind(userID, now),
    db.prepare(`INSERT INTO sessions (token_hash, user_id, client, created_at, last_used_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?)`).bind(await sha256Hex(token), userID, client, now, now, now + SESSION_DAYS * DAY),
  ]);
  return token;
}

function bearer(request) {
  const header = request.headers.get('Authorization') ?? '';
  const m = /^Bearer\s+(\S+)$/i.exec(header);
  return m ? m[1] : null;
}

/** Utente della sessione; la scadenza si sposta in avanti al massimo una volta al giorno. */
export async function authenticate(ctx) {
  const token = bearer(ctx.request);
  if (!token) throw unauthorized('Serve un accesso con un account BCW.');
  const hash = await sha256Hex(token);
  const row = await ctx.db.prepare(`SELECT s.token_hash, s.expires_at, s.last_used_at, u.id, u.username, u.created_at
    FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`).bind(hash).first();
  if (!row) throw unauthorized();
  if (row.expires_at < ctx.now) {
    await ctx.db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(hash).run();
    throw unauthorized();
  }
  if (ctx.now - row.last_used_at > DAY) {
    await ctx.db.prepare('UPDATE sessions SET last_used_at = ?, expires_at = ? WHERE token_hash = ?')
      .bind(ctx.now, ctx.now + SESSION_DAYS * DAY, hash).run();
  }
  return { tokenHash: hash, user: publicUser(row) };
}

// MARK: - Limite dei tentativi

export function clientAddress(request) {
  return request.headers.get('CF-Connecting-IP') || request.headers.get('X-Real-IP') || 'local';
}

export async function attemptsCount(db, key, window, now) {
  const row = await db.prepare('SELECT count, window_start FROM attempts WHERE key = ?').bind(key).first();
  if (!row || now - row.window_start > window) return 0;
  return row.count;
}

export function attemptStatement(db, key, window, now) {
  // Nuova finestra se quella salvata è scaduta, altrimenti un tentativo in più.
  return db.prepare(`INSERT INTO attempts (key, count, window_start) VALUES (?1, 1, ?2)
    ON CONFLICT(key) DO UPDATE SET
      count = CASE WHEN ?2 - attempts.window_start > ?3 THEN 1 ELSE attempts.count + 1 END,
      window_start = CASE WHEN ?2 - attempts.window_start > ?3 THEN ?2 ELSE attempts.window_start END`)
    .bind(key, now, window);
}

export const tooManyAttempts = () => new HttpError(429, 'too_many_attempts', 'Troppi tentativi: riprova tra qualche minuto.');
