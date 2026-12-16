/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

/**
 * Which IdP identity (issuer + `sub`) each Fredy account is bound to.
 *
 * `preferred_username` picks the account the first time only. From then on the account belongs to
 * that `sub`: a user renamed at the IdP keeps their account, and somebody else who later gets the
 * same name there does not get it.
 *
 * The table is created on first use instead of by a numbered migration. Migrations are numbered and
 * checksum-tracked upstream, and a fork migration would collide with upstream's next number. Rows
 * go with their user (`ON DELETE CASCADE`), and backups carry the table like any other.
 */

import SqliteConnection from '../storage/SqliteConnection.js';

let ready = false;

/** @returns {void} */
function ensureTable() {
  if (ready) return;
  SqliteConnection.execute(`
    CREATE TABLE IF NOT EXISTS oidc_identity (
      issuer  TEXT NOT NULL,
      subject TEXT NOT NULL,
      user_id TEXT NOT NULL UNIQUE REFERENCES users (id) ON DELETE CASCADE,
      PRIMARY KEY (issuer, subject)
    )`);
  ready = true;
}

/**
 * @param {string} issuer
 * @param {string} subject
 * @returns {string|null} The id of the account bound to this identity.
 */
export function findLinkedUserId(issuer, subject) {
  ensureTable();
  const [row] = SqliteConnection.query(
    `SELECT user_id FROM oidc_identity WHERE issuer = @issuer AND subject = @subject`,
    { issuer, subject },
  );
  return row?.user_id ?? null;
}

/**
 * @param {string} userId
 * @returns {boolean} Whether the account is already bound to some identity.
 */
export function isLinked(userId) {
  ensureTable();
  return SqliteConnection.query(`SELECT 1 FROM oidc_identity WHERE user_id = @userId`, { userId }).length > 0;
}

/**
 * Bind an account to an identity. Fails (unique constraint) when either side is bound already.
 * @param {string} issuer
 * @param {string} subject
 * @param {string} userId
 * @returns {void}
 */
export function link(issuer, subject, userId) {
  ensureTable();
  SqliteConnection.execute(`INSERT INTO oidc_identity (issuer, subject, user_id) VALUES (@issuer, @subject, @userId)`, {
    issuer,
    subject,
    userId,
  });
}

/** Forget that the table exists, for tests that swap the database. @returns {void} */
export function resetOidcIdentityStorage() {
  ready = false;
}
