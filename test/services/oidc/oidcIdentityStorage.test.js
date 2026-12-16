/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import Database from 'better-sqlite3';

/** A real in-memory SQLite behind the SqliteConnection interface, foreign keys on as in production. */
let db;
vi.mock('../../../lib/services/storage/SqliteConnection.js', () => ({
  default: {
    execute: (sql, params = {}) => db.prepare(sql).run(params),
    query: (sql, params = {}) => db.prepare(sql).all(params),
  },
}));

const storage = await import('../../../lib/services/oidc/oidcIdentityStorage.js');

beforeEach(() => {
  db = new Database(':memory:');
  db.pragma('foreign_keys = ON');
  db.exec(`CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL)`);
  db.exec(`INSERT INTO users (id, username) VALUES ('u1', 'linus'), ('u2', 'guest')`);
  storage.resetOidcIdentityStorage();
});

describe('OIDC identity links', () => {
  it('creates its table on first use and finds a bound account', () => {
    expect(storage.findLinkedUserId('https://idp/', 'sub-1')).toBeNull();
    storage.link('https://idp/', 'sub-1', 'u1');
    expect(storage.findLinkedUserId('https://idp/', 'sub-1')).toBe('u1');
    expect(storage.findLinkedUserId('https://other-idp/', 'sub-1')).toBeNull();
    expect(storage.isLinked('u1')).toBe(true);
    expect(storage.isLinked('u2')).toBe(false);
  });

  it('binds an account to one identity and an identity to one account', () => {
    storage.link('https://idp/', 'sub-1', 'u1');
    expect(() => storage.link('https://idp/', 'sub-2', 'u1')).toThrow(/UNIQUE/);
    expect(() => storage.link('https://idp/', 'sub-1', 'u2')).toThrow(/UNIQUE|PRIMARY/);
  });

  it('drops the link with its user', () => {
    storage.link('https://idp/', 'sub-1', 'u1');
    db.exec(`DELETE FROM users WHERE id = 'u1'`);
    expect(storage.findLinkedUserId('https://idp/', 'sub-1')).toBeNull();
  });

  it('refuses a link to a user that does not exist', () => {
    expect(() => storage.link('https://idp/', 'sub-1', 'nobody')).toThrow(/FOREIGN KEY/);
  });
});
