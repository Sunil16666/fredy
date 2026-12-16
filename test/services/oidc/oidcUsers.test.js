/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';

/** In-memory stand-ins for the users table and the identity links. */
const users = [];
const links = new Map();
vi.mock('../../../lib/services/storage/userStorage.js', () => {
  const pick = (u) => (u ? { id: u.id, username: u.username, isAdmin: u.isAdmin } : null);
  return {
    ADMIN_USERNAME: 'admin',
    getUser: (id) => pick(users.find((u) => u.id === id)),
    getUsers: () => users.map(pick),
    getUserByUsername: (name) => pick(users.find((u) => u.username === name)),
    getUsersByUsernameIgnoringCase: (name) => users.filter((u) => u.username.toLowerCase() === name.toLowerCase()),
    upsertUser: vi.fn(async ({ userId, username, password, isAdmin }) => {
      const existing = users.find((u) => u.id === userId);
      if (existing) Object.assign(existing, { username, isAdmin });
      else users.push({ id: `id-${users.length + 1}`, username, password, isAdmin: !!isAdmin });
    }),
  };
});
vi.mock('../../../lib/services/oidc/oidcIdentityStorage.js', () => ({
  findLinkedUserId: (issuer, subject) => links.get(`${issuer}|${subject}`) ?? null,
  isLinked: (userId) => [...links.values()].includes(userId),
  link: (issuer, subject, userId) => links.set(`${issuer}|${subject}`, userId),
}));
vi.mock('../../../lib/services/logger.js', () => ({ default: { info: vi.fn(), warn: vi.fn(), error: vi.fn() } }));

const { provisionUser } = await import('../../../lib/services/oidc/oidcUsers.js');
const { upsertUser } = await import('../../../lib/services/storage/userStorage.js');

const CONFIG = { issuer: 'https://login.example.net', adminGroup: 'fredy-admins' };
const ISSUER = 'https://login.example.net/';
const who = (username, groups = [], subject = `sub-${username}`) => ({ subject, username, groups });

beforeEach(() => {
  users.length = 0;
  links.clear();
  upsertUser.mockClear();
});

describe('OIDC user mapping', () => {
  it('creates a user on first sign-in, with a random password, admin from the group, and binds it', async () => {
    const user = await provisionUser(who('linus', ['fredy-admins']), CONFIG);
    expect(user).toMatchObject({ username: 'linus', isAdmin: true });
    const { password } = upsertUser.mock.calls[0][0];
    // Never the empty password, which the password form would accept.
    expect(typeof password).toBe('string');
    expect(password.length).toBeGreaterThanOrEqual(32);
    expect(links.get(`${ISSUER}|sub-linus`)).toBe(user.id);
  });

  it('creates a non-admin for a user outside the admin group', async () => {
    users.push({ id: 'boss', username: 'boss', isAdmin: true });
    expect(await provisionUser(who('guest', ['family']), CONFIG)).toMatchObject({ isAdmin: false });
  });

  it('binds an existing account by name on its first OIDC sign-in', async () => {
    users.push({ id: 'u1', username: 'linus', isAdmin: false });
    expect(await provisionUser(who('linus'), { ...CONFIG, adminGroup: null })).toMatchObject({ id: 'u1' });
    expect(links.get(`${ISSUER}|sub-linus`)).toBe('u1');
    expect(users).toHaveLength(1);
  });

  it('keeps the account of a user renamed at the IdP', async () => {
    const first = await provisionUser(who('linus', [], 'sub-1'), CONFIG);
    const renamed = await provisionUser(who('linus.h', [], 'sub-1'), CONFIG);
    expect(renamed.id).toBe(first.id);
    expect(users).toHaveLength(1);
  });

  it('does not hand a bound account to another identity that now carries its name', async () => {
    await provisionUser(who('linus', ['fredy-admins'], 'sub-1'), CONFIG);
    await expect(provisionUser(who('linus', ['fredy-admins'], 'sub-2'), CONFIG)).rejects.toThrow(
      /bound to a different IdP identity/,
    );
  });

  it('never binds the built-in admin account', async () => {
    users.push({ id: 'a', username: 'admin', isAdmin: true });
    await expect(provisionUser(who('admin', ['fredy-admins']), CONFIG)).rejects.toThrow(/built-in "admin"/);
    expect(links.size).toBe(0);
  });

  it('demotes an admin removed from the group, and promotes one added, on the next sign-in', async () => {
    users.push({ id: 'boss', username: 'boss', isAdmin: true }, { id: 'u1', username: 'linus', isAdmin: true });
    expect(await provisionUser(who('linus'), CONFIG)).toMatchObject({ id: 'u1', isAdmin: false });
    expect(users[1].isAdmin).toBe(false);
    expect(await provisionUser(who('linus', ['fredy-admins']), CONFIG)).toMatchObject({ isAdmin: true });
    expect(users[1].isAdmin).toBe(true);
    // The existing account is reused, never re-created, and its password left alone.
    expect(users).toHaveLength(2);
    expect(upsertUser.mock.calls.every(([args]) => args.password === undefined)).toBe(true);
  });

  it('never demotes the last admin', async () => {
    users.push({ id: 'u1', username: 'linus', isAdmin: true }, { id: 'u2', username: 'guest', isAdmin: false });
    expect(await provisionUser(who('linus', ['typo-admins']), CONFIG)).toMatchObject({ isAdmin: true });
    expect(users[0].isAdmin).toBe(true);
    expect(upsertUser).not.toHaveBeenCalled();
  });

  it('leaves admin rights alone when no admin group is configured', async () => {
    users.push({ id: 'u1', username: 'linus', isAdmin: true });
    expect(await provisionUser(who('linus'), { ...CONFIG, adminGroup: null })).toMatchObject({ isAdmin: true });
    expect(upsertUser).not.toHaveBeenCalled();
  });

  it('maps by exact name and refuses one that exists only in another spelling', async () => {
    users.push({ id: 'u1', username: 'Linus', isAdmin: false });
    await expect(provisionUser(who('linus'), CONFIG)).rejects.toThrow(/differing only in case/);
    expect(users).toHaveLength(1);
  });

  it.each([null, '', '   ', 'x'.repeat(65), 'evil\nname'])('refuses the unusable user name %j', async (username) => {
    await expect(provisionUser({ subject: 's', username, groups: [] }, CONFIG)).rejects.toThrow(/preferred_username/);
  });

  it('refuses an identity without sub', async () => {
    await expect(provisionUser({ subject: '', username: 'linus', groups: [] }, CONFIG)).rejects.toThrow(/sub/);
  });
});
