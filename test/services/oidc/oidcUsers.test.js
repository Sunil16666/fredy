/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';

/** In-memory stand-in for the users table. */
const users = [];
vi.mock('../../../lib/services/storage/userStorage.js', () => ({
  getUserByUsername: (name) => {
    const user = users.find((u) => u.username === name);
    return user ? { id: user.id, username: user.username, isAdmin: user.isAdmin } : null;
  },
  getUsersByUsernameIgnoringCase: (name) => users.filter((u) => u.username.toLowerCase() === name.toLowerCase()),
  upsertUser: vi.fn(async ({ userId, username, password, isAdmin }) => {
    const existing = users.find((u) => u.id === userId);
    if (existing) Object.assign(existing, { username, isAdmin });
    else users.push({ id: `id-${users.length + 1}`, username, password, isAdmin: !!isAdmin });
  }),
}));
vi.mock('../../../lib/services/logger.js', () => ({ default: { info: vi.fn(), error: vi.fn() } }));

const { provisionUser } = await import('../../../lib/services/oidc/oidcUsers.js');
const { upsertUser } = await import('../../../lib/services/storage/userStorage.js');

const CONFIG = { adminGroup: 'fredy-admins' };

beforeEach(() => {
  users.length = 0;
  upsertUser.mockClear();
});

describe('OIDC user mapping', () => {
  it('creates a user on first sign-in, with a random password and admin from the group', async () => {
    const user = await provisionUser({ username: 'linus', groups: ['fredy-admins'] }, CONFIG);
    expect(user).toMatchObject({ username: 'linus', isAdmin: true });
    const { password } = upsertUser.mock.calls[0][0];
    // Never the empty password, which the password form would accept.
    expect(typeof password).toBe('string');
    expect(password.length).toBeGreaterThanOrEqual(32);
  });

  it('creates a non-admin for a user outside the admin group', async () => {
    expect(await provisionUser({ username: 'guest', groups: ['family'] }, CONFIG)).toMatchObject({ isAdmin: false });
  });

  it('demotes an admin removed from the group, and promotes one added, on the next sign-in', async () => {
    users.push({ id: 'u1', username: 'linus', isAdmin: true });
    expect(await provisionUser({ username: 'linus', groups: [] }, CONFIG)).toMatchObject({ id: 'u1', isAdmin: false });
    expect(users[0].isAdmin).toBe(false);
    expect(await provisionUser({ username: 'linus', groups: ['fredy-admins'] }, CONFIG)).toMatchObject({
      isAdmin: true,
    });
    expect(users[0].isAdmin).toBe(true);
    // The existing account is reused, never re-created, and its password left alone.
    expect(users).toHaveLength(1);
    expect(upsertUser.mock.calls.every(([args]) => args.password === undefined)).toBe(true);
  });

  it('leaves admin rights alone when no admin group is configured', async () => {
    users.push({ id: 'u1', username: 'linus', isAdmin: true });
    expect(await provisionUser({ username: 'linus', groups: [] }, { adminGroup: null })).toMatchObject({
      isAdmin: true,
    });
    expect(upsertUser).not.toHaveBeenCalled();
  });

  it('maps by exact name and refuses one that exists only in another spelling', async () => {
    users.push({ id: 'u1', username: 'Linus', isAdmin: false });
    await expect(provisionUser({ username: 'linus', groups: [] }, CONFIG)).rejects.toThrow(/differing only in case/);
    expect(users).toHaveLength(1);
  });

  it.each([null, '', '   ', 'x'.repeat(65), 'evil\nname'])('refuses the unusable user name %j', async (username) => {
    await expect(provisionUser({ username, groups: [] }, CONFIG)).rejects.toThrow(/preferred_username/);
  });
});
