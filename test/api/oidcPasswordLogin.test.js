/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import Fastify from 'fastify';
import fastifyCookie from '@fastify/cookie';
import fastifySession from '@fastify/session';
import * as hasher from '../../lib/services/security/hash.js';

/**
 * `FREDY_OIDC_DISABLE_PASSWORD_LOGIN` through real Fastify: the server-wide guard in front of
 * upstream's unmodified login routes. Refused with OIDC on and the switch set (password sign-in and
 * the reset-code flow), untouched otherwise, so local sign-in keeps working while OIDC is off.
 */

const OIDC_ENV = {
  FREDY_OIDC_ISSUER: 'https://login.example.net',
  FREDY_OIDC_CLIENT_ID: 'fredy',
  FREDY_OIDC_CLIENT_SECRET: 'secret',
  FREDY_OIDC_REDIRECT_URI: 'https://fredy.example.net/api/login/oidc/callback',
};

let app;

async function buildApp(env) {
  vi.resetModules();
  for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
  const password = await hasher.hash('correct horse');
  vi.doMock('../../lib/services/storage/userStorage.js', () => ({
    getUserWithSecretsForLogin: (name) => (name === 'alice' ? { id: 'u1', username: 'alice', password } : null),
    getUser: () => null,
    setLastLoginToNow: vi.fn(),
    updatePasswordHash: vi.fn(),
  }));
  vi.doMock('../../lib/services/storage/passkeyStorage.js', () => ({ getPasskeyOfUser: () => null }));
  vi.doMock('../../lib/services/storage/settingsStorage.js', () => ({ getSettings: async () => ({}) }));
  vi.doMock('../../lib/services/tracking/Tracker.js', () => ({ trackDemoAccessed: vi.fn(), trackPoi: vi.fn() }));
  vi.doMock('../../lib/services/logger.js', () => ({ default: { error: vi.fn(), info: vi.fn(), warn: vi.fn() } }));
  const { default: loginPlugin } = await import('../../lib/api/routes/loginRoute.js');
  const { passwordLoginGuard } = await import('../../lib/api/routes/oidcRoute.js');

  app = Fastify();
  await app.register(fastifyCookie);
  await app.register(fastifySession, {
    secret: 'a-test-secret-that-is-at-least-32-chars',
    cookie: { secure: false },
    saveUninitialized: false,
  });
  app.addHook('onRequest', passwordLoginGuard);
  await app.register(loginPlugin, { prefix: '/api/login' });
  await app.ready();
}

const post = (url, payload) => app.inject({ method: 'POST', url, payload });
const signIn = (url = '/api/login') => post(url, { username: 'alice', password: 'correct horse' });

afterEach(async () => {
  await app?.close();
  vi.unstubAllEnvs();
});

describe('password sign-in with OIDC', () => {
  it('works as before while OIDC is off', async () => {
    await buildApp({});
    expect((await signIn()).statusCode).toBe(200);
  });

  it('works alongside OIDC unless switched off', async () => {
    await buildApp(OIDC_ENV);
    expect((await signIn()).statusCode).toBe(200);
  });

  it('is refused, even with the right password, when OIDC switches it off', async () => {
    await buildApp({ ...OIDC_ENV, FREDY_OIDC_DISABLE_PASSWORD_LOGIN: 'true' });
    for (const url of ['/api/login', '/api/login/']) {
      const answer = await signIn(url);
      expect(answer.statusCode, url).toBe(403);
      expect(answer.json()).toEqual({ code: 'password-login-disabled' });
    }
  });

  it('refuses the console reset-code flow too, which would only set an unusable password', async () => {
    await buildApp({ ...OIDC_ENV, FREDY_OIDC_DISABLE_PASSWORD_LOGIN: 'true' });
    expect((await post('/api/login/reset-code', { username: 'alice' })).statusCode).toBe(403);
    expect(
      (await post('/api/login/reset-password', { username: 'alice', code: '123456', password: 'new password 1' }))
        .statusCode,
    ).toBe(403);
  });

  it('ignores the switch when OIDC itself is not configured, so nobody is locked out', async () => {
    await buildApp({ FREDY_OIDC_DISABLE_PASSWORD_LOGIN: 'true' });
    expect((await signIn()).statusCode).toBe(200);
  });
});
