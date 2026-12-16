/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Fastify from 'fastify';
import fastifyCookie from '@fastify/cookie';
import fastifySession from '@fastify/session';

/**
 * The OIDC routes end to end against a mocked identity provider: real Fastify, real session
 * plugin and cookies, real openid-client. Only the IdP's HTTP answers are faked, and the fake
 * checks PKCE itself, so a missing or wrong code_verifier fails like it would at a real IdP.
 */

const users = [];
const links = new Map();
vi.mock('../../lib/services/oidc/oidcIdentityStorage.js', () => ({
  findLinkedUserId: (issuer, subject) => links.get(`${issuer}|${subject}`) ?? null,
  isLinked: (userId) => [...links.values()].includes(userId),
  link: (issuer, subject, userId) => links.set(`${issuer}|${subject}`, userId),
}));
vi.mock('../../lib/services/storage/userStorage.js', () => ({
  ADMIN_USERNAME: 'admin',
  getUsers: () => users,
  getUser: (id) => users.find((u) => u.id === id) ?? null,
  getUserByUsername: (name) => {
    const user = users.find((u) => u.username === name);
    return user ? { id: user.id, username: user.username, isAdmin: user.isAdmin } : null;
  },
  getUsersByUsernameIgnoringCase: (name) => users.filter((u) => u.username.toLowerCase() === name.toLowerCase()),
  upsertUser: async ({ userId, username, isAdmin, password }) => {
    const existing = users.find((u) => u.id === userId);
    if (existing) Object.assign(existing, { username, isAdmin: !!isAdmin });
    else users.push({ id: `id-${users.length + 1}`, username, password, isAdmin: !!isAdmin });
  },
  setLastLoginToNow: vi.fn(),
}));
const settings = { demoMode: false };
vi.mock('../../lib/services/storage/settingsStorage.js', () => ({ getSettings: async () => settings }));
vi.mock('../../lib/services/logger.js', () => ({ default: { info: vi.fn(), error: vi.fn(), warn: vi.fn() } }));

const { default: oidcPlugin } = await import('../../lib/api/routes/oidcRoute.js');
const { resetDiscovery } = await import('../../lib/services/oidc/oidcClient.js');
const { default: logger } = await import('../../lib/services/logger.js');

const ISSUER = 'https://idp.test';
const CONFIG = {
  issuer: ISSUER,
  clientId: 'fredy',
  clientSecret: 'client-secret',
  redirectUri: 'https://fredy.test/api/login/oidc/callback',
  scope: 'openid profile email groups',
  groupsClaim: 'groups',
  adminGroup: 'fredy-admins',
  disablePasswordLogin: false,
  buttonLabel: 'Sign in with Authelia',
};

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };
const b64 = (value) => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');

/** @returns {string} An RS256 ID token signed by the fake IdP. */
function idToken(claims) {
  const now = Math.floor(Date.now() / 1000);
  const body = `${b64({ alg: 'RS256', kid: 'k1', typ: 'JWT' })}.${b64({
    iss: ISSUER,
    aud: CONFIG.clientId,
    sub: 'subject-1',
    iat: now,
    exp: now + 300,
    ...claims,
  })}`;
  return `${body}.${sign('sha256', Buffer.from(body), privateKey).toString('base64url')}`;
}

/** What the fake IdP will answer, per test. */
let idp;
const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function fakeIdp(url, init) {
  const { pathname } = new URL(String(url));
  if (pathname === '/.well-known/openid-configuration') {
    idp.discoveries += 1;
    return json({
      issuer: idp.metadataIssuer ?? ISSUER,
      authorization_endpoint: `${ISSUER}/authorize`,
      token_endpoint: `${ISSUER}/token`,
      ...(idp.noUserinfo ? {} : { userinfo_endpoint: `${ISSUER}/userinfo` }),
      jwks_uri: `${ISSUER}/jwks`,
      id_token_signing_alg_values_supported: ['RS256'],
      code_challenge_methods_supported: ['S256'],
    });
  }
  if (pathname === '/jwks') return json({ keys: [jwk] });
  if (pathname === '/token') {
    const body = new URLSearchParams(String(init.body));
    // client_secret_basic: Base64 of the form-urlencoded id and secret (RFC 6749 2.3.1).
    const basic = new Headers(init.headers).get('authorization') ?? '';
    const [id, secret] = Buffer.from(basic.replace(/^Basic /, ''), 'base64')
      .toString()
      .split(':')
      .map(decodeURIComponent);
    const verifierOk =
      createHash('sha256')
        .update(body.get('code_verifier') ?? '')
        .digest('base64url') === idp.codeChallenge;
    if (id !== CONFIG.clientId || secret !== CONFIG.clientSecret || body.get('code') !== 'the-code' || !verifierOk) {
      return json({ error: 'invalid_grant' }, 400);
    }
    return json({
      access_token: 'access-token',
      token_type: 'Bearer',
      expires_in: 300,
      id_token: idToken({ nonce: idp.nonce, ...idp.idTokenClaims }),
    });
  }
  if (pathname === '/userinfo') {
    return json({ sub: 'subject-1', preferred_username: 'linus', groups: ['fredy-admins'], ...idp.userinfo });
  }
  throw new Error(`unexpected IdP request ${url}`);
}

let app;
beforeEach(async () => {
  users.length = 0;
  links.clear();
  settings.demoMode = false;
  idp = { discoveries: 0, idTokenClaims: {}, userinfo: {} };
  resetDiscovery();
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url, init) => fakeIdp(url, init)),
  );

  app = Fastify();
  await app.register(fastifyCookie);
  await app.register(fastifySession, {
    secret: 'a-test-secret-that-is-at-least-32-chars',
    cookieName: 'fredy-admin-session',
    cookie: { secure: false, sameSite: 'lax', httpOnly: true },
    saveUninitialized: false,
  });
  app.get('/whoami', async (request) => ({ user: request.session.currentUser ?? null }));
  await app.register(oidcPlugin, { prefix: '/api/login/oidc', config: () => ('config' in idp ? idp.config : CONFIG) });
  await app.ready();
});
afterEach(async () => {
  await app.close();
  vi.unstubAllGlobals();
});

/** Merge Set-Cookie answers into one Cookie header, as a browser would. */
function jar() {
  const cookies = new Map();
  return {
    take(response) {
      for (const line of [response.headers['set-cookie'] ?? []].flat()) {
        const [pair] = line.split(';');
        const [name, value] = pair.split('=');
        cookies.set(name, value);
      }
    },
    get header() {
      return [...cookies].map(([name, value]) => `${name}=${value}`).join('; ');
    },
  };
}

/**
 * Start a sign-in and return what the browser would carry to the IdP and back.
 * @returns {Promise<{cookies: ReturnType<typeof jar>, authorize: URL}>}
 */
async function start(query = '') {
  const cookies = jar();
  const response = await app.inject({ method: 'GET', url: `/api/login/oidc/start${query}` });
  expect(response.statusCode).toBe(302);
  cookies.take(response);
  const authorize = new URL(response.headers.location);
  idp.nonce = authorize.searchParams.get('nonce');
  idp.codeChallenge = authorize.searchParams.get('code_challenge');
  return { cookies, authorize };
}

async function callback(cookies, query) {
  const response = await app.inject({
    method: 'GET',
    url: `/api/login/oidc/callback?${new URLSearchParams(query)}`,
    headers: { cookie: cookies.header },
  });
  cookies.take(response);
  return response;
}

async function whoami(cookies) {
  return (await app.inject({ method: 'GET', url: '/whoami', headers: { cookie: cookies.header } })).json().user;
}

describe('OIDC discovery and authorization request', () => {
  it('discovers the IdP and redirects with PKCE (S256), state and nonce', async () => {
    const { authorize } = await start();
    expect(authorize.origin + authorize.pathname).toBe(`${ISSUER}/authorize`);
    expect(Object.fromEntries(authorize.searchParams)).toMatchObject({
      client_id: 'fredy',
      response_type: 'code',
      redirect_uri: CONFIG.redirectUri,
      scope: CONFIG.scope,
      code_challenge_method: 'S256',
    });
    for (const name of ['state', 'nonce', 'code_challenge']) {
      expect(authorize.searchParams.get(name)?.length).toBeGreaterThanOrEqual(43);
    }
    await start();
    expect(idp.discoveries).toBe(1);
  });

  it('refuses an IdP whose metadata names a different issuer', async () => {
    idp.metadataIssuer = 'https://evil.test';
    const response = await app.inject({ method: 'GET', url: '/api/login/oidc/start' });
    expect(response.headers.location).toBe('/#/login?sso=failed');
  });

  it('is invisible while OIDC is not configured', async () => {
    idp.config = null;
    expect((await app.inject({ method: 'GET', url: '/api/login/oidc/start' })).statusCode).toBe(404);
    expect((await app.inject({ method: 'GET', url: '/api/login/oidc/config' })).json()).toEqual({
      enabled: false,
      passwordLogin: true,
    });
  });

  it('tells the login page what to show', async () => {
    idp.config = { ...CONFIG, disablePasswordLogin: true };
    expect((await app.inject({ method: 'GET', url: '/api/login/oidc/config' })).json()).toEqual({
      enabled: true,
      passwordLogin: false,
      label: 'Sign in with Authelia',
    });
  });

  it('stays off on a demo instance', async () => {
    settings.demoMode = true;
    expect((await app.inject({ method: 'GET', url: '/api/login/oidc/start' })).statusCode).toBe(403);
    expect((await app.inject({ method: 'GET', url: '/api/login/oidc/config' })).json().enabled).toBe(false);
  });
});

describe('OIDC callback', () => {
  it('signs in, creates the user and makes the admin group an admin', async () => {
    const { cookies, authorize } = await start();
    const response = await callback(cookies, { code: 'the-code', state: authorize.searchParams.get('state') });
    expect(response.statusCode).toBe(302);
    expect(response.headers.location).toBe('/');
    expect(users).toEqual([expect.objectContaining({ username: 'linus', isAdmin: true })]);
    expect(await whoami(cookies)).toBe(users[0].id);
  });

  it('demotes a user who left the admin group, on the next sign-in', async () => {
    users.push({ id: 'boss', username: 'boss', isAdmin: true }, { id: 'u1', username: 'linus', isAdmin: true });
    idp.userinfo = { groups: ['family'] };
    const { cookies, authorize } = await start();
    await callback(cookies, { code: 'the-code', state: authorize.searchParams.get('state') });
    expect(users[1].isAdmin).toBe(false);
    expect(await whoami(cookies)).toBe('u1');
  });

  it('returns to a waiting MCP authorization, and nowhere else', async () => {
    const authorizeUrl = '/api/oauth/authorize?client_id=claude&state=s';
    let { cookies, authorize } = await start(`?returnTo=${encodeURIComponent(authorizeUrl)}`);
    let response = await callback(cookies, { code: 'the-code', state: authorize.searchParams.get('state') });
    expect(response.headers.location).toBe(authorizeUrl);

    ({ cookies, authorize } = await start(`?returnTo=${encodeURIComponent('https://evil.test/')}`));
    response = await callback(cookies, { code: 'the-code', state: authorize.searchParams.get('state') });
    expect(response.headers.location).toBe('/');
  });

  it('reads name and groups from the ID token when the IdP has no userinfo endpoint', async () => {
    idp.noUserinfo = true;
    idp.idTokenClaims = { preferred_username: 'linus', groups: ['fredy-admins'] };
    const { cookies, authorize } = await start();
    const response = await callback(cookies, { code: 'the-code', state: authorize.searchParams.get('state') });
    expect(response.headers.location).toBe('/');
    expect(users).toEqual([expect.objectContaining({ username: 'linus', isAdmin: true })]);
  });

  it('issues a new session id at sign-in (no session fixation)', async () => {
    const { cookies, authorize } = await start();
    const before = cookies.header;
    await callback(cookies, { code: 'the-code', state: authorize.searchParams.get('state') });
    expect(cookies.header).not.toBe(before);
  });

  it.each([
    ['a wrong state', (state) => ({ code: 'the-code', state: `${state}x` })],
    ['no state', () => ({ code: 'the-code' })],
    ['an IdP error', (state) => ({ error: 'access_denied', state })],
  ])('refuses %s', async (_label, query) => {
    const { cookies, authorize } = await start();
    const response = await callback(cookies, query(authorize.searchParams.get('state')));
    expect(response.headers.location).toBe('/#/login?sso=failed');
    expect(await whoami(cookies)).toBeNull();
    expect(users).toHaveLength(0);
  });

  it.each([
    ['a wrong nonce', { nonce: 'not-the-nonce' }],
    ['a different issuer', { iss: 'https://evil.test' }],
    ['a different audience', { aud: 'someone-else' }],
    ['an expired token', { exp: Math.floor(Date.now() / 1000) - 3600 }],
  ])('refuses an ID token with %s', async (_label, claims) => {
    idp.idTokenClaims = claims;
    const { cookies, authorize } = await start();
    const response = await callback(cookies, { code: 'the-code', state: authorize.searchParams.get('state') });
    expect(response.headers.location).toBe('/#/login?sso=failed');
    expect(await whoami(cookies)).toBeNull();
  });

  it('refuses userinfo for a different subject', async () => {
    idp.userinfo = { sub: 'somebody-else' };
    const { cookies, authorize } = await start();
    const response = await callback(cookies, { code: 'the-code', state: authorize.searchParams.get('state') });
    expect(response.headers.location).toBe('/#/login?sso=failed');
  });

  it('refuses a callback without a started sign-in, and a replayed one', async () => {
    const stranger = jar();
    expect((await callback(stranger, { code: 'the-code', state: 'x' })).headers.location).toBe('/#/login?sso=failed');

    const { cookies, authorize } = await start();
    const query = { code: 'the-code', state: authorize.searchParams.get('state') };
    await callback(cookies, query);
    const signedIn = await whoami(cookies);
    expect(signedIn).not.toBeNull();
    // The same browser replaying it finds the attempt consumed.
    expect((await callback(cookies, query)).headers.location).toBe('/#/login?sso=failed');
    // Replaying the same callback on a fresh browser that started its own sign-in fails on state.
    const other = await start();
    expect((await callback(other.cookies, query)).headers.location).toBe('/#/login?sso=failed');
  });

  it('never logs a token, code or secret', async () => {
    const { cookies, authorize } = await start();
    await callback(cookies, { code: 'the-code', state: `${authorize.searchParams.get('state')}x` });
    const logged = [...logger.info.mock.calls, ...logger.error.mock.calls].flat().join('\n');
    expect(logged).not.toMatch(/the-code|client-secret|access-token/);
  });
});
