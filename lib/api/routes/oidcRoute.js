/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

/**
 * OpenID Connect sign-in routes (fork-only, see doc/oidc.md), registered under `/api/login/oidc`:
 *
 * - `GET /config`   public: whether the login page shows the SSO button and the password form.
 * - `GET /start`    redirects the browser to the IdP; PKCE verifier, state and nonce go to the session.
 *                   An optional `returnTo` (MCP OAuth authorization only) is where the callback ends.
 * - `GET /callback` the redirect URI: validates the answer, maps the user, starts Fredy's session.
 *
 * Every route answers 404 while OIDC is not configured. Sign-out is Fredy's own `POST
 * /api/login/logout`, which destroys the session.
 */

import { getOidcConfig, isPasswordLoginDisabled } from '../../services/oidc/oidcConfig.js';
import { beginLogin, completeLogin } from '../../services/oidc/oidcClient.js';
import { provisionUser } from '../../services/oidc/oidcUsers.js';
import * as userStorage from '../../services/storage/userStorage.js';
import { getSettings } from '../../services/storage/settingsStorage.js';
import logger from '../../services/logger.js';
import { startSession } from '../security.js';
import { createWindowLimiter, getClientIp } from '../rateLimiter.js';

/** Where the browser lands after a failed sign-in; the login page reads the flag and says so. */
const FAILED_LOGIN = '/#/login?sso=failed';

/**
 * Where a sign-in may return to afterwards: the MCP OAuth authorization page, the one target the
 * password form honours too (`Login.jsx`). Anything else is ignored, so this is no open redirect.
 *
 * @param {unknown} value
 * @returns {string|null}
 */
export function safeReturnTo(value) {
  return typeof value === 'string' && value.startsWith('/api/oauth/authorize?') ? value : null;
}

/** Sign-in starts per address and window. Each one costs a request to the IdP. */
const MAX_STARTS = 30;
const startLimiter = createWindowLimiter(15 * 60 * 1000);

/** Every route that signs in with, or sets, a password. */
const PASSWORD_ROUTES = new Set(['/api/login', '/api/login/reset-code', '/api/login/reset-password']);

/**
 * Server-wide `onRequest` hook: with `FREDY_OIDC_DISABLE_PASSWORD_LOGIN` set, refuse password
 * sign-in and the console reset-code flow (which would set a password nobody may use). Passkeys,
 * OIDC and the reverse-proxy sign-in are untouched. Registered in `api.js` rather than inside the
 * login routes, so upstream's login code carries no fork changes.
 *
 * @param {import('fastify').FastifyRequest} request
 * @param {import('fastify').FastifyReply} reply
 * @returns {Promise<void>}
 */
export async function passwordLoginGuard(request, reply) {
  // Fastify serves a prefixed `/` route under both `/api/login` and `/api/login/`.
  const route = String(request.routeOptions?.url ?? '').replace(/\/+$/, '');
  if (request.method !== 'POST' || !PASSWORD_ROUTES.has(route)) return;
  if (!isPasswordLoginDisabled()) return;
  return reply.code(403).send({ code: 'password-login-disabled' });
}

/**
 * @param {import('fastify').FastifyInstance} fastify
 * @param {{config?: () => (import('../../services/oidc/oidcConfig.js').OidcConfig|null)}} [options]
 *   `config` replaces the environment for tests.
 * @returns {Promise<void>}
 */
export default async function oidcPlugin(fastify, options = {}) {
  const configOf = options.config ?? getOidcConfig;
  // Parsed now, so a partial or invalid configuration stops the server at boot.
  const initial = configOf();
  if (initial != null) {
    logger.info(
      `OIDC sign-in enabled for ${initial.issuer}${initial.disablePasswordLogin ? ', password sign-in disabled' : ''}.`,
    );
  }

  fastify.get('/config', async () => {
    const config = configOf();
    return config == null || (await getSettings()).demoMode
      ? { enabled: false, passwordLogin: true }
      : { enabled: true, passwordLogin: !config.disablePasswordLogin, label: config.buttonLabel };
  });

  fastify.get('/start', async (request, reply) => {
    const config = configOf();
    if (config == null) return reply.code(404).send();
    if (startLimiter.hit(`oidc-start:${getClientIp(request)}`, MAX_STARTS)) return reply.code(429).send();
    // The demo's visitors share one account and must not be able to reach it through an IdP.
    if ((await getSettings()).demoMode) return reply.code(403).send();
    try {
      const { url, pending } = await beginLogin(config);
      request.session.oidc = { ...pending, returnTo: safeReturnTo(request.query?.returnTo) };
      return reply.redirect(url.href, 302);
    } catch (error) {
      logger.error(`OIDC sign-in could not start: ${error.message}`);
      return reply.redirect(FAILED_LOGIN, 302);
    }
  });

  fastify.get('/callback', async (request, reply) => {
    const config = configOf();
    if (config == null) return reply.code(404).send();
    // One attempt, one callback: the pending login is gone whatever happens next, so a replayed
    // callback finds nothing to complete.
    const pending = request.session?.oidc;
    if (request.session != null) delete request.session.oidc;
    const ip = getClientIp(request);
    try {
      const query = request.url.includes('?') ? request.url.slice(request.url.indexOf('?')) : '';
      const identity = await completeLogin(config, query, pending);
      const user = await provisionUser(identity, config);
      await startSession(request, user.id);
      userStorage.setLastLoginToNow({ userId: user.id });
      logger.info(`User ${JSON.stringify(user.username)} signed in with OIDC. Used IP: ${ip}`);
      return reply.redirect(safeReturnTo(pending?.returnTo) ?? '/', 302);
    } catch (error) {
      // The reason names the failed check (state, nonce, issuer, ...), never a token or a code.
      // openid-client puts the IdP's OAuth error code (invalid_client, invalid_grant, ...) on `.error`.
      const code = typeof error?.error === 'string' ? ` (${error.error})` : '';
      logger.error(`OIDC sign-in refused: ${error.message}${code}. Used IP: ${ip}`);
      return reply.redirect(FAILED_LOGIN, 302);
    }
  });
}
