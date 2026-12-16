/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

/**
 * The OpenID Connect relying party: authorization code flow with PKCE, state and nonce, all
 * generated and validated by `openid-client` (discovery checks the issuer, the code grant checks
 * state, nonce, issuer, audience, signature and expiry of the ID token). Nothing here parses a JWT.
 */

import * as client from 'openid-client';

/** How long a started sign-in may take at the IdP before its callback is refused. */
export const PENDING_TTL_MS = 10 * 60 * 1000;

/**
 * @typedef {Object} PendingLogin What the session holds between the redirect and the callback.
 * @property {string} codeVerifier
 * @property {string} state
 * @property {string} nonce
 * @property {number} createdAt
 */

/**
 * @typedef {Object} OidcIdentity
 * @property {string} subject The `sub` claim.
 * @property {string|null} username `preferred_username`, as the IdP vouches for it.
 * @property {string[]} groups The configured groups claim, as strings.
 */

/** @type {Map<string, Promise<client.Configuration>>} */
const discovered = new Map();

/**
 * The discovered client configuration for an issuer, fetched once per process. A failed discovery
 * is forgotten so the next sign-in retries (the IdP may simply have been down at boot).
 *
 * @param {import('./oidcConfig.js').OidcConfig} config
 * @returns {Promise<client.Configuration>}
 */
function configurationFor(config) {
  const key = `${config.issuer}\n${config.clientId}`;
  let pending = discovered.get(key);
  if (pending == null) {
    const issuer = new URL(config.issuer);
    pending = client.discovery(issuer, config.clientId, undefined, client.ClientSecretBasic(config.clientSecret), {
      // Only reachable for an http issuer on localhost, which readOidcConfig allows for local testing.
      execute: issuer.protocol === 'http:' ? [client.allowInsecureRequests] : [],
    });
    pending.catch(() => discovered.delete(key));
    discovered.set(key, pending);
  }
  return pending;
}

/**
 * Start a sign-in: the IdP URL to send the browser to, and what to keep in the session for the
 * callback. Fresh PKCE verifier, state and nonce for every attempt.
 *
 * @param {import('./oidcConfig.js').OidcConfig} config
 * @returns {Promise<{url: URL, pending: PendingLogin}>}
 */
export async function beginLogin(config) {
  const configuration = await configurationFor(config);
  const codeVerifier = client.randomPKCECodeVerifier();
  const state = client.randomState();
  const nonce = client.randomNonce();
  const url = client.buildAuthorizationUrl(configuration, {
    redirect_uri: config.redirectUri,
    scope: config.scope,
    code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
    code_challenge_method: 'S256',
    state,
    nonce,
  });
  return { url, pending: { codeVerifier, state, nonce, createdAt: Date.now() } };
}

/**
 * Finish a sign-in from the IdP's redirect.
 *
 * The callback URL is rebuilt from the configured redirect URI plus the query the browser brought,
 * never from the request's Host header. Groups and the user name are taken from the userinfo
 * response (whose `sub` must match the ID token's) and fall back to the ID token: IdPs differ in
 * which of the two carries them, Authelia by default only puts them in userinfo.
 *
 * @param {import('./oidcConfig.js').OidcConfig} config
 * @param {string} query The raw query string of the callback request, with or without `?`.
 * @param {PendingLogin|undefined|null} pending From the session; consumed by the caller.
 * @param {number} [now] Current time, for tests.
 * @returns {Promise<OidcIdentity>}
 * @throws {Error} On any failed check: missing or expired attempt, IdP error, state/nonce/issuer
 *   mismatch, bad token.
 */
export async function completeLogin(config, query, pending, now = Date.now()) {
  if (pending == null || typeof pending.codeVerifier !== 'string') throw new Error('no sign-in in progress');
  if (!(now - pending.createdAt <= PENDING_TTL_MS)) throw new Error('the sign-in attempt expired');

  const configuration = await configurationFor(config);
  const currentUrl = new URL(config.redirectUri);
  currentUrl.search = String(query ?? '');
  const tokens = await client.authorizationCodeGrant(configuration, currentUrl, {
    pkceCodeVerifier: pending.codeVerifier,
    expectedState: pending.state,
    expectedNonce: pending.nonce,
    idTokenExpected: true,
  });
  const idClaims = tokens.claims();
  if (idClaims == null) throw new Error('the IdP returned no ID token');

  // Skipped only for an IdP that publishes no userinfo endpoint. A failing or mismatched userinfo
  // answer still fails the sign-in: falling back would ignore a `sub` that does not match.
  let userinfo = {};
  if (typeof tokens.access_token === 'string' && configuration.serverMetadata().userinfo_endpoint) {
    userinfo = await client.fetchUserInfo(configuration, tokens.access_token, idClaims.sub);
  }
  const claim = (name) => userinfo[name] ?? idClaims[name];
  const username = claim('preferred_username');
  const groups = claim(config.groupsClaim);
  return {
    subject: idClaims.sub,
    username: typeof username === 'string' ? username : null,
    groups: Array.isArray(groups) ? groups.filter((group) => typeof group === 'string') : [],
  };
}

/** Forget discovered configurations. For tests. @returns {void} */
export function resetDiscovery() {
  discovered.clear();
}
