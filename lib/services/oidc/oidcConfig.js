/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

/**
 * OpenID Connect sign-in configuration (fork-only feature, see doc/oidc.md).
 *
 * Read from environment variables only, never from the settings table: the client secret then
 * stays out of the database, its backups and every settings response, and the feature needs no
 * admin form. The secret may come from a file instead (`FREDY_OIDC_CLIENT_SECRET_FILE`), for secret
 * managers that mount one (systemd credentials, podman/docker secrets, sops-nix). Off unless
 * issuer, client id, client secret and redirect URI are all set.
 */

import { readFileSync } from 'node:fs';

/**
 * @typedef {Object} OidcConfig
 * @property {string} issuer Issuer URL; discovery reads `<issuer>/.well-known/openid-configuration`.
 * @property {string} clientId
 * @property {string} clientSecret Sent with HTTP Basic (`client_secret_basic`).
 * @property {string} redirectUri Must equal the URI registered at the IdP, ending `/api/login/oidc/callback`.
 * @property {string} scope Space separated; always contains `openid`.
 * @property {string} groupsClaim The claim (ID token or userinfo) listing the user's groups.
 * @property {string|null} adminGroup Members are Fredy admins, everyone else is not. Null: admin
 *   rights are left as they are in Fredy.
 * @property {boolean} disablePasswordLogin Refuse the user name/password form.
 * @property {string} buttonLabel Text of the sign-in button.
 */

/** Callback path the redirect URI must end with, served by `lib/api/routes/oidcRoute.js`. */
export const OIDC_CALLBACK_PATH = '/api/login/oidc/callback';

/**
 * @param {string|undefined} value
 * @returns {boolean}
 */
function truthy(value) {
  return /^(1|true|yes|on)$/i.test(String(value ?? '').trim());
}

/**
 * The client secret, from `FREDY_OIDC_CLIENT_SECRET` or from the file `FREDY_OIDC_CLIENT_SECRET_FILE`
 * names (trailing line break removed). Both at once is refused rather than one silently winning.
 *
 * @param {Record<string, string|undefined>} env
 * @returns {string} Empty when neither is set.
 * @throws {Error} When both are set, or the file cannot be read or is empty.
 */
function clientSecretFrom(env) {
  const direct = (env.FREDY_OIDC_CLIENT_SECRET ?? '').trim();
  const file = (env.FREDY_OIDC_CLIENT_SECRET_FILE ?? '').trim();
  if (file === '') return direct;
  if (direct !== '') throw new Error('Set FREDY_OIDC_CLIENT_SECRET or FREDY_OIDC_CLIENT_SECRET_FILE, not both.');
  let secret;
  try {
    secret = readFileSync(file, 'utf8').replace(/\r?\n$/, '');
  } catch (error) {
    throw new Error(`FREDY_OIDC_CLIENT_SECRET_FILE cannot be read (${error.code ?? error.message}).`);
  }
  if (secret.trim() === '') throw new Error('FREDY_OIDC_CLIENT_SECRET_FILE is empty.');
  return secret;
}

/**
 * Parse the OIDC configuration out of an environment.
 *
 * @param {Record<string, string|undefined>} [env] Defaults to `process.env`.
 * @returns {OidcConfig|null} Null when OIDC is not configured (the default).
 * @throws {Error} When it is partly configured or a value is unusable, so a typo fails startup
 *   loudly instead of silently leaving the instance on password sign-in only.
 */
export function readOidcConfig(env = process.env) {
  const value = (name) => (env[name] ?? '').trim();
  const issuer = value('FREDY_OIDC_ISSUER');
  const clientId = value('FREDY_OIDC_CLIENT_ID');
  const clientSecret = clientSecretFrom(env);
  const redirectUri = value('FREDY_OIDC_REDIRECT_URI');

  const required = {
    FREDY_OIDC_ISSUER: issuer,
    FREDY_OIDC_CLIENT_ID: clientId,
    FREDY_OIDC_CLIENT_SECRET: clientSecret,
    FREDY_OIDC_REDIRECT_URI: redirectUri,
  };
  const missing = Object.keys(required).filter((name) => required[name] === '');
  if (missing.length === 4) return null;
  if (missing.length > 0) {
    const names = missing.map((name) => (name === 'FREDY_OIDC_CLIENT_SECRET' ? `${name} (or ${name}_FILE)` : name));
    throw new Error(`OIDC is partly configured; missing ${names.join(', ')}.`);
  }

  for (const [name, url] of [
    ['FREDY_OIDC_ISSUER', issuer],
    ['FREDY_OIDC_REDIRECT_URI', redirectUri],
  ]) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      throw new Error(`${name} is not a URL.`);
    }
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
    if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && local)) {
      throw new Error(`${name} must use https (http only for localhost).`);
    }
  }
  if (new URL(redirectUri).pathname !== OIDC_CALLBACK_PATH) {
    throw new Error(`FREDY_OIDC_REDIRECT_URI must end with ${OIDC_CALLBACK_PATH}.`);
  }

  const scopes = (value('FREDY_OIDC_SCOPES') || 'openid profile email groups').split(/[\s,]+/).filter(Boolean);
  if (!scopes.includes('openid')) scopes.unshift('openid');

  return {
    issuer,
    clientId,
    clientSecret,
    redirectUri,
    scope: [...new Set(scopes)].join(' '),
    groupsClaim: value('FREDY_OIDC_GROUPS_CLAIM') || 'groups',
    adminGroup: value('FREDY_OIDC_ADMIN_GROUP') || null,
    disablePasswordLogin: truthy(env.FREDY_OIDC_DISABLE_PASSWORD_LOGIN),
    buttonLabel: value('FREDY_OIDC_BUTTON_LABEL') || 'Sign in with SSO',
  };
}

/** @type {OidcConfig|null|undefined} */
let cached;

/**
 * The process's OIDC configuration, parsed once.
 * @returns {OidcConfig|null}
 */
export function getOidcConfig() {
  if (cached === undefined) cached = readOidcConfig();
  return cached;
}

/**
 * Whether the password form is switched off. False whenever OIDC itself is off, so a half-removed
 * configuration can never lock everybody out.
 * @returns {boolean}
 */
export function isPasswordLoginDisabled() {
  return getOidcConfig()?.disablePasswordLogin === true;
}

/** Forget the parsed configuration. For tests. @returns {void} */
export function resetOidcConfig() {
  cached = undefined;
}
