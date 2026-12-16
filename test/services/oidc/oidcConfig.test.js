/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

import { describe, expect, it } from 'vitest';
import { readOidcConfig } from '../../../lib/services/oidc/oidcConfig.js';

const FULL = {
  FREDY_OIDC_ISSUER: 'https://login.example.net',
  FREDY_OIDC_CLIENT_ID: 'fredy',
  FREDY_OIDC_CLIENT_SECRET: 'secret',
  FREDY_OIDC_REDIRECT_URI: 'https://fredy.example.net/api/login/oidc/callback',
};

describe('OIDC configuration', () => {
  it('is off by default', () => {
    expect(readOidcConfig({})).toBeNull();
  });

  it('refuses a partial configuration instead of silently staying off', () => {
    expect(() => readOidcConfig({ FREDY_OIDC_ISSUER: FULL.FREDY_OIDC_ISSUER })).toThrow(/FREDY_OIDC_CLIENT_ID/);
  });

  it('applies defaults and always requests openid', () => {
    expect(readOidcConfig({ ...FULL, FREDY_OIDC_SCOPES: 'profile groups' })).toMatchObject({
      scope: 'openid profile groups',
      groupsClaim: 'groups',
      adminGroup: null,
      disablePasswordLogin: false,
      buttonLabel: 'Sign in with SSO',
    });
  });

  it('reads the admin group and the password switch', () => {
    const config = readOidcConfig({
      ...FULL,
      FREDY_OIDC_ADMIN_GROUP: 'fredy-admins',
      FREDY_OIDC_DISABLE_PASSWORD_LOGIN: 'true',
    });
    expect(config.adminGroup).toBe('fredy-admins');
    expect(config.disablePasswordLogin).toBe(true);
  });

  it.each([
    ['FREDY_OIDC_ISSUER', 'http://login.example.net'],
    ['FREDY_OIDC_REDIRECT_URI', 'http://fredy.example.net/api/login/oidc/callback'],
    ['FREDY_OIDC_REDIRECT_URI', 'https://fredy.example.net/somewhere-else'],
    ['FREDY_OIDC_ISSUER', 'not a url'],
  ])('rejects %s=%s', (name, value) => {
    expect(() => readOidcConfig({ ...FULL, [name]: value })).toThrow(name);
  });

  it('allows plain http on localhost for local testing', () => {
    expect(
      readOidcConfig({
        ...FULL,
        FREDY_OIDC_ISSUER: 'http://localhost:9091',
        FREDY_OIDC_REDIRECT_URI: 'http://localhost:9998/api/login/oidc/callback',
      }),
    ).not.toBeNull();
  });
});
