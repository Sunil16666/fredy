/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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

  describe('client secret from a file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'fredy-oidc-'));
    let n = 0;
    const file = (content) => {
      const path = join(dir, `secret-${++n}`);
      writeFileSync(path, content);
      return path;
    };
    const WITHOUT_SECRET = { ...FULL, FREDY_OIDC_CLIENT_SECRET: '' };

    it('reads it, without the trailing line break', () => {
      const config = readOidcConfig({ ...WITHOUT_SECRET, FREDY_OIDC_CLIENT_SECRET_FILE: file('s3cret-from-file\n') });
      expect(config.clientSecret).toBe('s3cret-from-file');
    });

    it('refuses both at once', () => {
      expect(() => readOidcConfig({ ...FULL, FREDY_OIDC_CLIENT_SECRET_FILE: file('x') })).toThrow(/not both/);
    });

    it('refuses a missing or empty file at startup', () => {
      expect(() => readOidcConfig({ ...WITHOUT_SECRET, FREDY_OIDC_CLIENT_SECRET_FILE: join(dir, 'nope') })).toThrow(
        /cannot be read \(ENOENT\)/,
      );
      expect(() => readOidcConfig({ ...WITHOUT_SECRET, FREDY_OIDC_CLIENT_SECRET_FILE: file('\n') })).toThrow(/empty/);
    });

    it('names the file alternative when the secret is missing', () => {
      expect(() => readOidcConfig(WITHOUT_SECRET)).toThrow(
        /FREDY_OIDC_CLIENT_SECRET \(or FREDY_OIDC_CLIENT_SECRET_FILE\)/,
      );
    });
  });
});
