/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

/**
 * Map an OIDC identity onto a Fredy account: by exact `preferred_username`, created on first
 * sign-in, admin rights synced from the admin group on every sign-in.
 */

import { randomBytes } from 'node:crypto';
import * as userStorage from '../storage/userStorage.js';
import logger from '../logger.js';

/** Longest user name accepted from the IdP. */
const MAX_USERNAME_LENGTH = 64;

/**
 * Find or create the Fredy user for an identity, and bring its admin flag in line with the IdP.
 *
 * - Matched exactly, like the proxy sign-in: folding case would hand an account to a different
 *   person of the IdP. A name that exists only in another spelling is refused rather than created
 *   a second time, since Fredy's user form treats those as the same name.
 * - A new account gets a long random password nobody knows. `upsertUser` without one would store
 *   the hash of the empty string, and the password form would then let anybody in with nothing.
 * - With an admin group configured, membership decides `isAdmin` on every sign-in, so removing
 *   somebody from the group demotes them at their next sign-in. Without one, admin rights are
 *   left as they are and new accounts are not admins.
 *
 * @param {import('./oidcClient.js').OidcIdentity} identity
 * @param {import('./oidcConfig.js').OidcConfig} config
 * @returns {Promise<{id: string, username: string, isAdmin: boolean}>}
 * @throws {Error} When the identity carries no usable user name, or it clashes with another spelling.
 */
export async function provisionUser(identity, config) {
  const username = identity.username?.trim() ?? '';
  if (username === '' || username.length > MAX_USERNAME_LENGTH || /[\p{Cc}]/u.test(username)) {
    throw new Error('the IdP sent no usable preferred_username');
  }
  const wantsAdmin = config.adminGroup == null ? null : identity.groups.includes(config.adminGroup);

  const existing = userStorage.getUserByUsername(username);
  if (existing == null) {
    if (userStorage.getUsersByUsernameIgnoringCase(username).length > 0) {
      throw new Error(`a Fredy user differing only in case from "${username}" exists`);
    }
    await userStorage.upsertUser({
      username,
      password: randomBytes(32).toString('base64url'),
      isAdmin: wantsAdmin === true,
    });
    const created = userStorage.getUserByUsername(username);
    logger.info(`Created Fredy user ${JSON.stringify(username)} on first OIDC sign-in (admin: ${created.isAdmin}).`);
    return created;
  }

  if (wantsAdmin != null && wantsAdmin !== existing.isAdmin) {
    await userStorage.upsertUser({ userId: existing.id, username: existing.username, isAdmin: wantsAdmin });
    logger.info(
      `OIDC group sync: ${JSON.stringify(existing.username)} is ${wantsAdmin ? 'now' : 'no longer'} an admin.`,
    );
    return { ...existing, isAdmin: wantsAdmin };
  }
  return existing;
}
