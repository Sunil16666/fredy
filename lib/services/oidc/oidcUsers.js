/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

/**
 * Map an OIDC identity onto a Fredy account: bound to the IdP's `sub` after the first sign-in,
 * picked by exact `preferred_username` the first time, created when there is none, and admin
 * rights synced from the admin group on every sign-in.
 */

import { randomBytes } from 'node:crypto';
import * as userStorage from '../storage/userStorage.js';
import { findLinkedUserId, isLinked, link } from './oidcIdentityStorage.js';
import logger from '../logger.js';

/** Longest user name accepted from the IdP. */
const MAX_USERNAME_LENGTH = 64;

/**
 * @param {string|null} raw
 * @returns {string}
 * @throws {Error} When the IdP sent nothing usable.
 */
function usableUsername(raw) {
  const username = raw?.trim() ?? '';
  if (username === '' || username.length > MAX_USERNAME_LENGTH || /[\p{Cc}]/u.test(username)) {
    throw new Error('the IdP sent no usable preferred_username');
  }
  return username;
}

/**
 * The account an identity signs in to, binding or creating it on the first sign-in.
 *
 * - An identity bound before gets its account, whatever its name at the IdP is now.
 * - Otherwise the account is the one named exactly `preferred_username` (no case folding, like the
 *   proxy sign-in), bound from then on. Never the built-in `admin` account, and never an account
 *   already bound to another identity: those would hand an existing account, possibly an admin,
 *   to whoever gets that name at the IdP.
 * - With no such account one is created, with a long random password nobody knows (`upsertUser`
 *   without one would store the hash of the empty string, which the password form accepts). A
 *   name that exists only in another spelling is refused rather than created a second time.
 *
 * @param {import('./oidcClient.js').OidcIdentity} identity
 * @param {string} issuer
 * @param {boolean} makeAdmin Admin flag for an account created now.
 * @returns {Promise<{id: string, username: string, isAdmin: boolean}>}
 */
async function accountFor(identity, issuer, makeAdmin) {
  const linkedId = findLinkedUserId(issuer, identity.subject);
  if (linkedId != null) {
    const user = userStorage.getUser(linkedId);
    if (user == null) throw new Error('the bound Fredy account no longer exists');
    return { id: user.id, username: user.username, isAdmin: user.isAdmin };
  }

  const username = usableUsername(identity.username);
  const existing = userStorage.getUserByUsername(username);
  if (existing != null) {
    if (existing.username === userStorage.ADMIN_USERNAME) {
      throw new Error(`refusing to bind the built-in "${userStorage.ADMIN_USERNAME}" account to an IdP identity`);
    }
    if (isLinked(existing.id)) {
      throw new Error(`the Fredy account ${JSON.stringify(username)} is bound to a different IdP identity`);
    }
    link(issuer, identity.subject, existing.id);
    logger.info(`Bound the Fredy user ${JSON.stringify(username)} to its IdP identity on first OIDC sign-in.`);
    return existing;
  }

  if (userStorage.getUsersByUsernameIgnoringCase(username).length > 0) {
    throw new Error(`a Fredy user differing only in case from ${JSON.stringify(username)} exists`);
  }
  await userStorage.upsertUser({ username, password: randomBytes(32).toString('base64url'), isAdmin: makeAdmin });
  const created = userStorage.getUserByUsername(username);
  link(issuer, identity.subject, created.id);
  logger.info(`Created Fredy user ${JSON.stringify(username)} on first OIDC sign-in (admin: ${created.isAdmin}).`);
  return created;
}

/**
 * Find, bind or create the Fredy user for an identity, and bring its admin flag in line with the
 * IdP: with an admin group configured, membership decides `isAdmin` on every sign-in, so removing
 * somebody from the group demotes them at their next sign-in - except the last admin, whom no
 * sign-in demotes (the admin form refuses that too). Without a group, admin rights are managed in
 * Fredy and new accounts are not admins.
 *
 * @param {import('./oidcClient.js').OidcIdentity} identity
 * @param {import('./oidcConfig.js').OidcConfig} config
 * @returns {Promise<{id: string, username: string, isAdmin: boolean}>}
 * @throws {Error} When no account may be used for the identity (see {@link accountFor}).
 */
export async function provisionUser(identity, config) {
  if (typeof identity.subject !== 'string' || identity.subject === '') throw new Error('the IdP sent no sub');
  const issuer = new URL(config.issuer).href;
  const wantsAdmin = config.adminGroup == null ? null : identity.groups.includes(config.adminGroup);
  const user = await accountFor(identity, issuer, wantsAdmin === true);

  if (wantsAdmin == null || wantsAdmin === user.isAdmin) return user;
  if (!wantsAdmin && !userStorage.getUsers().some((other) => other.isAdmin && other.id !== user.id)) {
    logger.warn(`OIDC group sync: ${JSON.stringify(user.username)} is the last Fredy admin and stays one.`);
    return user;
  }
  await userStorage.upsertUser({ userId: user.id, username: user.username, isAdmin: wantsAdmin });
  logger.info(`OIDC group sync: ${JSON.stringify(user.username)} is ${wantsAdmin ? 'now' : 'no longer'} an admin.`);
  return { ...user, isAdmin: wantsAdmin };
}
