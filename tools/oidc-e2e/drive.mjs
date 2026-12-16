/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

// End-to-end OIDC sign-in against a real (throwaway) Authelia, driven like a browser.
// Used by run.sh: NODE_EXTRA_CA_CERTS=<tls.crt> node drive.mjs <username> <password> [--logout]
// Prints the redirect trail and who Fredy says is signed in. No browser, no tokens printed.
const FREDY = 'http://localhost:9998';
const [username, password, ...flags] = process.argv.slice(2);

/** Per-origin cookie jar. */
const jars = new Map();
function cookieHeader(url) {
  return [...(jars.get(new URL(url).host) ?? new Map())].map(([k, v]) => `${k}=${v}`).join('; ');
}
function keep(url, response) {
  const host = new URL(url).host;
  const jar = jars.get(host) ?? new Map();
  for (const line of response.headers.getSetCookie()) {
    const [pair] = line.split(';');
    const i = pair.indexOf('=');
    jar.set(pair.slice(0, i), pair.slice(i + 1));
  }
  jars.set(host, jar);
}
async function go(url, init = {}) {
  const response = await fetch(url, {
    ...init,
    redirect: 'manual',
    headers: { ...(init.headers ?? {}), cookie: cookieHeader(url) },
  });
  keep(url, response);
  return response;
}
const trail = [];
/** Follow redirects until one points at `stopAt` (not requested) or a non-redirect answer. */
async function follow(url, stopAt) {
  for (let hop = 0; hop < 15; hop++) {
    if (stopAt && url.startsWith(stopAt)) return { url };
    const response = await go(url);
    trail.push(`${response.status} ${new URL(url).host}${new URL(url).pathname}`);
    const location = response.headers.get('location');
    if (response.status < 300 || response.status >= 400 || !location) return { url, response };
    url = new URL(location, url).href;
  }
  throw new Error('too many redirects');
}

// 1. Fredy -> Authelia authorize -> Authelia login portal
const start = await go(`${FREDY}/api/login/oidc/start`);
const authorize = start.headers.get('location');
trail.push(`${start.status} fredy /api/login/oidc/start -> ${new URL(authorize).host}`);
const atPortal = await follow(authorize, null);
const portal = new URL(atPortal.url);

// 2. First factor at Authelia, as its portal does, carrying the OIDC flow it was handed.
const login = await go(`${portal.origin}/api/firstfactor`, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({
    username,
    password,
    keepMeLoggedIn: false,
    flow: portal.searchParams.get('flow') ?? undefined,
    flowID: portal.searchParams.get('flow_id') ?? undefined,
    targetURL: portal.searchParams.get('rd') ?? undefined,
  }),
});
const loginBody = await login.json().catch(() => ({}));
trail.push(`${login.status} authelia /api/firstfactor ${loginBody.status}`);
if (login.status !== 200) throw new Error(`first factor refused: ${JSON.stringify(loginBody)}`);

// 3. Back through authorize (implicit consent) to Fredy's callback, then into Fredy.
const next = loginBody.data?.redirect ?? authorize;
const toCallback = await follow(next, `${FREDY}/api/login/oidc/callback`);
if (!toCallback.url.startsWith(`${FREDY}/api/login/oidc/callback`)) {
  throw new Error(`never reached the callback; ended at ${toCallback.url}`);
}
const callbackQuery = Object.fromEntries(new URL(toCallback.url).searchParams);
const callback = await go(toCallback.url);
trail.push(`${callback.status} fredy /api/login/oidc/callback -> ${callback.headers.get('location')}`);

const me = await (await go(`${FREDY}/api/login/user`)).json();
const result = {
  trail,
  callbackParams: Object.keys(callbackQuery),
  signedInAs: me,
};
if (flags.includes('--logout')) {
  const out = await go(`${FREDY}/api/login/logout`, { method: 'POST' });
  result.logout = out.status;
  result.afterLogout = await (await go(`${FREDY}/api/login/user`)).json();
}
process.stdout.write(`${JSON.stringify(result, null, 1)}\n`);
