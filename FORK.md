# Fork notes (Sunil16666/fredy)

This fork carries a small patch stack on top of [orangecoding/fredy](https://github.com/orangecoding/fredy).
It is synced by hand once a month. Nothing here is meant for upstream unless decided otherwise;
never push to `upstream` or open issues/PRs there.

## Branches

| Branch        | What it is                                                                       |
|---------------|----------------------------------------------------------------------------------|
| `master`      | Exact mirror of `upstream/master`. No fork commits, ever.                        |
| `jellystream` | `master` + our patch stack. This is what we run and build.                       |
| `develop`, `chriz/*` | Untouched copies of upstream branches; not used by us.                    |

Remotes: `origin` = this fork, `upstream` = orangecoding/fredy (push URL disabled).

## The patch stack (`git log --oneline master..jellystream`)

| Patch | Why |
|---|---|
| `feat(providers): add Immobiliare.it …` | New provider over Immobiliare's Android API (the website is DataDome-blocked). Also hardens idealista: persisted backoff, request timeout, sale+rent advert lookup, API-first activity probe. |
| `style(tests): normalize copyright header spacing` | Cosmetic, from the original branch. |
| `feat(providers): add House Immobiliare searches` | Local agency (Umbria/Tuscany), plain HTML. |
| `test(immobiliare): validate fresh deployments …` | `tools/validateImmobiliare.js`, the live validation tool. |
| `refactor(providers): page … per job setting` | Adapts both providers to upstream's per-job paging (`pageUrl`, one page per call). |
| `fix(security): stop logging plaintext passwords …` | Upstream logs the submitted password on every failed login. |
| `test(fixtures): let Immobiliare providers own their fixtures` | Fixture recording/routing in `tools/testFixtures/providers/`, keeps shared test files nearly untouched. |
| `ci: …` / `docs: FORK.md` | This file and `.github/workflows/jellystream.yml`. |
| `feat(auth): …OpenID Connect…` + UI + e2e | Native OIDC sign-in (upstream declined it, #368/#511): `lib/services/oidc/`, `lib/api/routes/oidcRoute.js`, `ui/src/views/login/OidcSignIn.jsx`, `tools/oidc-e2e/`. See `doc/oidc.md`. |

Rules for the stack: new code goes into **new files**; hooks into upstream files stay a few lines.
Don't touch README.md (provider counts change every release); document in `doc/` instead.
Never add a numbered migration: upstream's next one would collide with it. A fork table is created
on first use (`CREATE TABLE IF NOT EXISTS`), as `lib/services/oidc/oidcIdentityStorage.js` does.

## Files most likely to conflict

These are upstream files we edit. Expect conflicts here first:

- `lib/services/storage/settingsStorage.js`: `NON_SERIALIZABLE_SETTINGS` (we add `immobiliare_session`,
  `idealista_device_id`, `idealista_api_backoff`). Resolution: union of both lists.
- `test/api/settingsExposure.test.js`: mirrors the list above. Union.
- `lib/provider/idealista.js`, `lib/services/idealista/search.js`, `lib/services/idealista/mobile-api.js`:
  upstream changes idealista often. Keep upstream's structure, re-apply our behaviour (see the
  first patch's diff).
- `test/offlineFixtures.js`: the Immobiliare API block in `buildFetchMock` and one entry in
  `FETCHED_PAGE_HOSTS`.
- `test/services/tracking/priceRange.test.js`, `test/provider/testProvider.json`: one entry each. Union.
- `tools/testFixtures/providers/index.js`: two imports. Union.
- `doc/providers.md`: provider count and the Italy line. Take upstream, re-add our two providers.
- `lib/api/routes/loginRoute.js`: the password-logging fix (one log line).
- `lib/api/api.js`: three OIDC lines (import, `passwordLoginGuard` hook, route registration).
- `ui/src/views/login/Login.jsx`: OIDC import, `useOidcLogin()` call, two `<OidcSignIn>` insertions.
- `package.json`, `yarn.lock`: the `openid-client` dependency. On a lockfile conflict take
  upstream's `yarn.lock` and run `yarn install`.

When upstream changes a provider contract (as with per-job paging in 7ff44152, or fixture modules in
#553), adapt our code to it instead of keeping the old shape: read `AGENTS.md` for the current rules.

## Monthly sync procedure

```bash
cd ~/fredy
git fetch upstream --tags && git fetch origin
git log --oneline master..upstream/master | wc -l       # how far behind

# 1. Mirror master (only ever fast-forwards; refuses if someone committed to it)
git checkout master && git merge --ff-only upstream/master
git push origin master

# 2. Rebase the stack onto the new master (keep a backup ref)
git checkout jellystream
git branch -f jellystream-pre-sync jellystream
git rebase master
#   on conflict: fix, `git add`, `git rebase --continue` (see "Files most likely to conflict")

# 3. Tests
yarn install
yarn format:check && yarn lint
yarn test:offline

# 4. Live check of the Italian providers (low volume, sequential)
node tools/validateImmobiliare.js --output /tmp/immo.json --rounds 1
#   plus one real search + page 2 + one detail for idealista, casa, subito, tecnocasa,
#   tecnorete, houseimmobiliare (ask Claude to run its live check; no parallel runs)

# 4b. OIDC end to end against a throwaway Authelia (Docker, ports 9091/9998 free)
tools/oidc-e2e/run.sh

# 5. Publish
git push --force-with-lease origin jellystream
#   CI (.github/workflows/jellystream.yml) runs format, lint and offline tests on the push, then
#   publishes the image (see "Image").
git branch -D jellystream-pre-sync                     # once CI is green
```

If the rebase goes badly: `git rebase --abort`, or `git reset --hard jellystream-pre-sync`.

## Fork settings on GitHub

- Disabled in the fork with `gh workflow disable`: *Star History* (committed to `master`),
  *Create and publish Docker image* (`docker.yml`, would publish plain upstream as
  `ghcr.io/sunil16666/fredy:latest`), *Pre-Release* and *Close stale issues and PRs*. A rebase
  never re-enables them; check `gh workflow list --all` after a sync anyway.
- Still active from upstream: *Test* and *Check the source code* (master pushes, daily), *AI
  disclosure* (PRs). They don't write anything.

## Image

`.github/workflows/jellystream.yml` publishes `ghcr.io/sunil16666/fredy` after the checks pass on a
push to `jellystream`, tagged `:jellystream` (moving) and `:sha-<short>` (immutable), never
`:latest`. Deploy by digest. The first publish creates the package as private: make it public under
the package's settings, or give the pulling host a token with `read:packages`.
