# Sign-in with OpenID Connect (fork only)

This fork can sign users in through an OpenID Connect provider (Authelia, Authentik, Keycloak,
...). Upstream Fredy does not ship this; it offers [reverse proxy sign-in](reverse-proxy-auth.md)
instead, which keeps working unchanged.

It is **off by default**. With it off, nothing changes: password, passkey and reverse proxy
sign-in behave exactly as upstream.

## How it works

- Authorization code flow with **PKCE (S256)**, plus `state` and `nonce`, using
  [`openid-client`](https://github.com/panva/openid-client). The library performs discovery
  (`<issuer>/.well-known/openid-configuration`, issuer must match) and validates the callback:
  state, the `iss` response parameter (RFC 9207, when the IdP sends it), the ID token's signature,
  issuer, audience, expiry and nonce, and that userinfo belongs to the same `sub`.
- The client authenticates at the token endpoint with `client_secret_basic`.
- **Which account.** The first OIDC sign-in picks the Fredy account named exactly like
  **`preferred_username`** (no case folding, like reverse proxy sign-in) and **binds it to the
  IdP's `sub`** (table `oidc_identity`). From then on `sub` decides: a user renamed at the IdP keeps
  their account, and whoever later gets the same name there does not get it. An account is bound
  to one identity only, and the built-in `admin` account is never bound, so an IdP user called
  `admin` cannot take it over. Groups and the user name come from userinfo, or from the ID token
  when the IdP has no userinfo endpoint.
- With no such account, one is **created** with a random password nobody knows.
- With `FREDY_OIDC_ADMIN_GROUP` set, membership decides admin rights **on every sign-in**: added to
  the group means admin, removed means demoted at the next sign-in, except that the **last admin is
  never demoted** (the admin form refuses that too). Without it, admin rights are managed in Fredy
  as usual and new users are not admins.
- **Passkeys:** creating a passkey asks for the account's current password, which an account
  created by OIDC does not have. An admin can set one under Administration → Users if that user
  wants a passkey. Accounts that already have a passkey keep using it, also with password sign-in
  disabled.
- Connecting an MCP client over OAuth works through SSO too: the login page passes the waiting
  authorization (`returnTo`, only `/api/oauth/authorize?...`) through the sign-in.
- After the callback, Fredy starts its normal session (new session id). Fredy's logout ends that
  session; it does not sign you out of the IdP.
- Off on a demo instance.

Routes (`lib/api/routes/oidcRoute.js`): `GET /api/login/oidc/start`, `GET /api/login/oidc/callback`,
`GET /api/login/oidc/config` (what the login page shows).

## Configuration

Environment variables only. The client secret then never lands in the database, its backups or a
settings response. Issuer, client id, client secret and redirect URI switch the feature on; set
only some of them and Fredy refuses to start.

| Variable | Default | Meaning |
|---|---|---|
| `FREDY_OIDC_ISSUER` | – | Issuer URL, e.g. `https://login.jellystream.net`. https (http only for localhost). |
| `FREDY_OIDC_CLIENT_ID` | – | Client id registered at the IdP. |
| `FREDY_OIDC_CLIENT_SECRET` | – | Plaintext client secret. |
| `FREDY_OIDC_CLIENT_SECRET_FILE` | – | Instead of the above: a file holding the secret (trailing line break ignored), e.g. a systemd credential or podman secret. Setting both is an error. |
| `FREDY_OIDC_REDIRECT_URI` | – | `https://<fredy-host>/api/login/oidc/callback`, exactly as registered. |
| `FREDY_OIDC_SCOPES` | `openid profile email groups` | `openid` is always added. |
| `FREDY_OIDC_GROUPS_CLAIM` | `groups` | Claim holding the group list. |
| `FREDY_OIDC_ADMIN_GROUP` | – | Members are Fredy admins, everyone else is not. |
| `FREDY_OIDC_DISABLE_PASSWORD_LOGIN` | `false` | Refuse password sign-in and the console password reset, and hide the password fields. Passkeys, OIDC and proxy sign-in still work. Ignored while OIDC is not configured, so it can never lock everybody out by itself. |
| `FREDY_OIDC_BUTTON_LABEL` | `Sign in with SSO` | Text of the login button. |

Set Fredy's `baseUrl` to the same public origin as the redirect URI.

**Recovery.** With password sign-in disabled and the IdP down, nobody gets in through the login
form. Unset `FREDY_OIDC_DISABLE_PASSWORD_LOGIN` (or all `FREDY_OIDC_*`) and restart.

## Registering the client in Authelia

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: 'fredy'
        client_name: 'Fredy'
        client_secret: '$pbkdf2-sha512$...'   # digest of the secret given to Fredy
        public: false
        authorization_policy: 'two_factor'    # or the policy of the group allowed to use Fredy
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://fredy.jellystream.net/api/login/oidc/callback'
        scopes: ['openid', 'profile', 'email', 'groups']
        response_types: ['code']
        grant_types: ['authorization_code']   # no refresh_token / offline_access needed
        token_endpoint_auth_method: 'client_secret_basic'
        access_token_signed_response_alg: 'none'
        userinfo_signed_response_alg: 'none'
        consent_mode: 'implicit'              # or 'explicit'; Fredy does not care
```

Generate the digest with `authelia crypto hash generate pbkdf2 --variant sha512 --random`.
Authelia 4.39 puts `groups` only in userinfo unless a claims policy adds it to the ID token; Fredy
reads userinfo, so either works.

## Tests

- Unit tests with a mocked IdP (real Fastify, sessions and `openid-client`; only the IdP's HTTP
  answers are faked): `test/api/oidcRoute.test.js`, `test/api/oidcPasswordLogin.test.js`,
  `test/services/oidc/`.
- End to end against a throwaway Authelia container: `tools/oidc-e2e/run.sh` (needs Docker, ports
  9091 and 9998 free). It signs in as an admin-group member and as a normal user, checks logout,
  local password login, demotion after leaving the group, the disabled password switch, a wrong
  client secret, and that no secret reaches the log.
