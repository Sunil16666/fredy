/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

import React, { useEffect, useState } from 'react';
import { useLocation } from 'react-router';
import { Banner, Button } from '@douyinfe/semi-ui-19';
import { xhrGet } from '../../services/xhr';

/**
 * Fork-only: OpenID Connect sign-in on the login page (see doc/oidc.md).
 *
 * The button is a plain link to `/api/login/oidc/start`: the whole flow is browser redirects, the
 * server holds PKCE verifier, state and nonce in the session. Its label comes from the server
 * (`FREDY_OIDC_BUTTON_LABEL`), so the fork adds no translation keys upstream would conflict with.
 */

/**
 * What the server says about OIDC: `null` while asking, then `{enabled, passwordLogin, label}`.
 * A failed request means "not configured", so the page keeps working on an upstream server.
 *
 * @returns {{enabled: boolean, passwordLogin: boolean, label?: string}|null}
 */
export function useOidcLogin() {
  const [config, setConfig] = useState(null);
  useEffect(() => {
    let active = true;
    xhrGet('/api/login/oidc/config')
      .then((response) => active && setConfig(response.json))
      .catch(() => active && setConfig({ enabled: false, passwordLogin: true }));
    return () => {
      active = false;
    };
  }, []);
  return config;
}

/**
 * @param {{config: {enabled: boolean, passwordLogin: boolean, label?: string}|null}} props
 * @returns {React.ReactElement|null}
 */
export default function OidcSignIn({ config }) {
  const location = useLocation();
  if (!config?.enabled) return null;
  const failed = new URLSearchParams(location.search).get('sso') === 'failed';
  return (
    <>
      {failed && <Banner type="danger" closeIcon={null} description="Single sign-on failed. Please try again." />}
      <Button
        block
        size="large"
        type="primary"
        theme="solid"
        onClick={() => window.location.assign('/api/login/oidc/start')}
      >
        {config.label}
      </Button>
      {config.passwordLogin && (
        <div className="login__or" aria-hidden="true">
          or
        </div>
      )}
    </>
  );
}
