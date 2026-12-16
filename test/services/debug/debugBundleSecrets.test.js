/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

import { describe, expect, it, vi } from 'vitest';

vi.mock('../../../lib/services/debug/debugLogStorage.js', () => ({ getAllDebugLogs: () => [] }));

const { buildSystemInfo } = await import('../../../lib/services/debug/debugBundleService.js');
const { NON_SERIALIZABLE_SETTINGS } = await import('../../../lib/services/storage/settingsStorage.js');

/**
 * The debug bundle is attached to public issues. Every setting that settings responses never
 * carry must stay out of it too, including portal sessions and device identities whose key names
 * do not look like secrets (the DataDome cookie in `immobiliare_session`).
 */
describe('debug bundle settings', () => {
  it('drops every non-serializable setting', async () => {
    const settings = { port: 9998 };
    for (const key of NON_SERIALIZABLE_SETTINGS) settings[key] = { cookie: `leak-${key}` };
    const sys = await buildSystemInfo({ settings });
    expect(sys).toContain('port: 9998');
    for (const key of NON_SERIALIZABLE_SETTINGS) {
      expect(sys).not.toContain(`leak-${key}`);
      expect(sys).not.toContain(`${key}:`);
    }
    expect([...NON_SERIALIZABLE_SETTINGS]).toEqual(
      expect.arrayContaining(['immobiliare_session', 'idealista_device_id', 'idealista_api_backoff']),
    );
  });
});
