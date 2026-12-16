/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

import { describe, expect, it, vi } from 'vitest';

/** What the stealth browser is started with, captured at Clearcote's `serve()`. */
const served = [];
vi.mock('clearcote', () => ({
  serve: vi.fn(async (options) => {
    served.push(options);
    return { cdpUrl: 'http://127.0.0.1:1', close: async () => {} };
  }),
  download: vi.fn(),
  engineSupportsSwitch: () => true,
  toProxySpec: (value) => value,
}));
vi.mock('puppeteer-core', () => ({ default: { connect: vi.fn(async () => ({ on: () => {} })) } }));

const { launchBrowser } = await import('../../../lib/services/extractor/puppeteerExtractor.js');

describe('local browser launch', () => {
  it('validates TLS certificates (no --ignore-certificate-errors)', async () => {
    await launchBrowser('https://www.example.com/', {});
    expect(served).toHaveLength(1);
    expect(served[0].args).toContain('--no-sandbox');
    expect(served[0].args.some((arg) => /ignore-certificate-errors/.test(arg))).toBe(false);
  });
});
