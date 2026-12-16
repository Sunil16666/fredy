/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

/**
 * House Immobiliare's fixtures: two result pages, an empty search and one advert, cut down to the
 * markup the provider reads (no scripts, forms or contact details).
 */

/**
 * @param {{runConfig: any, writeFixture: (name: string, content: string) => Promise<void>}} tools
 * @returns {Promise<void>}
 */
export async function record({ runConfig, writeFixture }) {
  const value = runConfig.url;
  const { load } = await import('cheerio');
  const { sleep } = await import('../../../lib/utils.js');
  const read = async (url) => {
    await sleep(500);
    const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(30_000) });
    if (!response.ok) throw new Error(`House Immobiliare fixture request: HTTP ${response.status}`);
    return load(await response.text());
  };
  const recordSearch = ($) => {
    const list = $('.qodef-property-list');
    if (list.length !== 1) throw new Error('No unique House Immobiliare results container.');
    const options = JSON.parse(list.attr('data-options'));
    options.max_pages_num = Math.min(2, Number(options.max_pages_num));
    list.attr('data-options', JSON.stringify(options));
    list.find('article.qodef-e').slice(3).remove();
    list.find('svg,script,style,form,button,.qodef-e-author,.qodef-m-filter,.qodef-m-pagination').remove();
    const maps = $('[data-addresses]')
      .toArray()
      .map((e) => $.html(e))
      .join('');
    const inputs = list
      .find('article.qodef-e,.qodef-m-posts-not-found')
      .toArray()
      .map((e) => $.html(e))
      .join('');
    const holder = $('<div class="qodef-property-list qodef--with-filter"></div>')
      .attr('data-options', JSON.stringify(options))
      .html(inputs);
    return `<!doctype html><html><body>${maps}${$.html(holder)}</body></html>`;
  };
  const root = new URL(value);
  const first = await read(root);
  const link = first('.qodef-e-title-link').first().attr('href');
  if (!link) throw new Error('No House Immobiliare advert for detail fixture.');
  const page2 = new URL(root);
  page2.pathname = `${root.pathname}page/2/`;
  const second = await read(page2);
  const empty = new URL(root);
  empty.searchParams.set('property_id', 'fredy-fixture-no-such-reference-999999999');
  const none = await read(empty);
  if (!none('.qodef-m-posts-not-found').length) throw new Error('The House Immobiliare empty search was not empty.');
  const detail = await read(link);
  const gallery = detail('.qodef-custom-gallery a[href], .qodef-property-item a[href]')
    .toArray()
    .filter((e) => /\/wp-content\/uploads\/.*\.(?:jpe?g|png|webp)(?:\?|$)/i.test(detail(e).attr('href')))
    .map((e) => detail.html(e))
    .join('');
  const detailHtml = `<!doctype html><html><head>${detail.html(detail('link[rel="canonical"]'))}${detail.html(detail('meta[property="article:published_time"]'))}</head><body><main class="qodef-property-item">${detail.html(detail('.qodef-m-description-content').first())}<div class="qodef-custom-gallery">${gallery}</div></main></body></html>`;
  for (const [name, html] of [
    ['houseimmobiliare.html', recordSearch(first)],
    ['houseimmobiliare_page2.html', recordSearch(second)],
    ['houseimmobiliare_empty.html', recordSearch(none)],
    ['houseimmobiliare_detail.html', detailHtml],
  ])
    await writeFixture(name, html);
}

/**
 * @param {URL} url
 * @returns {string}
 */
export function route(url) {
  if (url.pathname.startsWith('/immobile/')) return 'houseimmobiliare_detail.html';
  if (url.searchParams.has('property_id')) return 'houseimmobiliare_empty.html';
  return /\/page\/2\/$/.test(url.pathname) ? 'houseimmobiliare_page2.html' : 'houseimmobiliare.html';
}
