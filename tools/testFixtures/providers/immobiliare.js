/*
 * Copyright (c) 2026 by Christian Kellner.
 * Licensed under Apache-2.0 with Commons Clause and Attribution/Naming Clause
 */

/**
 * Immobiliare.it's fixtures: the resolver answer, one native search page and one detail, recorded
 * through the provider's own API transport. Offline, the JSON API host is answered by the fetch
 * mock in `test/offlineFixtures.js` (it needs a real Response with headers), so `route` leaves
 * every url to it.
 */

/**
 * Record one native search page and one detail, excluding advertiser/contact and tracking data.
 * No cookies or device identities are written into fixtures.
 * @param {{runConfig: any, writeFixture: (name: string, content: string) => Promise<void>}} tools
 * @returns {Promise<void>}
 */
export async function record({ runConfig, writeFixture }) {
  const url = runConfig.url;
  const { resolveSearch, readPage, readDetail } = await import('../../../lib/services/immobiliare/mobile-api.js');
  const resolved = await resolveSearch(url);
  if (resolved?.type !== 'search' || !resolved.params) throw new Error('Immobiliare.it did not resolve a search.');
  const page = await readPage(resolved.params, 0);
  if (!Array.isArray(page?.list) || page.list.length === 0)
    throw new Error('Immobiliare.it returned no fixture adverts.');
  const scrub = (advert) => {
    const copy = structuredClone(advert);
    for (const key of [
      'contacts',
      'author',
      'analytics',
      'referencePerson',
      'tracking',
      'mortgage',
      'externalReferences',
      'aiSettings',
    ])
      delete copy[key];
    if (copy.description) delete copy.description.translationToken;
    return copy;
  };
  const list = page.list
    .filter((advert) => advert.rty === 'ad')
    .slice(0, 3)
    .map(scrub);
  if (list.length === 0) throw new Error('Immobiliare.it returned no individual adverts.');
  const detail = scrub(await readDetail(String(list[0].id)));
  await writeFixture('immobiliare_search.json', JSON.stringify(resolved, null, 2));
  await writeFixture(
    'immobiliare_list.json',
    JSON.stringify({ ...page, list, count: list.length, totalActive: list.length }, null, 2),
  );
  await writeFixture('immobiliare_detail.json', JSON.stringify(detail, null, 2));
}

/** @returns {undefined} */
export function route() {
  return undefined;
}
