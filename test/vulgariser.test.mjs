import { test } from 'node:test';
import assert from 'node:assert/strict';
import { vulgariser } from '../mcp/vulndb/sources.mjs';

const TEXTE = 'Mettre à jour lodash 4.17.15 vers 4.18.0 (CVE-2020-8203, CVSS 7,4).';

function fauxFetch(reponses) {
  const appels = [];
  return {
    appels,
    fetchFn: async (_url, init) => {
      const { model } = JSON.parse(init.body);
      appels.push(model);
      const r = reponses[model];
      return { ok: r.status === 200, status: r.status, json: async () => r.corps };
    },
  };
}

test('passe au modèle suivant après une saturation ou une réponse vide', async () => {
  const f = fauxFetch({
    a: { status: 429, corps: { error: { code: 429 } } },
    b: { status: 200, corps: { model: 'b', choices: [{ message: { content: '' } }] } },
    c: { status: 200, corps: { model: 'c', choices: [{ message: { content: 'Synthèse.' } }] } },
  });
  const r = await vulgariser(TEXTE, 'direction', { fetchFn: f.fetchFn, cle: 'test', modeles: ['a', 'b', 'c'] });
  assert.deepEqual(f.appels, ['a', 'b', 'c']);
  assert.equal(r.refuse, false);
  assert.equal(r.modele, 'c');
  assert.equal(r.texte, 'Synthèse.');
  assert.equal(r.essais.length, 2);
});

test('refuse si aucun modèle ne répond', async () => {
  const f = fauxFetch({ a: { status: 429, corps: {} } });
  const r = await vulgariser(TEXTE, 'direction', { fetchFn: f.fetchFn, cle: 'test', modeles: ['a'] });
  assert.equal(r.refuse, true);
});

test('refuse un texte sensible sans rien appeler', async () => {
  const f = fauxFetch({});
  const r = await vulgariser(TEXTE + ' Contact : admin@exemple.fr', 'direction', { fetchFn: f.fetchFn, cle: 'test', modeles: ['a'] });
  assert.equal(r.refuse, true);
  assert.deepEqual(f.appels, []);
});

test('une réponse tronquée (finish_reason length) passe au modèle suivant', async () => {
  const f = fauxFetch({
    a: { status: 200, corps: { model: 'a', choices: [{ finish_reason: 'length', message: { content: 'Deux fa' } }] } },
    b: { status: 200, corps: { model: 'b', choices: [{ finish_reason: 'stop', message: { content: 'Synthèse complète.' } }] } },
  });
  const r = await vulgariser(TEXTE, 'direction', { fetchFn: f.fetchFn, cle: 'test', modeles: ['a', 'b'] });
  assert.equal(r.texte, 'Synthèse complète.');
  assert.deepEqual(r.essais, ['a : réponse tronquée']);
});
