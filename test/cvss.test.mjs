import { test } from 'node:test';
import assert from 'node:assert/strict';
import { gravite, scoreCvss3 } from '../mcp/vulndb/cvss.mjs';
import { osvRechercher } from '../mcp/vulndb/sources.mjs';

test('le score CVSS 3 calculé depuis le vecteur est celui publié par la NVD', () => {
  const cas = {
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H': 9.8, // CVE-2022-34265 (Django)
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H': 10.0, // CVE-2021-44228 (Log4Shell)
    'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H': 9.0, // CVE-2021-45046
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H': 7.5, // CVE-2023-24580 (Django)
    'CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H': 6.6, // CVE-2021-44832
    'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H': 7.2, // CVE-2021-23337 (lodash)
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N': 6.1,
    'CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N': 5.5,
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N': 0,
  };
  for (const [vecteur, attendu] of Object.entries(cas)) assert.equal(scoreCvss3(vecteur), attendu, vecteur);
  assert.equal(gravite(9.8), 'CRITICAL');
  assert.equal(gravite(7.5), 'HIGH');
  assert.equal(gravite(5.5), 'MEDIUM');
});

test('un vecteur CVSS 4, incomplet ou absent ne donne pas de score', () => {
  assert.equal(scoreCvss3('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), null);
  assert.equal(scoreCvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H'), null);
  assert.equal(scoreCvss3(undefined), null);
});

function fauxOsv(lots) {
  const lus = [];
  const fiche = (id) => ({
    id,
    aliases: [`CVE-2022-${id.slice(-4)}`],
    severity: id.startsWith('PYSEC') ? [] : [
      { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
      { type: 'CVSS_V4', score: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' },
    ],
  });
  return {
    lus,
    fetchFn: async (url) => {
      const id = decodeURIComponent(url.split('/vulns/')[1] || '');
      if (id) lus.push(id);
      const corps = id ? fiche(id) : { results: lots.map((ids) => ({ vulns: ids.map((i) => ({ id: i })) })) };
      return { ok: true, status: 200, json: async () => corps };
    },
  };
}

test('osv_rechercher rend le score CVSS calculé et partage la limite de fiches entre paquets', async () => {
  const django = Array.from({ length: 8 }, (_, n) => `PYSEC-2022-00${n}0`).concat(['GHSA-aaaa-0001', 'GHSA-aaaa-0002']);
  const { fetchFn, lus } = fauxOsv([django, ['GHSA-bbbb-0003'], ['GHSA-cccc-0004']]);
  const paquets = [
    { nom: 'django', ecosysteme: 'PyPI', version: '3.2.0' },
    { nom: 'lodash', ecosysteme: 'npm', version: '4.17.15' },
    { nom: 'log4j-core', ecosysteme: 'Maven', version: '2.14.1' },
  ];
  const [dj, lo, l4] = await osvRechercher(paquets, { fetchFn, maxDetails: 4 });

  // Un paquet très touché ne prend pas toute la limite : chaque paquet a sa fiche, et les GHSA de Django passent
  // avant ses doublons PYSEC.
  assert.deepEqual(lus, ['GHSA-aaaa-0001', 'GHSA-bbbb-0003', 'GHSA-cccc-0004', 'GHSA-aaaa-0002']);
  assert.deepEqual(lo.vulnerabilites[0].cve, ['CVE-2022-0003']);
  assert.equal(lo.tronque, false);
  assert.equal(l4.tronque, false);
  assert.equal(dj.tronque, true);

  const ghsa = dj.vulnerabilites.find((v) => v.id === 'GHSA-aaaa-0001');
  assert.deepEqual(ghsa.cvss, { score: 9.8, gravite: 'CRITICAL', vecteur: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' });
  assert.equal(dj.vulnerabilites.find((v) => v.id.startsWith('PYSEC')).cvss, null);
});
