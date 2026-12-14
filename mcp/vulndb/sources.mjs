// Accès aux sources publiques de vulnérabilités (gratuites, sans clé) et à OpenRouter.
// Chaque fonction reçoit `fetch` en option, pour être testée sans réseau.

import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { detecter } from '../../shared/sensible.mjs';
import { gravite, scoreCvss3 } from './cvss.mjs';

const OSV = 'https://api.osv.dev/v1';
const NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS = 'https://api.first.org/data/v1/epss';
const OPENROUTER = 'https://openrouter.ai/api/v1/chat/completions';

const AGENT_HTTP = 'VulnAgent/0.1 (projet de cours)';
export const ECOSYSTEMES = [
  'PyPI', 'npm', 'Maven', 'Go', 'crates.io', 'NuGet', 'Packagist', 'RubyGems', 'Hex', 'Pub',
  'Debian', 'Ubuntu', 'Alpine', 'Rocky Linux', 'AlmaLinux', 'Red Hat', 'SUSE', 'Linux', 'GitHub Actions',
];
const CVE = /^CVE-\d{4}-\d{4,}$/i;

async function json(fetchFn, url, init = {}) {
  const r = await fetchFn(url, {
    ...init,
    headers: { 'User-Agent': AGENT_HTTP, Accept: 'application/json', ...(init.headers || {}) },
    signal: init.signal ?? AbortSignal.timeout(30_000),
  });
  if (!r.ok) throw new Error(`${new URL(url).host} a répondu ${r.status}`);
  return r.json();
}

/** Cache disque simple (clé → JSON), pour le catalogue KEV et les fiches NVD. */
export function cacheDisque(dossier) {
  return {
    async lire(cle, ageMaxMs) {
      if (!dossier) return null;
      try {
        const { t, v } = JSON.parse(await readFile(join(dossier, cle + '.json'), 'utf8'));
        return Date.now() - t < ageMaxMs ? v : null;
      } catch {
        return null;
      }
    },
    async ecrire(cle, v) {
      if (!dossier) return;
      await mkdir(dossier, { recursive: true });
      await writeFile(join(dossier, cle + '.json'), JSON.stringify({ t: Date.now(), v }));
    },
  };
}

function versionsCorrigees(vuln) {
  const fixes = new Set();
  for (const a of vuln.affected || []) {
    for (const r of a.ranges || []) for (const e of r.events || []) if (e.fixed) fixes.add(e.fixed);
  }
  return [...fixes].slice(0, 5);
}

/**
 * Ordre de lecture des fiches OSV : chacun son tour entre paquets, pour qu'un paquet très touché (Django : 66
 * entrées) ne prenne pas toute la limite et ne laisse aux autres que des identifiants sans CVE ni version corrigée.
 * Dans un paquet, les avis GHSA d'abord : les doublons PYSEC n'ont souvent pas de vecteur CVSS.
 */
function ordreDetails(resultats) {
  const files = resultats.map((r) =>
    (r?.vulns || []).map((v) => v.id).sort((a, b) => Number(/^PYSEC-/.test(a)) - Number(/^PYSEC-/.test(b))),
  );
  const ordre = [];
  const vus = new Set();
  for (let rang = 0; files.some((f) => rang < f.length); rang++) {
    for (const f of files) {
      if (rang >= f.length || vus.has(f[rang])) continue;
      vus.add(f[rang]);
      ordre.push(f[rang]);
    }
  }
  return ordre;
}

/** Score CVSS 3 d'une fiche OSV, calculé depuis son vecteur (OSV ne donne pas le score). */
function cvssOsv(d) {
  for (const s of d.severity || []) {
    if (!/^CVSS_V3$/.test(s.type)) continue;
    const score = scoreCvss3(s.score);
    if (score != null) return { score, gravite: gravite(score), vecteur: s.score };
  }
  return null;
}

/** OSV : vulnérabilités connues de paquets précis (nom, écosystème, version). */
export async function osvRechercher(paquets, { fetchFn = fetch, maxDetails = 60 } = {}) {
  const queries = paquets.map((p) => ({ package: { name: p.nom, ecosystem: p.ecosysteme }, version: p.version }));
  const lot = await json(fetchFn, `${OSV}/querybatch`, { method: 'POST', body: JSON.stringify({ queries }) });
  const details = new Map();
  for (const id of ordreDetails(lot.results || []).slice(0, maxDetails)) {
    try {
      details.set(id, await json(fetchFn, `${OSV}/vulns/${encodeURIComponent(id)}`));
    } catch {
      details.set(id, { id });
    }
  }
  return paquets.map((p, i) => {
    const vulns = (lot.results?.[i]?.vulns || []).map(({ id }) => {
      const d = details.get(id) || { id };
      return {
        id,
        cve: [id, ...(d.aliases || [])].filter((a) => CVE.test(a)),
        resume: d.summary || (d.details || '').slice(0, 300),
        severite: (d.severity || []).map((s) => `${s.type} ${s.score}`),
        cvss: cvssOsv(d),
        versions_corrigees: versionsCorrigees(d),
      };
    });
    return { ...p, nb_vulnerabilites: vulns.length, vulnerabilites: vulns, tronque: vulns.some((v) => !details.has(v.id)) };
  });
}

function ficheNvd(v) {
  const c = v.cve;
  const m = c.metrics || {};
  const cvss = m.cvssMetricV40?.[0] || m.cvssMetricV31?.[0] || m.cvssMetricV30?.[0] || m.cvssMetricV2?.[0];
  return {
    cve: c.id,
    publiee: c.published?.slice(0, 10),
    score: cvss?.cvssData?.baseScore ?? null,
    gravite: cvss?.cvssData?.baseSeverity ?? cvss?.baseSeverity ?? null,
    vecteur: cvss?.cvssData?.vectorString ?? null,
    description: (c.descriptions || []).find((d) => d.lang === 'en')?.value?.slice(0, 400) ?? '',
  };
}

const pause = (ms) => new Promise((r) => setTimeout(r, ms));

/** NVD : score CVSS et description de CVE précises (5 requêtes par 30 s sans clé : on espace). */
export async function nvdCve(cves, { fetchFn = fetch, cache = cacheDisque(null), espacementMs = 6500 } = {}) {
  const sortie = [];
  let premiere = true;
  for (const id of cves.filter((c) => CVE.test(c)).slice(0, 10)) {
    const cle = 'nvd-' + id.toUpperCase();
    let fiche = await cache.lire(cle, 7 * 86_400_000);
    if (!fiche) {
      if (!premiere) await pause(espacementMs);
      premiere = false;
      try {
        const r = await json(fetchFn, `${NVD}?cveId=${encodeURIComponent(id)}`);
        fiche = r.vulnerabilities?.[0] ? ficheNvd(r.vulnerabilities[0]) : { cve: id, erreur: 'inconnue de la NVD' };
        if (!fiche.erreur) await cache.ecrire(cle, fiche);
      } catch (e) {
        fiche = { cve: id, erreur: e.message };
      }
    }
    sortie.push(fiche);
  }
  return sortie;
}

/** NVD : recherche par mot-clé, pour un logiciel hors des écosystèmes d'OSV (ex. « openssl 3.0.7 »). */
export async function nvdRechercher(motcle, { fetchFn = fetch, max = 20 } = {}) {
  const url = `${NVD}?keywordSearch=${encodeURIComponent(motcle)}&resultsPerPage=${max}`;
  const r = await json(fetchFn, url);
  return {
    total: r.totalResults ?? 0,
    resultats: (r.vulnerabilities || []).map(ficheNvd),
  };
}

/** Catalogue KEV de la CISA : la CVE est-elle exploitée dans la nature ? */
export async function kevVerifier(cves, { fetchFn = fetch, cache = cacheDisque(null) } = {}) {
  let catalogue = await cache.lire('kev', 86_400_000);
  if (!catalogue) {
    const r = await json(fetchFn, KEV);
    catalogue = Object.fromEntries(
      (r.vulnerabilities || []).map((v) => [
        v.cveID,
        {
          ajoutee: v.dateAdded,
          echeance: v.dueDate,
          rancongiciel: v.knownRansomwareCampaignUse === 'Known',
          action: v.requiredAction,
        },
      ]),
    );
    await cache.ecrire('kev', catalogue);
  }
  return cves.map((c) => ({ cve: c, exploitee: Boolean(catalogue[c.toUpperCase()]), ...(catalogue[c.toUpperCase()] || {}) }));
}

/** EPSS (FIRST) : probabilité d'exploitation dans les 30 jours. */
export async function epssScores(cves, { fetchFn = fetch } = {}) {
  const valides = cves.filter((c) => CVE.test(c)).slice(0, 100);
  if (valides.length === 0) return [];
  const r = await json(fetchFn, `${EPSS}?cve=${valides.join(',')}`);
  const parCve = new Map((r.data || []).map((d) => [d.cve, d]));
  return valides.map((c) => {
    const d = parCve.get(c.toUpperCase());
    return d ? { cve: c, epss: Number(d.epss), centile: Number(d.percentile) } : { cve: c, epss: null };
  });
}

/** Modèles gratuits d'OpenRouter, essayés dans l'ordre jusqu'à obtenir un texte (saturation, réponse vide). */
export const MODELES_GRATUITS = [
  'nvidia/nemotron-3.5-super-vl:free',
  'google/gemma-4-31b-it:free',
  'google/gemma-4-26b-a4b-it:free',
  'nvidia/nemotron-3.5-lightning:free',
];

/** Seconde IA : OpenRouter réécrit un texte technique pour un public donné. Refuse tout texte sensible. */
export async function vulgariser(texte, publicVise, { fetchFn = fetch, cle = process.env.OPENROUTER_API_KEY, modeles } = {}) {
  const sensibles = detecter(texte);
  if (sensibles.length) {
    return { refuse: true, raison: 'Données sensibles dans le texte : ' + [...new Set(sensibles.map((s) => s.libelle))].join(', ') };
  }
  if (!cle) return { refuse: true, raison: "OPENROUTER_API_KEY n'est pas définie : synthèse OpenRouter indisponible." };
  const liste = modeles || (process.env.OPENROUTER_MODELS ? process.env.OPENROUTER_MODELS.split(',') : MODELES_GRATUITS);
  const consignes = {
    direction:
      "Tu rédiges pour une direction non technique. En français, 120 mots au plus : le risque pour l'activité, ce qu'il faut décider, dans quel délai. Pas de jargon, pas d'identifiant de CVE.",
    technicien:
      'Tu rédiges pour un technicien. En français, 150 mots au plus : les actions concrètes, dans l’ordre, avec les versions cibles.',
  };
  const echecs = [];
  for (const modele of liste) {
    try {
      const r = await json(fetchFn, OPENROUTER, {
        method: 'POST',
        headers: { Authorization: `Bearer ${cle}`, 'Content-Type': 'application/json', 'X-Title': 'VulnAgent' },
        body: JSON.stringify({
          model: modele,
          max_tokens: 8000, // les modèles qui raisonnent consomment de 400 à plus de 2 000 tokens avant de répondre (mesuré)
          reasoning: { effort: 'low', exclude: true },
          messages: [
            { role: 'system', content: consignes[publicVise] || consignes.direction },
            { role: 'user', content: texte },
          ],
        }),
        signal: AbortSignal.timeout(90_000),
      });
      const contenu = r.choices?.[0]?.message?.content?.trim() ?? '';
      // Un modèle qui raisonne peut épuiser ses tokens et couper sa réponse en pleine phrase : modèle suivant.
      if (contenu && r.choices[0].finish_reason === 'length') {
        echecs.push(`${modele} : réponse tronquée`);
        continue;
      }
      if (contenu) return { refuse: false, modele: r.model || modele, texte: contenu, essais: echecs };
      echecs.push(`${modele} : réponse vide`);
    } catch (e) {
      echecs.push(`${modele} : ${e.message}`);
    }
  }
  return { refuse: true, raison: 'Aucun modèle gratuit n’a répondu', essais: echecs };
}
