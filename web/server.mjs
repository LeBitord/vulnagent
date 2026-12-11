#!/usr/bin/env node
// Serveur web de VulnAgent : l'interface, l'API des analyses et le fil d'activité en direct (SSE).
// Aucune dépendance de framework : node:http suffit, et garde l'image légère.

import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { detecter } from '../shared/sensible.mjs';
import { creerAnalyses } from './analyses.mjs';

const ICI = dirname(fileURLToPath(import.meta.url));
const PUBLIC = join(ICI, 'public');
const MARKED = resolve(ICI, '..', 'node_modules', 'marked', 'lib', 'marked.esm.js');
const PORT = Number(process.env.PORT || 8700);
const TAILLE_MAX = 64 * 1024;

const analyses = creerAnalyses({ dossierDonnees: process.env.DATA_DIR || resolve(ICI, '..', 'data') });

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
const ENTETES_SURS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy':
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'",
};

function envoyerJson(res, code, valeur) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', ...ENTETES_SURS });
  res.end(JSON.stringify(valeur));
}

async function lireCorps(req) {
  let taille = 0;
  const morceaux = [];
  for await (const m of req) {
    taille += m.length;
    if (taille > TAILLE_MAX) throw Object.assign(new Error('Inventaire trop long (64 Ko au plus).'), { code: 413 });
    morceaux.push(m);
  }
  return Buffer.concat(morceaux).toString('utf8');
}

async function fichierStatique(res, chemin, type) {
  try {
    const contenu = await readFile(chemin);
    res.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-cache', ...ENTETES_SURS });
    res.end(contenu);
  } catch {
    envoyerJson(res, 404, { erreur: 'introuvable' });
  }
}

const serveur = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const chemin = url.pathname;
  try {
    if (req.method === 'GET' && chemin === '/api/sante') {
      return envoyerJson(res, 200, {
        ok: true,
        claude: Boolean(process.env.CLAUDE_CODE_OAUTH_TOKEN || process.env.ANTHROPIC_API_KEY || process.env.VULNAGENT_CLAUDE_LOCAL),
        openrouter: Boolean(process.env.OPENROUTER_API_KEY),
        ...analyses.etat(),
      });
    }
    if (chemin === '/api/analyses' && req.method === 'POST') {
      const { inventaire } = JSON.parse((await lireCorps(req)) || '{}');
      if (typeof inventaire !== 'string' || !inventaire.trim()) return envoyerJson(res, 400, { erreur: 'Inventaire vide.' });
      const trouvailles = detecter(inventaire);
      if (trouvailles.length) {
        // Refus avant tout envoi : rien n'est enregistré ni transmis à une IA.
        return envoyerJson(res, 422, { erreur: 'Données sensibles refusées', trouvailles });
      }
      return envoyerJson(res, 202, await analyses.creer(inventaire.trim()));
    }
    if (chemin === '/api/analyses' && req.method === 'GET') return envoyerJson(res, 200, await analyses.lister());

    const m = chemin.match(/^\/api\/analyses\/([0-9]{14}-[0-9a-f]{6})(\/flux)?$/);
    if (m && req.method === 'GET') {
      const analyse = await analyses.lire(m[1]);
      if (!analyse) return envoyerJson(res, 404, { erreur: 'Analyse inconnue' });
      if (!m[2]) return envoyerJson(res, 200, analyse);
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive', ...ENTETES_SURS });
      res.write('retry: 3000\n\n');
      const arreter = analyses.suivre(m[1], (evt) => res.write(`data: ${JSON.stringify(evt)}\n\n`));
      const battement = setInterval(() => res.write(': ok\n\n'), 20_000);
      req.on('close', () => {
        clearInterval(battement);
        arreter();
      });
      return;
    }

    if (req.method === 'GET' && chemin === '/vendor/marked.js') return fichierStatique(res, MARKED, TYPES['.js']);
    if (req.method === 'GET') {
      const nom = chemin === '/' ? 'index.html' : chemin.slice(1);
      if (!/^[a-z0-9-]+\.(html|js|css)$/.test(nom)) return envoyerJson(res, 404, { erreur: 'introuvable' });
      return fichierStatique(res, join(PUBLIC, nom), TYPES[extname(nom)]);
    }
    envoyerJson(res, 405, { erreur: 'méthode non permise' });
  } catch (e) {
    envoyerJson(res, e.code === 413 ? 413 : 400, { erreur: e.message });
  }
});

serveur.listen(PORT, () => console.log(`VulnAgent écoute sur http://localhost:${PORT}`));
for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => serveur.close(() => process.exit(0)));
