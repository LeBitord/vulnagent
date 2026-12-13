#!/usr/bin/env node
// Serveur web de VulnAgent : l'interface, l'API des analyses et le fil d'activité en direct (SSE).
// Aucune dépendance de framework : node:http suffit, et garde l'image légère.

import { createServer } from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { readFile } from 'node:fs/promises';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { detecter } from '../shared/sensible.mjs';
import { creerAnalyses } from './analyses.mjs';
import { creerMemoire, garde, journal } from './hooks.mjs';
import { creerServeurMcp } from '../mcp/vulndb/outils.mjs';

const ICI = dirname(fileURLToPath(import.meta.url));
const PUBLIC = join(ICI, 'public');
const MARKED = resolve(ICI, '..', 'node_modules', 'marked', 'lib', 'marked.esm.js');
const PORT = Number(process.env.PORT || 8700);
const TAILLE_MAX = 64 * 1024;
const TAILLE_MAX_INTERNE = 16 * 1024 * 1024; // un hook PostToolUse porte la réponse entière d'un outil

const DONNEES = process.env.DATA_DIR || resolve(ICI, '..', 'data');
// Secret partagé avec Claude Code pour les points internes (MCP, hooks) : neuf à chaque démarrage, jamais écrit.
const JETON = randomBytes(24).toString('hex');
const analyses = creerAnalyses({ dossierDonnees: DONNEES, urlInterne: `http://127.0.0.1:${PORT}`, jeton: JETON });
const memoire = creerMemoire(); // rendus des sous-agents, entre le journal et le garde (cf. hooks.mjs)
if (PORT !== 8700) console.warn('Attention : les hooks de agent/.claude/settings.json visent le port 8700.');

/** Points internes : seulement depuis la machine elle-même, avec le jeton du processus. */
function interneAutorise(req) {
  const ip = req.socket.remoteAddress;
  const local = ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
  const recu = Buffer.from(String(req.headers['x-vulnagent-jeton'] ?? ''));
  const attendu = Buffer.from(JETON);
  return local && recu.length === attendu.length && timingSafeEqual(recu, attendu);
}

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

async function lireCorps(req, max = TAILLE_MAX) {
  let taille = 0;
  const morceaux = [];
  for await (const m of req) {
    taille += m.length;
    if (taille > max) throw Object.assign(new Error('Inventaire trop long (64 Ko au plus).'), { code: 413 });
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
    if (chemin === '/mcp' || chemin.startsWith('/interne/')) {
      if (!interneAutorise(req)) return envoyerJson(res, 403, { erreur: 'réservé à Claude Code' });
      if (chemin === '/mcp') {
        if (req.method !== 'POST') return envoyerJson(res, 405, { erreur: 'POST seulement (MCP sans état)' });
        // MCP « Streamable HTTP » sans session : un serveur léger par requête, dans ce même processus.
        const corps = JSON.parse((await lireCorps(req, TAILLE_MAX_INTERNE)) || '{}');
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
        const mcp = creerServeurMcp({ dossierCache: join(DONNEES, 'cache') });
        res.on('close', () => {
          transport.close();
          mcp.close();
        });
        await mcp.connect(transport);
        return transport.handleRequest(req, res, corps);
      }
      if (req.method === 'POST' && (chemin === '/interne/hooks/garde' || chemin === '/interne/hooks/journal')) {
        const evt = JSON.parse((await lireCorps(req, TAILLE_MAX_INTERNE)) || '{}');
        if (chemin.endsWith('/garde')) {
          const { reponse, trace } = garde(evt, memoire);
          await analyses.hook(trace);
          return envoyerJson(res, 200, reponse);
        }
        await analyses.hook(journal(evt, memoire));
        return envoyerJson(res, 200, {});
      }
      return envoyerJson(res, 404, { erreur: 'introuvable' });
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
