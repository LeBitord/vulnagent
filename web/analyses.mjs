// File des analyses : une à la fois, chacune lance Claude Code sans interface dans le dossier agent/,
// garde ses fichiers dans DATA_DIR/analyses/<id>/ et diffuse ses événements aux navigateurs abonnés.

import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { appendFile, mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { createReadStream, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { creerTraducteur } from './evenements.mjs';

const RACINE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DOSSIER_AGENT = join(RACINE, 'agent');

// Claude Code n'a besoin ni de la clé OpenRouter ni des réglages du serveur : on ne lui transmet que le reste.
function environnementClaude() {
  const { OPENROUTER_API_KEY, OPENROUTER_MODELS, ...reste } = process.env;
  return reste;
}

const OUTILS_INTEGRES = ['Agent', 'Task', 'Skill', 'TaskCreate', 'TaskUpdate', 'TaskList', 'TaskGet'];
const OUTILS_MCP = ['osv_rechercher', 'nvd_rechercher', 'nvd_cve', 'kev_verifier', 'epss_scores', 'vulgariser'].map(
  (o) => `mcp__vulndb__${o}`,
);

/**
 * @param {object} o
 * @param {string} o.urlInterne adresse du serveur web vue de Claude Code (MCP et hooks en HTTP)
 * @param {string} o.jeton secret partagé avec Claude Code pour les points internes (MCP, hooks)
 */
/** Message d'échec lisible : la réponse d'erreur de Claude Code d'abord, sans les avertissements connus de stderr. */
export function expliquerEchec(resultat, stderr) {
  const res = (resultat || '').trim();
  if (/hit your .*limit/i.test(res)) {
    const reprise = res.match(/resets? (.+)$/i)?.[1];
    return `Quota de l'abonnement Claude atteint${reprise ? ` (remise à zéro : ${reprise})` : ''}. Relancez l'analyse ensuite.`;
  }
  const utile = (stderr || '').split('\n').filter((l) => l.trim() && !/^Ignoring \d+ permissions\.allow entries/.test(l)).join('\n').trim();
  return (res || utile || 'Claude Code s’est arrêté en erreur').slice(-600);
}

export function creerAnalyses({ dossierDonnees, urlInterne, jeton, claude = process.env.CLAUDE_BIN || 'claude', modele = process.env.VULNAGENT_MODEL || 'sonnet', delaiMs = 20 * 60_000 } = {}) {
  const dossierAnalyses = join(dossierDonnees, 'analyses');
  const bus = new EventEmitter();
  bus.setMaxListeners(100);
  const file = [];
  let enCours = null;

  const dossierDe = (id) => join(dossierAnalyses, id);
  const lireMeta = async (id) => JSON.parse(await readFile(join(dossierDe(id), 'meta.json'), 'utf8'));
  const ecrireMeta = (id, meta) => writeFile(join(dossierDe(id), 'meta.json'), JSON.stringify(meta, null, 1));

  const compteurs = new Map(); // id → numéro du dernier événement, pour rejouer sans doublon
  async function emettre(id, evt) {
    const n = (compteurs.get(id) || 0) + 1;
    compteurs.set(id, n);
    evt = { n, ...evt };
    await appendFile(join(dossierDe(id), 'evenements.jsonl'), JSON.stringify(evt) + '\n');
    bus.emit(id, evt);
  }

  async function executer(id) {
    const dossier = dossierDe(id);
    const meta = await lireMeta(id);
    meta.statut = 'en-cours';
    meta.debut = new Date().toISOString();
    await ecrireMeta(id, meta);
    await emettre(id, { type: 'statut', t: meta.debut, statut: 'en-cours' });

    // V2 : le serveur MCP est servi par ce même processus, en HTTP ; Claude Code ne lance aucun autre programme.
    const configMcp = JSON.stringify({
      mcpServers: { vulndb: { type: 'http', url: `${urlInterne}/mcp`, headers: { 'X-VulnAgent-Jeton': jeton } } },
    });

    const inventaire = await readFile(join(dossier, 'inventaire.txt'), 'utf8');
    const args = [
      '-p', `Inventaire à analyser :\n\n${inventaire}`,
      '--output-format', 'stream-json', '--verbose', '--include-hook-events',
      '--model', modele,
      '--setting-sources', 'project',
      '--mcp-config', configMcp, '--strict-mcp-config',
      '--tools', OUTILS_INTEGRES.join(','),
      '--allowedTools', [...OUTILS_INTEGRES, ...OUTILS_MCP].join(','),
      '--permission-mode', 'dontAsk',
      '--no-session-persistence',
      '--max-turns', '80',
    ];

    const traduire = creerTraducteur();
    let fin = null;

    const code = await new Promise((resoudre) => {
      const enfant = spawn(claude, args, {
        cwd: DOSSIER_AGENT,
        env: { ...environnementClaude(), VULNAGENT_JETON: jeton, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1' },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      const limite = setTimeout(() => enfant.kill('SIGTERM'), delaiMs);
      let erreurs = '';
      enfant.stderr.on('data', (d) => (erreurs = (erreurs + d).slice(-4000)));
      const lignes = createInterface({ input: enfant.stdout });
      let chaine = Promise.resolve();
      lignes.on('line', (brut) => {
        chaine = chaine.then(async () => {
          await appendFile(join(dossier, 'flux.jsonl'), brut + '\n');
          let objet;
          try {
            objet = JSON.parse(brut);
          } catch {
            return;
          }
          for (const evt of traduire(objet)) {
            if (evt.type === 'fin') fin = evt;
            else await emettre(id, evt);
          }
        });
      });
      enfant.on('error', (e) => {
        clearTimeout(limite);
        resoudre({ code: -1, erreurs: e.message });
      });
      enfant.on('close', (c) => {
        clearTimeout(limite);
        chaine.then(() => resoudre({ code: c, erreurs }));
      });
    });


    meta.statut = fin?.statut === 'ok' && code.code === 0 ? 'fini' : 'echec';
    // En échec, le « résultat » de Claude Code est le message d'erreur (quota, accès…), pas un rapport.
    const rapport = meta.statut === 'fini' ? (fin?.rapport ?? '') : '';
    if (rapport) await writeFile(join(dossier, 'rapport.md'), rapport);
    meta.fin = new Date().toISOString();
    meta.cout_usd = fin?.cout_usd ?? null;
    meta.duree_ms = Date.parse(meta.fin) - Date.parse(meta.debut);
    meta.tours = fin?.tours ?? null;
    if (meta.statut === 'echec') meta.erreur = expliquerEchec(fin?.rapport, code.erreurs);
    await ecrireMeta(id, meta);
    const { rapport: _r, ...finSansRapport } = fin || { type: 'fin', t: meta.fin };
    await emettre(id, { ...finSansRapport, type: 'fin', duree_ms: meta.duree_ms, statut: meta.statut, erreur: meta.erreur ?? null, a_rapport: Boolean(rapport) });
  }

  async function suivante() {
    if (enCours || file.length === 0) return;
    enCours = file.shift();
    try {
      await executer(enCours);
    } catch (e) {
      const meta = await lireMeta(enCours).catch(() => ({ id: enCours }));
      Object.assign(meta, { statut: 'echec', erreur: e.message, fin: new Date().toISOString() });
      await ecrireMeta(enCours, meta).catch(() => {});
      bus.emit(enCours, { type: 'fin', statut: 'echec', erreur: e.message });
    } finally {
      enCours = null;
      suivante();
    }
  }

  return {
    bus,
    /** Événement d'un hook HTTP : rattaché à l'analyse en cours (une seule à la fois). */
    async hook(trace) {
      if (enCours) await emettre(enCours, trace);
    },
    async creer(inventaire) {
      const id = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14) + '-' + randomUUID().slice(0, 6);
      await mkdir(dossierDe(id), { recursive: true });
      await writeFile(join(dossierDe(id), 'inventaire.txt'), inventaire);
      const utiles = inventaire.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
      const lignes = utiles.length;
      // Aperçu pour l'historique : les premiers noms de logiciels (l'inventaire a déjà passé le filtre des données sensibles).
      const apercu = utiles.slice(0, 3).map((l) => l.split(/[=@:<>~!\s]/)[0].slice(0, 30)).join(', ') + (lignes > 3 ? '…' : '');
      await ecrireMeta(id, { id, creee: new Date().toISOString(), statut: 'en-attente', lignes, apercu });
      file.push(id);
      setImmediate(suivante);
      return { id, position: file.length + (enCours ? 1 : 0) };
    },
    async lister() {
      if (!existsSync(dossierAnalyses)) return [];
      const ids = (await readdir(dossierAnalyses)).sort().reverse().slice(0, 30);
      const metas = await Promise.all(ids.map((id) => lireMeta(id).catch(() => null)));
      return metas.filter(Boolean);
    },
    async lire(id) {
      if (!/^[0-9]{14}-[0-9a-f]{6}$/.test(id) || !existsSync(dossierDe(id))) return null;
      const meta = await lireMeta(id);
      const rapportChemin = join(dossierDe(id), 'rapport.md');
      return { ...meta, rapport: existsSync(rapportChemin) ? await readFile(rapportChemin, 'utf8') : null };
    },
    /** Rejoue les événements passés puis suit les nouveaux. Renvoie la fonction de désabonnement. */
    suivre(id, rappel) {
      const chemin = join(dossierDe(id), 'evenements.jsonl');
      const enAttente = [];
      let rejoue = false;
      const direct = (evt) => (rejoue ? rappel(evt) : enAttente.push(evt));
      bus.on(id, direct);
      (async () => {
        let dernier = 0;
        if (existsSync(chemin)) {
          const lignes = createInterface({ input: createReadStream(chemin) });
          for await (const l of lignes) {
            if (!l) continue;
            const evt = JSON.parse(l);
            dernier = evt.n ?? dernier;
            rappel(evt);
          }
        }
        // Un événement émis pendant la relecture peut être déjà lu dans le fichier : seuls les suivants passent.
        for (const evt of enAttente) if ((evt.n ?? 0) > dernier) rappel(evt);
        rejoue = true;
      })();
      return () => bus.off(id, direct);
    },
    etat: () => ({ en_cours: enCours, en_attente: file.length }),
  };
}
