// Outils du serveur MCP « vulndb ». Servis en HTTP par le serveur web (V2, sans processus à part) ou en stdio
// par server.mjs (développement, inspecteur MCP).
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
  ECOSYSTEMES, cacheDisque, epssScores, kevVerifier, nvdCve, nvdRechercher, osvRechercher, vulgariser,
} from './sources.mjs';

/** Crée un serveur MCP avec les six outils. `dossierCache` : cache disque du KEV et des fiches NVD. */
export function creerServeurMcp({ dossierCache = process.env.VULNAGENT_CACHE || null } = {}) {
  const cache = cacheDisque(dossierCache);
  const serveur = new McpServer({ name: 'vulndb', version: '2.0.0' });

  const reponse = (valeur) => ({ content: [{ type: 'text', text: JSON.stringify(valeur, null, 1) }] });
  const echec = (e) => ({ isError: true, content: [{ type: 'text', text: `Échec : ${e.message}` }] });
  const listeCve = z.array(z.string().regex(/^CVE-\d{4}-\d{4,}$/i)).min(1).max(100);

  serveur.registerTool(
    'osv_rechercher',
    {
      title: 'Vulnérabilités de paquets (OSV.dev)',
      description:
        "Vulnérabilités connues de paquets précis, par écosystème et version exacte. Renvoie pour chaque paquet les identifiants, CVE, résumé, CVSS (score de base CVSS 3 calculé depuis le vecteur, gravité, vecteur) et versions corrigées. À utiliser d'abord pour tout paquet d'un écosystème connu.",
      inputSchema: {
        paquets: z
          .array(z.object({ nom: z.string().min(1), ecosysteme: z.enum(ECOSYSTEMES), version: z.string().min(1) }))
          .min(1)
          .max(50),
      },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ paquets }) => {
      try {
        return reponse(await osvRechercher(paquets));
      } catch (e) {
        return echec(e);
      }
    },
  );

  serveur.registerTool(
    'nvd_rechercher',
    {
      title: 'Recherche NVD par mot-clé',
      description:
        'Recherche des CVE par mot-clé dans la NVD, pour un logiciel hors des écosystèmes OSV (ex. « openssl 3.0.7 », « apache http server 2.4.49 »). Les résultats sont à filtrer selon la version.',
      inputSchema: { motcle: z.string().min(3).max(120) },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ motcle }) => {
      try {
        return reponse(await nvdRechercher(motcle));
      } catch (e) {
        return echec(e);
      }
    },
  );

  serveur.registerTool(
    'nvd_cve',
    {
      title: 'Fiches CVE (NVD)',
      description: 'Score CVSS, gravité, vecteur et description de CVE précises (10 au plus par appel, la NVD est lente).',
      inputSchema: { cves: listeCve.max(10) },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ cves }) => {
      try {
        return reponse(await nvdCve(cves, { cache }));
      } catch (e) {
        return echec(e);
      }
    },
  );

  serveur.registerTool(
    'kev_verifier',
    {
      title: 'Exploitation avérée (catalogue KEV de la CISA)',
      description: 'Indique si des CVE sont exploitées dans la nature (catalogue KEV), avec la date, l’usage par des rançongiciels et l’action exigée.',
      inputSchema: { cves: listeCve },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ cves }) => {
      try {
        return reponse(await kevVerifier(cves, { cache }));
      } catch (e) {
        return echec(e);
      }
    },
  );

  serveur.registerTool(
    'epss_scores',
    {
      title: "Probabilité d'exploitation (EPSS)",
      description: "Probabilité qu'une CVE soit exploitée dans les 30 jours (EPSS de FIRST, entre 0 et 1) et son centile.",
      inputSchema: { cves: listeCve },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ cves }) => {
      try {
        return reponse(await epssScores(cves));
      } catch (e) {
        return echec(e);
      }
    },
  );

  serveur.registerTool(
    'vulgariser',
    {
      title: 'Synthèse par une seconde IA (OpenRouter)',
      description:
        "Fait réécrire un texte technique par un modèle gratuit d'OpenRouter, pour la direction ou pour un technicien. Le texte ne doit contenir aucune donnée sensible : il est refusé sinon.",
      inputSchema: { texte: z.string().min(20).max(6000), public: z.enum(['direction', 'technicien']) },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ texte, public: publicVise }) => {
      try {
        return reponse(await vulgariser(texte, publicVise));
      } catch (e) {
        return echec(e);
      }
    },
  );

  return serveur;
}
