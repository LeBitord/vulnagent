# VulnAgent

Application multi-agent de **gestion des vulnérabilités** : vous déposez l'inventaire logiciel d'un système, des
agents IA cherchent ses vulnérabilités connues, les priorisent et rédigent le plan de correction.

Projet individuel du cours de prompt engineering (thème « VulnAgent »).

Image Docker : [`lebitord/vulnagent`](https://hub.docker.com/r/lebitord/vulnagent) (`1.0` = V1, `latest`).

## Le besoin

Une équipe qui maintient des applications reçoit des dizaines de CVE par mois. Le CVSS seul classe mal : une faille
notée 9,8 jamais exploitée passe devant une faille à 7,5 utilisée par des rançongiciels. VulnAgent croise trois
signaux publics et gratuits (CVSS, catalogue **KEV** de la CISA, **EPSS** de FIRST) pour répondre à la seule
question utile : *quoi corriger d'abord, vers quelle version, dans quel délai*. Le gain : un rapport priorisé en
quelques minutes au lieu d'une demi-journée de recherche à la main, et une synthèse lisible par la direction.

## Architecture

```mermaid
flowchart LR
  U[Navigateur] -- inventaire --> W[Serveur web<br/>node:http + SSE]
  W -- refus avant envoi --> G{{Détecteur de<br/>données sensibles}}
  W -- claude -p --> O[Orchestrateur<br/>Claude Code]
  O --> I[inventaire<br/>haiku]
  O --> R[recherche<br/>sonnet]
  O --> P[priorisation<br/>sonnet]
  O --> M[remediation<br/>sonnet]
  R & P & M -- MCP stdio --> V[(Serveur MCP vulndb)]
  V --> OSV[OSV.dev] & NVD[NVD] & KEV[KEV CISA] & EPSS[EPSS FIRST]
  V -- vulgariser --> OR[OpenRouter<br/>modèle gratuit]
```

| Élément | Rôle | Où |
|---|---|---|
| Orchestrateur | Découpe la demande, crée les tâches, délègue aux quatre sous-agents, assemble le rapport | `agent/CLAUDE.md` |
| Sous-agents | `inventaire` (normalise), `recherche` (OSV, NVD), `priorisation` (KEV, EPSS), `remediation` (plan + seconde IA) ; chacun n'a que ses outils | `agent/.claude/agents/` |
| Skills | Normaliser un inventaire, méthode de priorisation P1-P4, format du rapport | `agent/.claude/skills/` |
| Hooks | `garde` (UserPromptSubmit, PreToolUse) refuse les données sensibles ; `journal` (PostToolUse, SubagentStart/Stop) trace l'activité | `agent/hooks/`, `agent/.claude/settings.json` |
| MCP | Serveur `vulndb` : `osv_rechercher`, `nvd_rechercher`, `nvd_cve`, `kev_verifier`, `epss_scores`, `vulgariser` | `mcp/vulndb/` |
| Deux IA | **Claude Code** (orchestration et sous-agents) et **OpenRouter** (synthèse pour la direction, modèle gratuit) | `mcp/vulndb/sources.mjs` |
| Interface | Formulaire, rapport, historique, et fil d'activité en direct (agents, tâches, outils, appels MCP, hooks) | `web/` |

Claude Code tourne sans interface (`claude -p --output-format stream-json`) ; le serveur traduit son flux en
événements et les diffuse au navigateur (Server-Sent Events).

## Sécurité et confidentialité

- **Refus avant envoi** : l'inventaire est examiné *avant* d'être transmis à une IA (adresses IP, mots de passe,
  jetons, clés privées, courriels, téléphones, IBAN, cartes, numéros de sécurité sociale). S'il en contient, il est
  refusé, rien n'est enregistré, et l'utilisateur voit quelle ligne pose problème (extrait masqué).
- **Seconde barrière** : le hook `garde` refait ce contrôle sur chaque appel d'outil des agents, et l'outil
  `vulgariser` le refait avant d'appeler OpenRouter.
- **Agents bridés** : ni shell, ni lecture ou écriture de fichiers, ni accès web libre ; seulement leurs outils MCP.
- **Aucun secret dans le dépôt ni dans l'image** : le jeton Claude et la clé OpenRouter sont passés au conteneur au
  démarrage (variables d'environnement). Conteneur en lecture seule, sans capacités, utilisateur non root.

## Lancer

Prérequis : Docker, un abonnement Claude (ou une clé API Anthropic), un compte OpenRouter (gratuit).

1. Créer le jeton Claude Code (une fois) : `claude setup-token`, puis copier le jeton affiché.
2. Créer une clé OpenRouter (gratuite) sur <https://openrouter.ai/keys>. Facultatif : sans elle, la synthèse pour la
   direction est écrite par Claude et le rapport le signale.
3. Écrire les deux valeurs dans un fichier `.env` à côté de `compose.yaml` (il n'est jamais versionné) :

   ```
   CLAUDE_CODE_OAUTH_TOKEN=...
   OPENROUTER_API_KEY=...
   ```

4. `docker compose up -d`, puis ouvrir <http://localhost:8700>. Compose télécharge l'image publiée
   `lebitord/vulnagent:latest` ; `docker compose up -d --build` la reconstruit depuis les sources.

Sans Docker : `npm ci`, puis `npm start` (Claude Code doit être installé et connecté).

## Développer

- `npm test` : détecteur de données sensibles et traduction du flux d'événements.
- `node mcp/vulndb/server.mjs` : le serveur MCP seul (stdio), par exemple avec l'inspecteur MCP.
- Les données des analyses vont dans `data/` (ou le volume `/data` du conteneur).

## Licence

MIT.
