# VulnAgent

Application multi-agent de **gestion des vulnérabilités** : vous déposez l'inventaire logiciel d'un système, des
agents IA cherchent ses vulnérabilités connues, les priorisent et rédigent le plan de correction.

Projet de groupe du cours de prompt engineering (thème « VulnAgent »).

**Auteurs** : Arthur Gacon, Ismaël Villaldea et Antonin Larpin.

Image Docker : [`lebitord/vulnagent`](https://hub.docker.com/r/lebitord/vulnagent) (`1.0` = V1, `2.0` = V2 mesurée, `latest`).

![Une analyse terminée : résumé des priorités, rapport et activité des cinq agents](docs/captures/analyse.png)

## Le besoin

Une équipe qui maintient des applications reçoit des dizaines de CVE par mois. Le CVSS seul classe mal : une faille
notée 9,8 jamais exploitée passe devant une faille à 7,5 utilisée par des rançongiciels. VulnAgent croise trois
signaux publics et gratuits (CVSS, catalogue **KEV** de la CISA, **EPSS** de FIRST) pour répondre à la seule
question utile : *quoi corriger d'abord, vers quelle version, dans quel délai*. Le gain : un rapport priorisé en
quelques minutes au lieu d'une demi-journée de recherche à la main, et une synthèse lisible par la direction.

## L'interface

| | |
|---|---|
| ![Refus avant envoi d'un inventaire contenant une adresse IP et un mot de passe](docs/captures/refus.png) | ![Le rapport en thème sombre](docs/captures/rapport-sombre.png) |
| **Refus avant tout envoi** : une adresse IP ou un mot de passe bloque la demande, rien n'est enregistré. | **Rapport** : répartition des priorités, tableau priorisé, plan de correction ; thème sombre automatique. |

<img src="docs/captures/mobile.png" alt="Les étapes des agents sur un téléphone" width="260" align="right" />

- **Étapes** : les cinq agents (orchestrateur, inventaire, recherche, priorisation, remédiation), chacun avec ses
  appels d'outils, ses appels MCP et les hooks qui l'ont contrôlé, et son état en direct.
- **Fil d'activité** filtrable (outils, MCP, hooks, tâches), durée écoulée, coût en équivalent API.
- **Accessibilité** : navigation au clavier, annonces des grandes étapes aux lecteurs d'écran, contrastes AA,
  mouvement réduit si le système le demande, mise en page mobile.

<br clear="right" />

## Architecture

```mermaid
flowchart LR
  U[Navigateur] -- inventaire --> W[Serveur web<br/>node:http + SSE<br/>+ MCP + hooks en HTTP]
  W -- refus avant envoi --> G{{Détecteur de<br/>données sensibles}}
  W -- claude -p --> O[Orchestrateur<br/>Claude Code]
  O --> I[inventaire<br/>haiku]
  O --> R[recherche<br/>sonnet]
  O --> P[priorisation<br/>sonnet]
  O --> M[remediation<br/>sonnet]
  R & P & M -- MCP HTTP --> V[(Outils MCP vulndb<br/>dans le serveur web)]
  O -. hooks HTTP .-> W
  V --> OSV[OSV.dev] & NVD[NVD] & KEV[KEV CISA] & EPSS[EPSS FIRST]
  V -- vulgariser --> OR[OpenRouter<br/>modèle gratuit]
```

| Élément | Rôle | Où |
|---|---|---|
| Orchestrateur | Découpe la demande, crée les tâches, délègue aux quatre sous-agents, assemble le rapport | `agent/CLAUDE.md` |
| Sous-agents | `inventaire` (normalise), `recherche` (OSV, NVD), `priorisation` (KEV, EPSS), `remediation` (plan + seconde IA) ; chacun n'a que ses outils | `agent/.claude/agents/` |
| Skills | Normaliser un inventaire, méthode de priorisation P1-P4, format du rapport | `agent/.claude/skills/` |
| Hooks | `garde` (UserPromptSubmit, PreToolUse) refuse les données sensibles et tout appel MCP hors du rôle de l'agent (l'orchestrateur délègue, il ne cherche pas lui-même), et joint à la demande faite à remediation le rendu complet de priorisation (scores CVSS, EPSS, KEV), que l'orchestrateur avait tendance à résumer ; `journal` (PostToolUse, SubagentStart/Stop) trace l'activité et retient ce rendu. Hooks **HTTP** : Claude Code poste chaque événement au serveur web | `agent/.claude/settings.json`, `web/hooks.mjs` |
| MCP | Serveur `vulndb` : `osv_rechercher`, `nvd_rechercher`, `nvd_cve`, `kev_verifier`, `epss_scores`, `vulgariser`. Servi en **Streamable HTTP** sur `/mcp` par le serveur web (stdio pour le développement) | `mcp/vulndb/` |
| Deux IA | **Claude Code** (orchestration et sous-agents) et **OpenRouter** (synthèse pour la direction, modèle gratuit) | `mcp/vulndb/sources.mjs` |
| Interface | Formulaire, rapport, historique, et fil d'activité en direct (agents, tâches, outils, appels MCP, hooks) | `web/` |

Claude Code tourne sans interface (`claude -p --output-format stream-json`) ; le serveur traduit son flux en
événements et les diffuse au navigateur (Server-Sent Events). Les points internes (`/mcp`, `/interne/hooks/*`)
n'acceptent que la machine elle-même, avec un jeton tiré au hasard à chaque démarrage.

## V1 et V2

| | V1 (`1.0`) | V2 (`2.0`) |
|---|---|---|
| Serveur MCP | un processus Node par analyse (stdio) | dans le serveur web (HTTP) |
| Hooks | un processus Node par événement (une trentaine par analyse) | requêtes HTTP au serveur web |
| Image | `node:24-slim`, npm, Claude Code par npm, `node_modules` | distroless (Node seul, ni shell ni npm), serveur regroupé en un fichier, binaire Claude Code seul |

Mesures et méthode : [docs/benchmark.md](docs/benchmark.md).

## Sécurité et confidentialité

- **Refus avant envoi** : l'inventaire est examiné *avant* d'être transmis à une IA (adresses IP, noms de machines, mots de passe,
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
- Le serveur doit écouter sur le port 8700 : c'est l'adresse des hooks HTTP dans `agent/.claude/settings.json`.
- `sh tools/bench.sh <conteneur> <port> <n>` : mesure d'une analyse (temps processeur, pic de mémoire), sur l'hôte Docker.
- Les données des analyses vont dans `data/` (ou le volume `/data` du conteneur).
- `node tools/captures.mjs <chrome-headless-shell> <url> <id-analyse>` : refait les captures de `docs/captures/` (Chrome for Testing sans interface, piloté par le protocole DevTools, sans dépendance).

## Licence

MIT.
