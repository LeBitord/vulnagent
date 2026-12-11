# VulnAgent — développement

Projet perso (cours de prompt engineering), inscrit au workspace (`C:\dev\workspace`, domaine `perso`).

- Node 24, ESM, sans framework (node:http). Tests : `npm test`.
- `agent/` est le dossier de travail de Claude Code **à l'exécution** (orchestrateur, sous-agents, skills, hooks) :
  ce n'est pas la configuration de développement.
- Données sensibles : tout nouveau point d'envoi vers une IA passe par `shared/sensible.mjs`.
- Jamais de secret dans git ni dans l'image (jeton Claude, clé OpenRouter : variables d'environnement).
- Déploiement de test : lab `mike` (Docker), joint par Tailscale SSH (`arthur@mike`).
