#!/usr/bin/env node
// Hook de visibilité (PostToolUse, SubagentStart, SubagentStop, Stop) : écrit chaque événement dans le journal
// du traitement, que le serveur web affiche en direct. N'empêche jamais rien.
import { appendFileSync } from 'node:fs';
import { join } from 'node:path';

let brut = '';
for await (const morceau of process.stdin) brut += morceau;
const dossier = process.env.VULNAGENT_RUN_DIR;
if (!dossier) process.exit(0);

let evt = {};
try {
  evt = JSON.parse(brut || '{}');
} catch {
  process.exit(0);
}

const reponse = evt.tool_response;
const taille = reponse === undefined ? null : JSON.stringify(reponse).length;
const erreur =
  reponse && typeof reponse === 'object' && (reponse.isError || reponse.is_error) ? true : evt.hook_event_name === 'PostToolUseFailure';

appendFileSync(
  join(dossier, 'hooks.jsonl'),
  JSON.stringify({
    t: new Date().toISOString(),
    hook: 'journal',
    evenement: evt.hook_event_name,
    outil: evt.tool_name ?? null,
    tool_use_id: evt.tool_use_id ?? null,
    agent: evt.agent_type ?? null,
    agent_id: evt.agent_id ?? null,
    taille_reponse: taille,
    erreur,
  }) + '\n',
);
