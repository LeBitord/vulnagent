#!/usr/bin/env node
// Hook UserPromptSubmit et PreToolUse : refuse toute donnée sensible avant qu'elle parte vers une IA ou un outil.
// Claude Code passe l'événement en JSON sur l'entrée standard ; le code de sortie 2 bloque l'action et
// renvoie le message d'erreur à l'agent.
import { appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { detecter, detecterDans } from '../../shared/sensible.mjs';

let brut = '';
for await (const morceau of process.stdin) brut += morceau;
const evt = JSON.parse(brut || '{}');

const trouvailles =
  evt.hook_event_name === 'UserPromptSubmit' ? detecter(evt.prompt ?? '') : detecterDans(evt.tool_input ?? {});

const dossier = process.env.VULNAGENT_RUN_DIR;
if (dossier) {
  appendFileSync(
    join(dossier, 'hooks.jsonl'),
    JSON.stringify({
      t: new Date().toISOString(),
      hook: 'garde',
      evenement: evt.hook_event_name,
      outil: evt.tool_name ?? null,
      tool_use_id: evt.tool_use_id ?? null,
      agent: evt.agent_type ?? null,
      decision: trouvailles.length ? 'refus' : 'accord',
      regles: [...new Set(trouvailles.map((f) => f.regle))],
    }) + '\n',
  );
}

if (trouvailles.length) {
  const quoi = [...new Set(trouvailles.map((f) => f.libelle))].join(', ');
  process.stderr.write(
    `Refusé par le garde de VulnAgent : données sensibles (${quoi}). Retire-les et ne les renvoie à aucun outil.\n`,
  );
  process.exit(2);
}
