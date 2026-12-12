import { test } from 'node:test';
import assert from 'node:assert/strict';
import { garde, journal } from '../web/hooks.mjs';

test('garde laisse passer un appel sans donnée sensible', () => {
  const { reponse, trace } = garde({ hook_event_name: 'PreToolUse', tool_name: 'mcp__vulndb__osv_rechercher', agent_type: 'recherche', tool_input: { paquets: [{ nom: 'lodash', ecosysteme: 'npm', version: '4.17.15' }] } });
  assert.deepEqual(reponse, {});
  assert.equal(trace.decision, 'accord');
  assert.equal(trace.agent, 'recherche');
  assert.equal(trace.outil, 'osv_rechercher');
});

test('garde refuse un appel d’outil contenant une donnée sensible', () => {
  const { reponse, trace } = garde({ hook_event_name: 'PreToolUse', tool_name: 'mcp__vulndb__vulgariser', agent_type: 'remediation', tool_input: { texte: 'serveur 10.0.0.5' } });
  assert.equal(reponse.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(reponse.hookSpecificOutput.permissionDecisionReason, /Adresse IP/);
  assert.equal(trace.decision, 'refus');
  assert.deepEqual(trace.regles, ['adresse-ip']);
  assert.equal(trace.agent, 'remediation');
});

test('garde bloque une demande sensible', () => {
  const { reponse } = garde({ hook_event_name: 'UserPromptSubmit', prompt: 'password=Hunter22' });
  assert.equal(reponse.decision, 'block');
});

test('journal trace un événement', () => {
  const t = journal({ hook_event_name: 'PostToolUse', tool_name: 'mcp__vulndb__kev_verifier', agent_type: 'priorisation', tool_response: { ok: true } });
  assert.equal(t.hook, 'journal');
  assert.equal(t.outil, 'kev_verifier');
  assert.equal(t.taille_reponse, 11);
});

test('garde renvoie l’orchestrateur vers le bon sous-agent', () => {
  const { reponse, trace } = garde({ hook_event_name: 'PreToolUse', tool_name: 'mcp__vulndb__kev_verifier', tool_input: { cves: ['CVE-2021-44228'] } });
  assert.equal(reponse.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(reponse.hookSpecificOutput.permissionDecisionReason, /priorisation/);
  assert.deepEqual(trace.regles, ['delegation']);
});

test('garde laisse chaque sous-agent utiliser ses propres outils seulement', () => {
  assert.deepEqual(garde({ hook_event_name: 'PreToolUse', tool_name: 'mcp__vulndb__vulgariser', agent_type: 'remediation', tool_input: { texte: 'résumé' } }).reponse, {});
  assert.equal(garde({ hook_event_name: 'PreToolUse', tool_name: 'mcp__vulndb__vulgariser', agent_type: 'recherche', tool_input: { texte: 'résumé' } }).trace.decision, 'refus');
  assert.deepEqual(garde({ hook_event_name: 'PreToolUse', tool_name: 'Agent', tool_input: { subagent_type: 'recherche' } }).reponse, {});
});
