import { test } from 'node:test';
import assert from 'node:assert/strict';
import { creerMemoire, garde, journal } from '../web/hooks.mjs';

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

test('le rendu de priorisation est joint à la demande faite à remediation', () => {
  const memoire = creerMemoire();
  const rendu = '[{"cve":"CVE-2021-23337","priorite":"P2","cvss":7.2,"epss":0.13637,"kev":false}]';
  journal({ hook_event_name: 'PostToolUse', session_id: 's1', tool_name: 'Agent', tool_input: { subagent_type: 'priorisation' }, tool_response: { status: 'completed', agentType: 'priorisation', content: [{ type: 'text', text: rendu }] } }, memoire);
  const appel = { hook_event_name: 'PreToolUse', session_id: 's1', tool_name: 'Agent', tool_input: { subagent_type: 'remediation', description: 'Plan', prompt: 'Rédige le plan. EPSS 0,136.' } };
  const { reponse, trace } = garde(appel, memoire);
  const sortie = reponse.hookSpecificOutput;
  assert.equal(sortie.permissionDecision, 'allow');
  assert.equal(sortie.updatedInput.subagent_type, 'remediation');
  assert.match(sortie.updatedInput.prompt, /^Rédige le plan\. EPSS 0,136\.[\s\S]*"epss":0\.13637/);
  assert.deepEqual(trace.regles, ['priorisation-jointe']);
  assert.equal(trace.decision, 'accord');
  // Autre session, autre sous-agent ou rendu en arrière-plan : rien n'est joint.
  assert.deepEqual(garde({ ...appel, session_id: 's2' }, memoire).reponse, {});
  assert.deepEqual(garde({ ...appel, tool_input: { subagent_type: 'recherche', prompt: 'x' } }, memoire).reponse, {});
});

test('un rendu en arrière-plan ou un SubagentStop sans message ne remplace pas le rendu retenu', () => {
  const memoire = creerMemoire();
  journal({ hook_event_name: 'SubagentStop', session_id: 's1', agent_type: 'priorisation', last_assistant_message: 'P2 : CVE-2020-8203, EPSS 0,040' }, memoire);
  journal({ hook_event_name: 'PostToolUse', session_id: 's1', tool_name: 'Agent', tool_input: { subagent_type: 'priorisation' }, tool_response: { status: 'async_launched', content: [{ type: 'text', text: 'Async agent launched successfully. agentId: x' }] } }, memoire);
  assert.equal(memoire.priorisation('s1'), 'P2 : CVE-2020-8203, EPSS 0,040');
});

test('un rendu de priorisation contenant une donnée sensible n’est pas joint', () => {
  const memoire = creerMemoire();
  journal({ hook_event_name: 'SubagentStop', session_id: 's1', agent_type: 'priorisation', last_assistant_message: 'P2 sur 10.0.0.5' }, memoire);
  const { reponse } = garde({ hook_event_name: 'PreToolUse', session_id: 's1', tool_name: 'Agent', tool_input: { subagent_type: 'remediation', prompt: 'x' } }, memoire);
  assert.deepEqual(reponse, {});
});
