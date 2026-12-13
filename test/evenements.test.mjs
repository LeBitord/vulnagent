import { test } from 'node:test';
import assert from 'node:assert/strict';
import { creerTraducteur, evenementHook } from '../web/evenements.mjs';

const assistant = (contenu, parent = null) => ({ type: 'assistant', parent_tool_use_id: parent, message: { content: contenu } });
const resultat = (id, parent = null, erreur = false) => ({
  type: 'user',
  parent_tool_use_id: parent,
  message: { content: [{ type: 'tool_result', tool_use_id: id, is_error: erreur, content: [{ type: 'text', text: 'abc' }] }] },
});

test('attribue les appels d’outils au bon sous-agent', () => {
  const traduire = creerTraducteur();
  const evts = [
    { type: 'system', subtype: 'init', model: 'sonnet', mcp_servers: [{ name: 'vulndb', status: 'connected' }] },
    assistant([{ type: 'tool_use', id: 'a1', name: 'TodoWrite', input: { todos: [{ content: 'Inventaire', status: 'in_progress' }] } }]),
    assistant([{ type: 'tool_use', id: 'a2', name: 'Agent', input: { subagent_type: 'recherche', description: 'Rechercher' } }]),
    assistant([{ type: 'tool_use', id: 'b1', name: 'mcp__vulndb__osv_rechercher', input: { paquets: [] } }], 'a2'),
    resultat('b1', 'a2'),
    { type: 'system', subtype: 'permission_denied', tool_name: 'mcp__vulndb__nvd_cve', tool_use_id: 'b1' },
    resultat('a2'),
    { type: 'result', subtype: 'success', is_error: false, total_cost_usd: 0.12, duration_ms: 3000, num_turns: 4, result: '# Rapport' },
  ].flatMap(traduire);

  assert.deepEqual(evts.map((e) => e.type), ['debut', 'taches', 'agent_debut', 'outil', 'outil_fin', 'refus', 'agent_fin', 'fin']);
  const outil = evts.find((e) => e.type === 'outil');
  assert.equal(outil.agent, 'recherche');
  assert.equal(outil.mcp, true);
  assert.equal(outil.serveur, 'vulndb');
  assert.equal(outil.outil, 'osv_rechercher');
  assert.equal(evts.find((e) => e.type === 'refus').agent, 'recherche');
  assert.equal(evts.find((e) => e.type === 'agent_fin').agent, 'recherche');
  assert.equal(evts.at(-1).rapport, '# Rapport');
  assert.equal(evts.at(-1).statut, 'ok');
});

test('un hook du journal devient un événement', () => {
  const e = evenementHook({ t: 'x', hook: 'garde', evenement: 'PreToolUse', outil: 'mcp__vulndb__vulgariser', agent: 'remediation', decision: 'refus', regles: ['courriel'] });
  assert.equal(e.outil, 'vulgariser');
  assert.equal(e.agent, 'remediation');
  assert.equal(e.decision, 'refus');
  assert.equal(evenementHook({ hook: 'journal', evenement: 'Stop' }).agent, 'orchestrateur');
});

test('le rapport de remediation au format du skill fait foi', () => {
  const traduire = creerTraducteur();
  const rapport = '## 1. Synthèse\n\n- **Répartition :** P1 = 1, P2 = 0, P3 = 2, P4 = 0\n- suite';
  const evts = [
    assistant([{ type: 'tool_use', id: 'r1', name: 'Agent', input: { subagent_type: 'remediation' } }]),
    assistant([{ type: 'text', text: 'Voici le rapport.\n\n' + rapport }], 'r1'),
    { type: 'result', subtype: 'success', is_error: false, result: '# Autre rapport réécrit' },
  ].flatMap(traduire);
  assert.equal(evts.at(-1).rapport, rapport);
});

test('sans ligne Répartition, la réponse de l’orchestrateur est gardée', () => {
  const traduire = creerTraducteur();
  const evts = [
    assistant([{ type: 'tool_use', id: 'r1', name: 'Agent', input: { subagent_type: 'remediation' } }]),
    assistant([{ type: 'text', text: 'Plan seul' }], 'r1'),
    { type: 'result', subtype: 'success', is_error: false, result: '# Rapport' },
  ].flatMap(traduire);
  assert.equal(evts.at(-1).rapport, '# Rapport');
});

test('un sous-agent lancé en arrière-plan n’est pas terminé à son lancement', () => {
  const traduire = creerTraducteur();
  const lance = {
    type: 'user',
    message: { content: [{ type: 'tool_result', tool_use_id: 'a1', content: [{ type: 'text', text: 'Async agent launched successfully.\nagentId: a3f9 (internal ID)' }] }] },
  };
  const evts = [assistant([{ type: 'tool_use', id: 'a1', name: 'Agent', input: { subagent_type: 'recherche', description: 'Rechercher' } }]), lance].flatMap(traduire);
  assert.deepEqual(evts.map((e) => e.type), ['agent_debut']);
});

test('le rapport d’un remediation au premier plan est repris du rendu de l’outil Agent', () => {
  const traduire = creerTraducteur();
  const rapport = '## 1. Synthèse\n\n- **Répartition :** P1 = 0, P2 = 4, P3 = 7, P4 = 0\n- 11 vulnérabilités.';
  const evts = [
    assistant([{ type: 'tool_use', id: 'r1', name: 'Agent', input: { subagent_type: 'remediation', description: 'Plan' } }]),
    {
      type: 'user',
      message: { content: [{ type: 'tool_result', tool_use_id: 'r1', content: [{ type: 'text', text: `[Subagent hand-back]\n  ${rapport}\nagentId: a20 ` }] }] },
      tool_use_result: { status: 'completed', agentType: 'remediation', agentId: 'a20', content: [{ type: 'text', text: rapport }] },
    },
    { type: 'result', subtype: 'success', is_error: false, result: '# Rapport réécrit par l’orchestrateur' },
  ].flatMap(traduire);
  assert.deepEqual(evts.map((e) => e.type), ['agent_debut', 'agent_fin', 'fin']);
  assert.equal(evts.at(-1).rapport, rapport);
});
