// Hooks HTTP de Claude Code (V2) : Claude Code poste chaque événement au serveur web au lieu de lancer un
// processus Node par hook. Deux hooks :
//  - garde (UserPromptSubmit, PreToolUse) : refuse toute donnée sensible avant qu'elle parte vers un outil, et tout
//    appel MCP fait par un autre agent que celui qui en a la charge (l'orchestrateur délègue, il ne cherche pas) ;
//  - journal (PostToolUse, SubagentStart, SubagentStop) : trace l'activité pour l'interface.

import { detecter, detecterDans } from '../shared/sensible.mjs';

const sansPrefixeMcp = (outil) => (outil ? outil.replace(/^mcp__[^_]+__/, '') : null);

/** Agent chargé de chaque outil MCP (cf. agent/.claude/agents/*.md). */
export const RESPONSABLES = {
  osv_rechercher: 'recherche',
  nvd_rechercher: 'recherche',
  nvd_cve: 'recherche',
  kev_verifier: 'priorisation',
  epss_scores: 'priorisation',
  vulgariser: 'remediation',
};

/**
 * @param {object} evt l'événement posté par Claude Code
 * @returns {{ reponse: object, trace: object }} la réponse JSON à rendre à Claude Code, et l'événement pour l'interface
 */
export function garde(evt) {
  const prompt = evt.hook_event_name === 'UserPromptSubmit';
  const trouvailles = prompt ? detecter(evt.prompt ?? '') : detecterDans(evt.tool_input ?? {});
  const outil = sansPrefixeMcp(evt.tool_name);
  const agent = evt.agent_type || 'orchestrateur';
  const responsable = !prompt && evt.tool_name?.startsWith('mcp__') ? RESPONSABLES[outil] : undefined;
  const horsRole = responsable && responsable !== agent;
  const regles = [...new Set(trouvailles.map((f) => f.regle))];
  if (horsRole) regles.push('delegation');
  const trace = {
    type: 'hook',
    t: new Date().toISOString(),
    hook: 'garde',
    evenement: evt.hook_event_name,
    agent,
    outil,
    decision: regles.length ? 'refus' : 'accord',
    regles,
  };
  if (!regles.length) return { reponse: {}, trace };
  if (!trouvailles.length) {
    const raison = `Refusé par le garde de VulnAgent : ${outil} est le travail de l'agent « ${responsable} ». Délègue-lui cette étape avec l'outil Agent (subagent_type « ${responsable} ») au lieu de l'appeler toi-même.`;
    return { reponse: { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: raison } }, trace };
  }

  const raison = `Refusé par le garde de VulnAgent : données sensibles (${[...new Set(trouvailles.map((f) => f.libelle))].join(', ')}). Retire-les et ne les renvoie à aucun outil.`;
  const reponse = prompt
    ? { decision: 'block', reason: raison }
    : { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: raison } };
  return { reponse, trace };
}

/** @returns {object} l'événement pour l'interface */
export function journal(evt) {
  const r = evt.tool_response;
  return {
    type: 'hook',
    t: new Date().toISOString(),
    hook: 'journal',
    evenement: evt.hook_event_name,
    agent: evt.agent_type || 'orchestrateur',
    outil: sansPrefixeMcp(evt.tool_name),
    decision: null,
    regles: [],
    taille_reponse: r === undefined ? null : JSON.stringify(r).length,
  };
}
