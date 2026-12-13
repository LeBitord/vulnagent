// Hooks HTTP de Claude Code (V2) : Claude Code poste chaque événement au serveur web au lieu de lancer un
// processus Node par hook. Deux hooks :
//  - garde (UserPromptSubmit, PreToolUse) : refuse toute donnée sensible avant qu'elle parte vers un outil, et tout
//    appel MCP fait par un autre agent que celui qui en a la charge (l'orchestrateur délègue, il ne cherche pas) ;
//  - journal (PostToolUse, SubagentStart, SubagentStop) : trace l'activité pour l'interface.
// Entre les deux, une mémoire par session : le rendu de priorisation, retenu par le journal, est ajouté par le garde à
// la demande faite à remediation. L'orchestrateur avait tendance à le résumer et à perdre les scores (CVSS, EPSS).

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

const texteDe = (v) =>
  typeof v === 'string' ? v : Array.isArray(v) ? v.map((x) => (typeof x === 'string' ? x : x?.text ?? '')).join('') : '';

/** Mémoire des rendus de sous-agents, par session de Claude Code (les dernières seulement). */
export function creerMemoire(max = 20) {
  const sessions = new Map();
  return {
    /** Retient le rendu de priorisation porté par un PostToolUse de l'outil Agent ou un SubagentStop. */
    retenir(evt) {
      let texte = '';
      if (evt.hook_event_name === 'PostToolUse' && ['Agent', 'Task'].includes(evt.tool_name)) {
        const r = evt.tool_response;
        const type = r?.agentType || evt.tool_input?.subagent_type;
        if (type === 'priorisation' && r?.status !== 'async_launched') texte = texteDe(r?.content ?? r);
      } else if (evt.hook_event_name === 'SubagentStop' && evt.agent_type === 'priorisation') {
        texte = texteDe(evt.last_assistant_message);
      }
      if (!texte.trim() || /async agent launched/i.test(texte)) return;
      sessions.delete(evt.session_id);
      sessions.set(evt.session_id, texte.trim());
      if (sessions.size > max) sessions.delete(sessions.keys().next().value);
    },
    priorisation: (session) => sessions.get(session),
  };
}

/**
 * @param {object} evt l'événement posté par Claude Code
 * @param {ReturnType<typeof creerMemoire>} [memoire] pour joindre le rendu de priorisation à la demande faite à remediation
 * @returns {{ reponse: object, trace: object }} la réponse JSON à rendre à Claude Code, et l'événement pour l'interface
 */
export function garde(evt, memoire) {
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
  if (!regles.length) {
    const rendu = enrichirRemediation(evt, memoire);
    if (rendu) {
      trace.regles = ['priorisation-jointe'];
      return { reponse: { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow', updatedInput: rendu } }, trace };
    }
    return { reponse: {}, trace };
  }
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

/** Demande à remediation complétée du rendu de priorisation, ou null s'il n'y a rien à joindre. */
function enrichirRemediation(evt, memoire) {
  if (evt.hook_event_name !== 'PreToolUse' || !['Agent', 'Task'].includes(evt.tool_name)) return null;
  if (evt.tool_input?.subagent_type !== 'remediation') return null;
  const rendu = memoire?.priorisation(evt.session_id);
  // Le rendu vient d'un outil public (CVE, scores) ; par prudence, rien n'est joint s'il contient une donnée sensible.
  if (!rendu || detecter(rendu).length) return null;
  const prompt = String(evt.tool_input.prompt ?? '');
  return {
    ...evt.tool_input,
    prompt: `${prompt}\n\n---\nRendu complet de l'agent priorisation, joint par VulnAgent : il fait foi pour les priorités, CVSS, EPSS, KEV et versions corrigées de chaque CVE.\n\n${rendu}`,
  };
}

/** @returns {object} l'événement pour l'interface */
export function journal(evt, memoire) {
  memoire?.retenir(evt);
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
