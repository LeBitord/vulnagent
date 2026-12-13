// Traduit le flux stream-json de Claude Code en événements simples pour l'interface : qui (orchestrateur ou
// sous-agent) fait quoi (outil, appel MCP, tâches, message), et la fin du traitement.

const resumer = (v, max = 160) => {
  const s = typeof v === 'string' ? v : JSON.stringify(v);
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
};

export function creerTraducteur() {
  const agentParOutil = new Map(); // id d'un appel à l'outil Agent → nom du sous-agent
  const outils = new Map(); // id d'un appel d'outil → { agent, outil }

  const taches = new Map(); // numéro → { contenu, statut } (outils TaskCreate / TaskUpdate)
  const creations = new Map(); // id de l'appel TaskCreate → intitulé, en attendant son numéro
  let initVu = false;
  // Rapport rendu par l'agent remediation au format du skill (ligne « Répartition ») : c'est lui qui fait foi,
  // l'orchestrateur ayant tendance à le réécrire. Sinon, la réponse finale de l'orchestrateur.
  let rapportRemediation = '';
  const listeTaches = () => [...taches.values()];
  const retenirRemediation = (texte) => {
    if (!/R[ée]partition\W*P1\s*=/i.test(texte)) return;
    const debut = texte.search(/^#{1,2} |^- \*\*R[ée]partition/m);
    rapportRemediation = texte.slice(Math.max(debut, 0)).trim();
  };

  const agentDe = (parent) => (parent ? agentParOutil.get(parent) || 'sous-agent' : 'orchestrateur');

  /** @returns {object[]} les événements de l'interface correspondant à une ligne du flux */
  return function traduire(ligne) {
    const t = new Date().toISOString();
    const e = ligne;
    const sortie = [];

    if (e.type === 'system' && e.subtype === 'init') {
      if (initVu) return sortie; // chaque sous-agent renvoie aussi un init
      initVu = true;
      sortie.push({
        type: 'debut',
        t,
        modele: e.model,
        mcp: (e.mcp_servers || []).map((s) => `${s.name} (${s.status})`),
        agents: e.agents || [],
        skills: e.skills || [],
      });
    } else if (e.type === 'system' && e.subtype === 'permission_denied') {
      sortie.push({ type: 'refus', t, agent: outils.get(e.tool_use_id)?.agent ?? 'orchestrateur', outil: e.tool_name });
    } else if (e.type === 'assistant' && Array.isArray(e.message?.content)) {
      const agent = agentDe(e.parent_tool_use_id);
      for (const c of e.message.content) {
        if (c.type === 'text' && c.text.trim()) {
          // Les sous-agents tournent en arrière-plan : leur rapport se lit dans leurs propres messages.
          if (agent === 'remediation') retenirRemediation(c.text);
          sortie.push({ type: 'message', t, agent, texte: resumer(c.text.trim(), 280) });
        } else if (c.type === 'tool_use') {
          if (c.name === 'Agent' || c.name === 'Task') {
            const sousAgent = c.input?.subagent_type || 'sous-agent';
            agentParOutil.set(c.id, sousAgent);
            outils.set(c.id, { agent, outil: c.name });
            sortie.push({ type: 'agent_debut', t, agent: sousAgent, par: agent, description: c.input?.description ?? '' });
          } else if (c.name === 'TaskCreate') {
            outils.set(c.id, { agent, outil: c.name });
            creations.set(c.id, c.input?.subject || c.input?.description || 'tâche');
          } else if (c.name === 'TaskUpdate') {
            outils.set(c.id, { agent, outil: c.name });
            const tache = taches.get(String(c.input?.taskId));
            if (tache && c.input?.status) {
              tache.statut = c.input.status;
              sortie.push({ type: 'taches', t, agent, taches: listeTaches() });
            }
          } else if (c.name === 'TaskList' || c.name === 'TaskGet') {
            outils.set(c.id, { agent, outil: c.name });
          } else if (c.name === 'TodoWrite') {
            outils.set(c.id, { agent, outil: c.name });
            sortie.push({
              type: 'taches',
              t,
              agent,
              taches: (c.input?.todos || []).map((td) => ({ contenu: td.content, statut: td.status })),
            });
          } else {
            outils.set(c.id, { agent, outil: c.name });
            const mcp = c.name.startsWith('mcp__');
            sortie.push({
              type: 'outil',
              t,
              agent,
              id: c.id,
              outil: mcp ? c.name.split('__').slice(2).join('__') : c.name,
              serveur: mcp ? c.name.split('__')[1] : null,
              mcp,
              entree: resumer(c.input ?? {}),
            });
          }
        }
      }
    } else if (e.type === 'user' && Array.isArray(e.message?.content)) {
      // Sous-agent au premier plan : ses messages ne passent pas dans le flux, son rapport arrive dans le rendu
      // structuré de l'outil Agent (tool_use_result.content, avec agentType).
      const rendu = e.tool_use_result;
      if (rendu?.agentType === 'remediation' && Array.isArray(rendu.content)) retenirRemediation(rendu.content.map((x) => x.text ?? '').join(''));
      for (const c of e.message.content) {
        if (c.type !== 'tool_result') continue;
        const appel = outils.get(c.tool_use_id);
        if (!appel) continue;
        if (agentParOutil.has(c.tool_use_id)) {
          // Un sous-agent lancé en arrière-plan rend tout de suite « Async agent launched… » : ce n'est pas sa fin.
          // Sa fin réelle arrive par le hook SubagentStop (journal), que l'interface suit aussi.
          const texte = Array.isArray(c.content) ? c.content.map((x) => x.text ?? '').join('') : String(c.content ?? '');
          if (!c.is_error && /async agent launched/i.test(texte)) continue;
          sortie.push({ type: 'agent_fin', t, agent: agentParOutil.get(c.tool_use_id), erreur: Boolean(c.is_error) });
        } else if (appel.outil === 'TaskCreate') {
          const texte = Array.isArray(c.content) ? c.content.map((x) => x.text ?? '').join('') : String(c.content ?? '');
          const numero = texte.match(/#(\d+)/)?.[1] ?? String(taches.size + 1);
          taches.set(numero, { contenu: creations.get(c.tool_use_id), statut: 'pending' });
          sortie.push({ type: 'taches', t, agent: appel.agent, taches: listeTaches() });
        } else if (!['TodoWrite', 'TaskUpdate', 'TaskList', 'TaskGet'].includes(appel.outil)) {
          const texte = Array.isArray(c.content) ? c.content.map((x) => x.text ?? '').join('') : String(c.content ?? '');
          sortie.push({ type: 'outil_fin', t, agent: appel.agent, id: c.tool_use_id, erreur: Boolean(c.is_error), taille: texte.length });
        }
      }
    } else if (e.type === 'result') {
      sortie.push({
        type: 'fin',
        t,
        statut: e.is_error || e.subtype !== 'success' ? 'echec' : 'ok',
        cout_usd: e.total_cost_usd ?? null,
        duree_ms: e.duration_ms ?? null,
        tours: e.num_turns ?? null,
        rapport: rapportRemediation || (typeof e.result === 'string' ? e.result : ''),
      });
    }
    return sortie;
  };
}

/** Une ligne du journal des hooks (hooks.jsonl) devient un événement « hook ». */
export function evenementHook(h) {
  return {
    type: 'hook',
    t: h.t,
    hook: h.hook,
    evenement: h.evenement,
    agent: h.agent || 'orchestrateur',
    outil: h.outil ? h.outil.replace(/^mcp__[^_]+__/, '') : null,
    decision: h.decision ?? null,
    regles: h.regles ?? [],
  };
}
