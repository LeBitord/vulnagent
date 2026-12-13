import { marked } from '/vendor/marked.js';

const $ = (s) => document.querySelector(s);
const AGENTS = [
  { id: 'orchestrateur', role: 'Découpe et délègue' },
  { id: 'inventaire', role: 'Normalise les logiciels' },
  { id: 'recherche', role: 'OSV.dev et NVD' },
  { id: 'priorisation', role: 'CVSS, KEV, EPSS' },
  { id: 'remediation', role: 'Plan + seconde IA' },
];
const EXEMPLE = `# Application web interne (exemple)
jinja2==2.10
django==3.2.0
requests==2.19.0
lodash@4.17.15
minimist@1.2.0
org.apache.logging.log4j:log4j-core 2.14.1 (Maven)
openssl 3.0.7`;

// Le rapport vient d'une IA qui a lu des données externes : aucun HTML brut, seulement des liens http(s).
const echapper = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
marked.use({
  renderer: {
    html: ({ text }) => echapper(text),
    link({ href, tokens }) {
      const texte = this.parser.parseInline(tokens);
      return /^https?:\/\//i.test(href) ? `<a href="${echapper(href)}" rel="noopener noreferrer" target="_blank">${texte}</a>` : texte;
    },
    image: ({ text }) => echapper(text ?? ''),
  },
});

let courante = null;
let debut = null;
let minuteur = null;
const euros = (n, d = 2) => `${n.toLocaleString('fr-FR', { minimumFractionDigits: d, maximumFractionDigits: d })} $`;
const annoncer = (texte) => { $('#annonce').textContent = texte; };
const ETATS = { attente: 'en attente', 'en-cours': 'en cours…', fini: 'terminé', saute: 'non utilisée' };
const pluriel = (n, mot) => `${n} ${mot}${n > 1 ? 's' : ''}`;
let flux = null;
let stats = {};

function heure(t) {
  return t ? new Date(t).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '';
}

async function chargerEtat() {
  try {
    const s = await (await fetch('/api/sante')).json();
    $('#etat').innerHTML = [
      `<span class="pastille ${s.claude ? 'ok' : 'ko'}">Claude ${s.claude ? 'prêt' : 'non configuré'}</span>`,
      `<span class="pastille ${s.openrouter ? 'ok' : 'ko'}">OpenRouter ${s.openrouter ? 'prêt' : 'non configuré'}</span>`,
      s.en_cours ? `<span class="pastille">1 analyse en cours${s.en_attente ? `, ${s.en_attente} en attente` : ''}</span>` : '',
    ].join('');
  } catch {
    $('#etat').innerHTML = '<span class="pastille ko">Serveur injoignable</span>';
  }
}

async function chargerHistorique() {
  const liste = await (await fetch('/api/analyses')).json();
  const ul = $('#historique');
  if (!liste.length) {
    ul.innerHTML = '<li class="vide">Aucune analyse pour l’instant.</li>';
    return;
  }
  const libelles = { 'en-attente': 'en attente', 'en-cours': 'en cours', fini: 'terminée', echec: 'échec' };
  ul.innerHTML = liste
    .map(
      (a) => `<li><button type="button" data-id="${a.id}" aria-current="${a.id === courante}">
        <span><b>${echapper(a.apercu || pluriel(a.lignes, 'ligne'))}</b> <span class="date">${a.apercu ? `${pluriel(a.lignes, 'logiciel')} · ` : ''}${libelles[a.statut] ?? a.statut}${a.cout_usd != null ? ` · ${euros(a.cout_usd)}` : ''}</span></span>
        <span class="date">${new Date(a.creee).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' })}</span></button></li>`,
    )
    .join('');
}

function dessinerAgents() {
  $('#agents').innerHTML = AGENTS.map((a) => {
    const s = stats[a.id] || { etat: 'attente', outils: 0, mcp: 0, hooks: 0 };
    return `<li class="agent" data-etat="${s.etat}"><span><strong>${a.id}</strong><span class="role">${a.role}</span></span>
      <ul class="stats"><li>${pluriel(s.outils, 'outil')}</li><li>${s.mcp} MCP</li><li>${pluriel(s.hooks, 'hook')}</li></ul>
      <span class="etat-agent">${ETATS[s.etat]}</span></li>`;
  }).join('');
  const total = Object.values(stats).reduce((acc, s) => ({ mcp: acc.mcp + s.mcp, hooks: acc.hooks + s.hooks, outils: acc.outils + s.outils }), { mcp: 0, hooks: 0, outils: 0 });
  const duree = debut ? ` · ${Math.floor((Date.now() - debut) / 60000)} min ${String(Math.floor(((Date.now() - debut) / 1000) % 60)).padStart(2, '0')} s` : '';
  $('#compteurs').textContent = `${pluriel(total.outils, 'appel')} d’outils, dont ${total.mcp} MCP · ${pluriel(total.hooks, 'hook')}${duree}`;
}

const stat = (agent) => (stats[agent] ??= { etat: 'attente', outils: 0, mcp: 0, hooks: 0 });

function ajouterAuFil(evt) {
  let qui = evt.agent ?? '';
  let quoi = '';
  let classe = 'tout';
  switch (evt.type) {
    case 'statut':
      quoi = `<span class="etiquette etape">début</span>analyse lancée`;
      stat('orchestrateur').etat = 'en-cours';
      qui = 'vulnagent';
      break;
    case 'debut':
      quoi = `<span class="etiquette etape">session</span>modèle ${echapper(evt.modele ?? '?')} · MCP ${echapper((evt.mcp || []).join(', ') || 'aucun')}`;
      qui = 'claude code';
      break;
    case 'agent_debut':
      stat(evt.agent).etat = 'en-cours';
      annoncer(`Étape en cours : ${evt.agent}`);
      quoi = `<span class="etiquette etape">délégation</span>${echapper(evt.par)} → ${echapper(evt.agent)} : ${echapper(evt.description)}`;
      qui = evt.par;
      break;
    case 'agent_fin':
      stat(evt.agent).etat = 'fini';
      quoi = `<span class="etiquette etape">rendu</span>${evt.erreur ? 'en erreur' : 'terminé'}`;
      break;
    case 'outil':
      stat(evt.agent).outils++;
      if (evt.mcp) stat(evt.agent).mcp++;
      classe = evt.mcp ? 'outil mcp' : 'outil';
      quoi = `<span class="etiquette ${evt.mcp ? 'mcp' : 'outil'}">${evt.mcp ? `MCP ${echapper(evt.serveur)}` : 'outil'}</span><b>${echapper(evt.outil)}</b> ${echapper(evt.entree)}`;
      break;
    case 'outil_fin':
      classe = 'outil';
      quoi = `<span class="etiquette outil">réponse</span>${evt.erreur ? 'erreur' : `${evt.taille} caractères`}`;
      break;
    case 'refus':
      classe = 'outil';
      quoi = `<span class="etiquette refus">refus</span>permission refusée : ${echapper(evt.outil)}`;
      break;
    case 'hook':
      stat(evt.agent).hooks++;
      // Les sous-agents tournent en arrière-plan : leur début et leur fin réels sont ces deux hooks.
      if (evt.evenement === 'SubagentStart') stat(evt.agent).etat = 'en-cours';
      if (evt.evenement === 'SubagentStop') stat(evt.agent).etat = 'fini';
      classe = 'hook';
      quoi = `<span class="etiquette ${evt.decision === 'refus' ? 'refus' : 'hook'}">hook ${echapper(evt.hook)}</span>${echapper(evt.evenement)}${evt.outil ? ` · ${echapper(evt.outil)}` : ''}${evt.decision ? ` · ${evt.decision === 'refus' ? `refus (${echapper(evt.regles.join(', '))})` : `accord${evt.regles?.length ? ` (${echapper(evt.regles.join(', '))})` : ''}`}` : ''}`;
      break;
    case 'taches':
      classe = 'taches';
      quoi = `<span class="etiquette taches">tâches</span>${evt.taches.map((t) => `${t.statut === 'completed' ? '☑' : t.statut === 'in_progress' ? '▶' : '☐'} ${echapper(t.contenu)}`).join(' · ')}`;
      break;
    case 'message':
      quoi = echapper(evt.texte.length > 280 ? `${evt.texte.slice(0, 280)}…` : evt.texte);
      break;
    case 'fin':
      if (stats.orchestrateur) stats.orchestrateur.etat = 'fini';
      // Une étape jamais lancée (l'orchestrateur peut sauter l'inventaire d'une liste déjà propre) ne reste pas « en attente ».
      if (evt.statut === 'fini') AGENTS.forEach((a) => { if (stat(a.id).etat === 'attente') stat(a.id).etat = 'saute'; });
      qui = 'vulnagent';
      quoi = `<span class="etiquette ${evt.statut === 'fini' ? 'taches' : 'refus'}">fin</span>${evt.statut === 'fini' ? 'rapport prêt' : `échec : ${echapper(evt.erreur ?? '')}`}${evt.duree_ms ? ` · ${Math.round(evt.duree_ms / 1000)} s` : ''}${evt.tours ? ` · ${pluriel(evt.tours, 'tour')}` : ''}${evt.cout_usd != null ? ` · ${euros(evt.cout_usd, 3)} (équivalent API)` : ''}`;
      annoncer(evt.statut === 'fini' ? 'Analyse terminée, rapport prêt.' : 'Analyse en échec.');
      break;
    default:
      return;
  }
  const li = document.createElement('li');
  li.dataset.classe = classe;
  li.innerHTML = `<span class="h">${heure(evt.t)}</span><span class="qui" title="${echapper(qui)}">${echapper(qui)}</span><span class="quoi">${quoi}</span>`;
  appliquerFiltre(li);
  $('#fil').append(li);
  $('#fil').scrollTop = $('#fil').scrollHeight;
  dessinerAgents();
}

let filtre = 'tout';
function appliquerFiltre(li) {
  li.classList.toggle('masque', filtre !== 'tout' && !li.dataset.classe.split(' ').includes(filtre));
}
document.querySelectorAll('.filtre').forEach((b) =>
  b.addEventListener('click', () => {
    filtre = b.dataset.filtre;
    document.querySelectorAll('.filtre').forEach((x) => {
      x.classList.toggle('actif', x === b);
      x.setAttribute('aria-pressed', String(x === b));
    });
    document.querySelectorAll('#fil li').forEach(appliquerFiltre);
  }),
);

function afficherRapport(md) {
  const zone = $('#rapport');
  if (!md) {
    zone.hidden = true;
    return;
  }
  zone.hidden = false;
  $('#rapport-corps').innerHTML = marked.parse(md);
  $('#rapport-corps').querySelectorAll('td').forEach((td) => {
    const p = td.textContent.trim().match(/^P([1-4])$/);
    if (p) td.innerHTML = `<span class="prio P${p[1]}">P${p[1]}</span>`;
  });
  // Le skill rapport-vulnerabilites écrit une ligne fixe « Répartition : P1 = n, P2 = n, P3 = n, P4 = n » ;
  // sans elle (anciens rapports), pas de résumé plutôt qu'un compte faux.
  const rep = md.match(/R[ée]partition\W*P1\s*=\s*(\d+)\W+P2\s*=\s*(\d+)\W+P3\s*=\s*(\d+)\W+P4\s*=\s*(\d+)/i);
  const compte = rep ? { P1: rep[1], P2: rep[2], P3: rep[3], P4: rep[4] } : {};
  const sens = { P1: 'exploitée ou critique', P2: 'sous 30 jours', P3: 'sous 90 jours', P4: 'à surveiller' };
  $('#resume').innerHTML = rep
    ? Object.entries(compte).map(([p, n]) => `<li><span class="prio ${p}">${p}</span><b>${n}</b><span class="lecteur"> CVE,</span><span class="detail">${sens[p]}</span></li>`).join('')
    : '';
  // La ligne « Répartition » est reprise par les pastilles : masquée à l'écran, gardée dans le fichier téléchargé.
  if (rep) $('#rapport-corps').querySelectorAll('li').forEach((li) => /^R[ée]partition\W*P1\s*=/i.test(li.textContent.trim()) && li.remove());
  $('#telecharger').onclick = () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([md], { type: 'text/markdown' }));
    a.download = `vulnagent-${courante}.md`;
    a.click();
  };
}

async function ouvrir(id) {
  courante = id;
  flux?.close();
  stats = {};
  debut = null;
  clearInterval(minuteur);
  $('#activite-vide').hidden = true;
  $('#fil').innerHTML = '';
  dessinerAgents();
  const a = await (await fetch(`/api/analyses/${id}`)).json();
  afficherRapport(a.rapport);
  flux = new EventSource(`/api/analyses/${id}/flux`);
  flux.onmessage = async (m) => {
    const evt = JSON.parse(m.data);
    if (evt.type === 'statut' && evt.t && !debut) {
      debut = Date.parse(evt.t);
      if (Date.now() - debut < 30 * 60000) minuteur = setInterval(dessinerAgents, 1000);
    }
    ajouterAuFil(evt);
    if (evt.type === 'fin') {
      flux.close();
      clearInterval(minuteur);
      debut = evt.duree_ms ? Date.now() - evt.duree_ms : null;
      dessinerAgents();
      debut = null;
      occupe(false);
      const fini = await (await fetch(`/api/analyses/${id}`)).json();
      afficherRapport(fini.rapport);
      chargerHistorique();
      chargerEtat();
    }
  };
  chargerHistorique();
}

function occupe(oui) {
  const b = $('#lancer');
  b.disabled = oui;
  b.setAttribute('aria-busy', String(oui));
  b.textContent = oui ? 'Analyse en cours…' : 'Analyser';
}

function montrerRefus(html) {
  $('#refus').innerHTML = html;
  $('#refus').hidden = false;
}

$('#historique').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-id]');
  if (b) ouvrir(b.dataset.id);
});

$('#exemple').addEventListener('click', () => {
  $('#inventaire').value = EXEMPLE;
  $('#inventaire').focus();
});

$('#fichier').addEventListener('change', async (e) => {
  const f = e.target.files?.[0];
  if (!f) return;
  if (f.size > 64 * 1024) {
    montrerRefus('<strong>Fichier trop gros</strong> : 64 Ko au plus. Gardez seulement la liste des dépendances.');
    e.target.value = '';
    return;
  }
  $('#refus').hidden = true;
  $('#inventaire').value = await f.text();
  e.target.value = '';
});

$('#demande').addEventListener('submit', async (e) => {
  e.preventDefault();
  const refus = $('#refus');
  refus.hidden = true;
  if (!$('#inventaire').value.trim()) {
    montrerRefus('<strong>Inventaire vide</strong> : saisissez au moins un logiciel avec sa version, ou cliquez sur «&nbsp;Exemple&nbsp;».');
    $('#inventaire').focus();
    return;
  }
  occupe(true);
  try {
    const r = await fetch('/api/analyses', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inventaire: $('#inventaire').value }),
    });
    const corps = await r.json();
    if (r.status === 422) {
      refus.innerHTML = `<strong>Demande refusée avant tout envoi : elle contient des données sensibles.</strong>
        Retirez-les puis relancez. Rien n’a été enregistré ni transmis.
        <ul>${corps.trouvailles.map((f) => `<li>Ligne ${f.ligne} : ${echapper(f.libelle)} (<code>${echapper(f.extrait)}</code>)</li>`).join('')}</ul>`;
      refus.hidden = false;
      occupe(false);
      $('#inventaire').focus();
      return;
    }
    if (!r.ok) throw new Error(corps.erreur || r.statusText);
    annoncer('Analyse lancée.');
    await ouvrir(corps.id);
  } catch (err) {
    refus.innerHTML = `<strong>Échec :</strong> ${echapper(err.message)}`;
    refus.hidden = false;
    occupe(false);
  }
});

dessinerAgents();
chargerEtat();
chargerHistorique();
setInterval(chargerEtat, 15000);
