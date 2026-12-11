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
        <span>${a.lignes} ligne${a.lignes > 1 ? 's' : ''} · ${libelles[a.statut] ?? a.statut}${a.cout_usd != null ? ` · ${a.cout_usd.toFixed(2)} $` : ''}</span>
        <span class="date">${new Date(a.creee).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' })}</span></button></li>`,
    )
    .join('');
}

function dessinerAgents() {
  $('#agents').innerHTML = AGENTS.map((a) => {
    const s = stats[a.id] || { etat: 'attente', outils: 0, mcp: 0, hooks: 0 };
    return `<li class="agent" data-etat="${s.etat}"><strong>${a.id}</strong><span class="role">${a.role}</span>
      <div class="stats">${s.outils} outils · ${s.mcp} MCP · ${s.hooks} hooks</div></li>`;
  }).join('');
  const total = Object.values(stats).reduce((acc, s) => ({ mcp: acc.mcp + s.mcp, hooks: acc.hooks + s.hooks, outils: acc.outils + s.outils }), { mcp: 0, hooks: 0, outils: 0 });
  $('#compteurs').textContent = `${total.outils} appels d’outils, dont ${total.mcp} MCP · ${total.hooks} hooks`;
}

const stat = (agent) => (stats[agent] ??= { etat: 'attente', outils: 0, mcp: 0, hooks: 0 });

function ajouterAuFil(evt) {
  let qui = evt.agent ?? '';
  let quoi = '';
  let classe = 'tout';
  switch (evt.type) {
    case 'statut':
      quoi = `<span class="etiquette agent">début</span>analyse lancée`;
      stat('orchestrateur').etat = 'en-cours';
      qui = 'vulnagent';
      break;
    case 'debut':
      quoi = `<span class="etiquette agent">session</span>modèle ${echapper(evt.modele ?? '?')} · MCP ${echapper((evt.mcp || []).join(', ') || 'aucun')}`;
      qui = 'claude code';
      break;
    case 'agent_debut':
      stat(evt.agent).etat = 'en-cours';
      quoi = `<span class="etiquette agent">délégation</span>${echapper(evt.par)} → ${echapper(evt.agent)} : ${echapper(evt.description)}`;
      qui = evt.par;
      break;
    case 'agent_fin':
      stat(evt.agent).etat = 'fini';
      quoi = `<span class="etiquette agent">rendu</span>${evt.erreur ? 'en erreur' : 'terminé'}`;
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
      classe = 'hook';
      quoi = `<span class="etiquette ${evt.decision === 'refus' ? 'refus' : 'hook'}">hook ${echapper(evt.hook)}</span>${echapper(evt.evenement)}${evt.outil ? ` · ${echapper(evt.outil)}` : ''}${evt.decision ? ` · ${evt.decision === 'refus' ? `refus (${echapper(evt.regles.join(', '))})` : 'accord'}` : ''}`;
      break;
    case 'taches':
      classe = 'taches';
      quoi = `<span class="etiquette taches">tâches</span>${evt.taches.map((t) => `${t.statut === 'completed' ? '☑' : t.statut === 'in_progress' ? '▶' : '☐'} ${echapper(t.contenu)}`).join(' · ')}`;
      break;
    case 'message':
      quoi = echapper(evt.texte);
      break;
    case 'fin':
      if (stats.orchestrateur) stats.orchestrateur.etat = 'fini';
      qui = 'vulnagent';
      quoi = `<span class="etiquette ${evt.statut === 'fini' ? 'taches' : 'refus'}">fin</span>${evt.statut === 'fini' ? 'rapport prêt' : `échec : ${echapper(evt.erreur ?? '')}`}${evt.duree_ms ? ` · ${Math.round(evt.duree_ms / 1000)} s` : ''}${evt.tours ? ` · ${evt.tours} tours` : ''}${evt.cout_usd != null ? ` · ${evt.cout_usd.toFixed(3)} $ (équivalent API)` : ''}`;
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
  $('#fil').innerHTML = '';
  dessinerAgents();
  const a = await (await fetch(`/api/analyses/${id}`)).json();
  afficherRapport(a.rapport);
  flux = new EventSource(`/api/analyses/${id}/flux`);
  flux.onmessage = async (m) => {
    const evt = JSON.parse(m.data);
    ajouterAuFil(evt);
    if (evt.type === 'fin') {
      flux.close();
      const fini = await (await fetch(`/api/analyses/${id}`)).json();
      afficherRapport(fini.rapport);
      $('#lancer').disabled = false;
      chargerHistorique();
      chargerEtat();
    }
  };
  chargerHistorique();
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
    alert('Fichier trop gros (64 Ko au plus).');
    return;
  }
  $('#inventaire').value = await f.text();
});

$('#demande').addEventListener('submit', async (e) => {
  e.preventDefault();
  const refus = $('#refus');
  refus.hidden = true;
  $('#lancer').disabled = true;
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
      $('#lancer').disabled = false;
      return;
    }
    if (!r.ok) throw new Error(corps.erreur || r.statusText);
    await ouvrir(corps.id);
  } catch (err) {
    refus.innerHTML = `<strong>Échec :</strong> ${echapper(err.message)}`;
    refus.hidden = false;
    $('#lancer').disabled = false;
  }
});

dessinerAgents();
chargerEtat();
chargerHistorique();
setInterval(chargerEtat, 15000);
