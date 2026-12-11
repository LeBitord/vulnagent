// Captures d'écran du README, reproductibles.
// Usage : node tools/captures.mjs <chrome-headless-shell> <url de VulnAgent> <id d'une analyse terminée> [dossier]
// Pilote Chrome sans interface par le protocole DevTools (WebSocket intégré à Node 22+), sans dépendance.
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const [chrome, url, analyse, sortie = 'docs/captures'] = process.argv.slice(2);
if (!chrome || !url || !analyse) {
  console.error('Usage : node tools/captures.mjs <chrome> <url> <id-analyse> [dossier]');
  process.exit(2);
}
mkdirSync(sortie, { recursive: true });
const profil = mkdtempSync(join(tmpdir(), 'vulnagent-captures-'));
const PORT = 9333;
const navigateur = spawn(chrome, [`--remote-debugging-port=${PORT}`, `--user-data-dir=${profil}`, '--hide-scrollbars', 'about:blank'], { stdio: 'ignore' });
const attendre = (ms) => new Promise((r) => setTimeout(r, ms));

let page;
for (let i = 0; i < 50 && !page; i++) {
  await attendre(200);
  page = await fetch(`http://127.0.0.1:${PORT}/json/list`).then((r) => r.json()).then((l) => l.find((c) => c.type === 'page')).catch(() => null);
}
if (!page) throw new Error('Chrome ne répond pas');

const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
let n = 0;
const attente = new Map();
ws.addEventListener('message', (m) => {
  const msg = JSON.parse(m.data);
  if (msg.id && attente.has(msg.id)) {
    const { ok, ko } = attente.get(msg.id);
    attente.delete(msg.id);
    msg.error ? ko(new Error(msg.error.message)) : ok(msg.result);
  }
});
const cdp = (method, params = {}) =>
  new Promise((ok, ko) => {
    const id = ++n;
    attente.set(id, { ok, ko });
    ws.send(JSON.stringify({ id, method, params }));
  });
const js = async (expression) => (await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })).result.value;

async function ecran({ largeur, hauteur, echelle = 1, mobile = false, sombre = false }) {
  await cdp('Emulation.setDeviceMetricsOverride', { width: largeur, height: hauteur, deviceScaleFactor: echelle, mobile });
  await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: sombre ? 'dark' : 'light' }] });
}
async function ouvrir(avecAnalyse) {
  await cdp('Page.navigate', { url });
  await attendre(1500);
  if (avecAnalyse) {
    await js(`document.querySelector('#historique button[data-id="${analyse}"]').click()`);
    await attendre(3000);
  }
}
async function capturer(nom) {
  const { data } = await cdp('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(sortie, nom), Buffer.from(data, 'base64'));
  console.log(`${nom} écrit`);
}

await cdp('Page.enable');
await cdp('Runtime.enable');

// 1. Vue générale : une analyse terminée, rapport et activité des agents.
await ecran({ largeur: 1440, hauteur: 900 });
await ouvrir(true);
await js(`document.querySelector('#fil').scrollTop = 0`);
await capturer('analyse.png');

// 2. Même vue en thème sombre, le rapport amené en haut.
await ecran({ largeur: 1440, hauteur: 900, sombre: true });
await ouvrir(true);
await js(`window.scrollTo(0, document.querySelector('#rapport').offsetTop - 16)`);
await attendre(300);
await capturer('rapport-sombre.png');

// 3. Refus avant envoi : une adresse IP et un mot de passe dans l'inventaire (rien n'est enregistré).
await ecran({ largeur: 1440, hauteur: 900 });
await ouvrir(false);
await js(`document.querySelector('#inventaire').value = 'django==3.2.0\\nserveur web 10.20.30.40\\npassword=exemple-123'; document.querySelector('#lancer').click()`);
await attendre(1500);
await capturer('refus.png');

// 4. Téléphone : les étapes des agents.
await ecran({ largeur: 390, hauteur: 844, echelle: 2, mobile: true });
await ouvrir(true);
await js(`window.scrollTo(0, document.querySelector('#titre-activite').getBoundingClientRect().top + scrollY - 12)`);
await attendre(300);
await capturer('mobile.png');

ws.close();
navigateur.kill();
await attendre(500);
rmSync(profil, { recursive: true, force: true });
