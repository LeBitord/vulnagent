// Score de base CVSS 3.x calculé depuis le vecteur (spécification FIRST CVSS v3.1, §7).
// OSV ne donne que le vecteur : sans ce calcul, les CVE d'un paquet comme Django arrivaient sans score.

const POIDS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};

/** Arrondi supérieur à une décimale, tel que défini par CVSS v3.1 (annexe A). */
function arrondiSup(x) {
  const entier = Math.round(x * 100000);
  return entier % 10000 === 0 ? entier / 100000 : (Math.floor(entier / 10000) + 1) / 10;
}

export function gravite(score) {
  if (score == null) return null;
  if (score === 0) return 'NONE';
  if (score < 4) return 'LOW';
  if (score < 7) return 'MEDIUM';
  if (score < 9) return 'HIGH';
  return 'CRITICAL';
}

/** Score de base d'un vecteur « CVSS:3.0/… » ou « CVSS:3.1/… » ; null si le vecteur est d'une autre version ou incomplet. */
export function scoreCvss3(vecteur) {
  const parties = String(vecteur || '').trim().split('/');
  if (!/^CVSS:3\.[01]$/.test(parties[0])) return null;
  const m = Object.fromEntries(parties.slice(1).map((p) => p.split(':')));
  const change = m.S === 'C';
  const pr = { N: 0.85, L: change ? 0.68 : 0.62, H: change ? 0.5 : 0.27 }[m.PR];
  const [av, ac, ui] = [POIDS.AV[m.AV], POIDS.AC[m.AC], POIDS.UI[m.UI]];
  const [c, i, a] = [POIDS.CIA[m.C], POIDS.CIA[m.I], POIDS.CIA[m.A]];
  if ([av, ac, ui, pr, c, i, a].includes(undefined) || !['U', 'C'].includes(m.S)) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = change ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploitabilite = 8.22 * av * ac * pr * ui;
  return arrondiSup(Math.min((change ? 1.08 : 1) * (impact + exploitabilite), 10));
}
