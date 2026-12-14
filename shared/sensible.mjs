// Détecteur de données sensibles, partagé par le serveur web (avant tout envoi à une IA),
// le hook PreToolUse des agents et l'outil MCP qui appelle OpenRouter.
// Il refuse plutôt que de masquer : l'utilisateur corrige sa demande et la renvoie.

const regles = [
  {
    id: 'cle-privee',
    libelle: 'Clé privée',
    motif: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/g,
  },
  {
    id: 'jeton-cloud',
    libelle: "Jeton d'accès (AWS, GitHub, Slack, OpenAI, Anthropic, OpenRouter, Google)",
    motif:
      /\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-(?:ant-|or-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})\b/g,
  },
  {
    id: 'jwt',
    libelle: 'Jeton JWT',
    motif: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  },
  {
    id: 'mot-de-passe',
    libelle: 'Mot de passe ou secret en clair',
    motif:
      // Jusqu'à trois mots entre le mot-clé et la valeur : « mot de passe admin : … », « password is … ».
      /\b(?:password|passwd|pwd|mot[ _-]?de[ _-]?passe|mdp|secret|api[_-]?key|apikey|token|access[_-]?key)(?:[ \t]+[\p{L}\d_.@-]{1,30}){0,3}?(?:\s*[:=]|[ \t]+(?:is|est|vaut))\s*["']?[^\s"']{3,}/giu,
  },
  {
    id: 'url-identifiants',
    libelle: 'Adresse avec identifiants (utilisateur:mot de passe@)',
    motif: /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/gi,
  },
  {
    id: 'courriel',
    libelle: 'Adresse électronique',
    motif: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    id: 'iban',
    libelle: 'IBAN',
    motif: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
    valide: (m) => ibanValide(m),
  },
  {
    id: 'carte-bancaire',
    libelle: 'Numéro de carte bancaire',
    motif: /\b(?:\d[ -]?){13,19}\b/g,
    valide: (m) => luhn(m.replace(/\D/g, '')),
  },
  {
    id: 'nir',
    libelle: 'Numéro de sécurité sociale',
    motif: /\b[12][ ]?\d{2}[ ]?(?:0[1-9]|1[0-2])[ ]?(?:\d{2}|2[AB])[ ]?\d{3}[ ]?\d{3}(?:[ ]?\d{2})?\b/g,
  },
  {
    id: 'telephone',
    libelle: 'Numéro de téléphone',
    motif: /(?:\+33[ .]?[1-9]|\b0[1-9])(?:[ .-]?\d{2}){4}\b/g,
  },
  {
    id: 'nom-machine',
    libelle: 'Nom de machine',
    // Trois formes : un nom annoncé (« hostname: … »), un nom dans un domaine interne (« pc12.corp.local »),
    // un nom de convention d'entreprise (préfixe de rôle et numéro : « srv-web01 », « DC01 », « PC-COMPTA-12 »).
    // Le numéro final a 2 ou 3 chiffres : « web3 » ou « vm2 » (paquets npm) et « Server 2019 » passent.
    motif:
      /\b(?:host ?name|computer ?name|fqdn|nom d['’]h[ôo]te|nom de (?:la )?machine)\s*[:=]\s*[^\s,;]+|\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:local|lan|corp|internal|intra|intranet|localdomain|home\.arpa)\b|\b(?:srv|serveur|server|dc|ad|sql|db|web|app|pc|ws|wks|lt|vm|nas|fw|esxi?|hv|rds|exch|mail|file|print|proxy|prx|host)(?:[-_]?[a-z]+)*[-_]?\d{2,3}\b/gi,
  },
  {
    id: 'adresse-ip',
    libelle: 'Adresse IP',
    // Une version à quatre nombres (« 1.2.3.4 ») ressemble à une adresse IP : on ignore celles qu'un
    // marqueur de version précède (==, >=, @, v, version, ver).
    motif: /(?<![\w.@=<>~^v-])(?<!version |ver )(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])/g,
  },
];

function luhn(chiffres) {
  if (chiffres.length < 13 || chiffres.length > 19) return false;
  let somme = 0;
  for (let i = 0; i < chiffres.length; i++) {
    let n = Number(chiffres[chiffres.length - 1 - i]);
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    somme += n;
  }
  return somme % 10 === 0;
}

function ibanValide(brut) {
  const iban = brut.replace(/\s/g, '');
  if (iban.length < 15 || iban.length > 34) return false;
  const deplace = iban.slice(4) + iban.slice(0, 4);
  let reste = 0;
  for (const c of deplace) {
    const v = /[A-Z]/.test(c) ? String(c.charCodeAt(0) - 55) : c;
    for (const d of v) reste = (reste * 10 + Number(d)) % 97;
  }
  return reste === 1;
}

// Masque l'extrait pour l'afficher sans le recopier en entier.
function masquer(texte) {
  const t = texte.trim();
  if (t.length <= 4) return '•'.repeat(t.length);
  return t.slice(0, 2) + '•'.repeat(Math.min(t.length - 4, 12)) + t.slice(-2);
}

/**
 * Cherche les données sensibles d'un texte.
 * @param {string} texte
 * @returns {{regle: string, libelle: string, ligne: number, extrait: string}[]}
 */
export function detecter(texte) {
  if (typeof texte !== 'string' || texte === '') return [];
  const trouvailles = [];
  const lignes = texte.split(/\r?\n/);
  lignes.forEach((ligne, i) => {
    for (const r of regles) {
      for (const m of ligne.matchAll(r.motif)) {
        if (r.valide && !r.valide(m[0])) continue;
        trouvailles.push({ regle: r.id, libelle: r.libelle, ligne: i + 1, extrait: masquer(m[0]) });
      }
    }
  });
  return trouvailles;
}

/** Variante pour un objet quelconque (arguments d'un outil) : tout texte qu'il contient est examiné. */
export function detecterDans(valeur) {
  const textes = [];
  const parcourir = (v) => {
    if (typeof v === 'string') textes.push(v);
    else if (Array.isArray(v)) v.forEach(parcourir);
    else if (v && typeof v === 'object') Object.values(v).forEach(parcourir);
  };
  parcourir(valeur);
  return detecter(textes.join('\n'));
}

export const reglesConnues = regles.map(({ id, libelle }) => ({ id, libelle }));
