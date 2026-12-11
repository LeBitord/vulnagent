---
name: rapport-vulnerabilites
description: Format du rapport final de VulnAgent (Markdown, en français) — synthèse, tableau priorisé, plan de correction, synthèse pour la direction. À utiliser pour rédiger tout ou partie du rapport.
---

# Format du rapport

Le rapport est en Markdown, en français, sans phrase d'introduction. Sections, dans cet ordre :

## 1. Synthèse

Trois à cinq puces : nombre de logiciels analysés, nombre de vulnérabilités, combien de P1 et P2, la première
action à faire. La première puce est **toujours**, à l'identique (l'interface la lit pour afficher le résumé) :

`- **Répartition :** P1 = 2, P2 = 3, P3 = 59, P4 = 0`

avec le nombre de CVE de chaque priorité, toutes comptées, même celles résumées dans le tableau.

## 2. Vulnérabilités priorisées

Un tableau, trié de P1 à P4 puis par CVSS décroissant :

| Priorité | Logiciel | Version | CVE | CVSS | EPSS | Exploitée (KEV) | Corrigée en |
|---|---|---|---|---|---|---|---|

- EPSS en pourcentage à une décimale (`42,0 %`), KEV par « oui » ou « non ».
- Au-delà de 25 lignes : garder toutes les P1 et P2, puis résumer le reste par logiciel (« 12 autres P3/P4 »).

## 3. Plan de correction

Une ligne par logiciel, dans l'ordre des priorités : version actuelle → version cible, CVE corrigées, délai. Puis
les mesures de contournement s'il n'existe pas de correctif.

## 4. Synthèse pour la direction

Le texte de la seconde IA (OpenRouter), suivi de la mention « *Rédigé par <modèle> via OpenRouter* », ou de
« *Rédigé par Claude : la seconde IA n'a pas répondu* ».

## 5. Limites

Ce que l'analyse n'a pas pu couvrir : lignes ignorées, logiciels hors écosystème non trouvés, CVE à confirmer.
