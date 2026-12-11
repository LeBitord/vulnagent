---
name: priorisation-vulnerabilites
description: Méthode de priorisation P1 à P4 des vulnérabilités, à partir du score CVSS, du catalogue KEV de la CISA et de l'EPSS. À utiliser pour classer des CVE et fixer leurs délais de correction.
---

# Prioriser des vulnérabilités

Trois signaux, du plus fort au plus faible :

1. **KEV** : la CVE est exploitée dans la nature (catalogue de la CISA). C'est un fait, pas une probabilité.
2. **EPSS** : probabilité d'exploitation dans les 30 jours (0 à 1).
3. **CVSS** : gravité théorique (0 à 10). Un CVSS élevé sans exploitation connue reste moins urgent qu'une faille
   moyenne exploitée.

## Règles (appliquer la première qui correspond)

| Priorité | Condition | Délai de correction |
|---|---|---|
| **P1** | KEV = oui, **ou** CVSS ≥ 9 et EPSS ≥ 0,10 | 7 jours (immédiat si KEV avec rançongiciel) |
| **P2** | CVSS ≥ 9, **ou** CVSS ≥ 7 et EPSS ≥ 0,01 | 30 jours |
| **P3** | CVSS ≥ 4, **ou** CVSS inconnu | 90 jours (CVSS inconnu : « à qualifier ») |
| **P4** | le reste | prochaine maintenance |

## Raison

Une phrase par CVE, qui cite le signal décisif : « Exploitée dans la nature (KEV, rançongiciels) », « CVSS 9,8 et
EPSS 0,42 », « CVSS 5,3, exploitation peu probable (EPSS 0,002) ».

Une vulnérabilité marquée « à confirmer » par la recherche garde sa priorité mais le signale dans sa raison.
