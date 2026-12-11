---
name: normaliser-inventaire
description: Règles pour transformer un inventaire logiciel brut en paquets (nom, écosystème OSV, version exacte). À utiliser pour lire une liste de logiciels, un requirements.txt, un package.json, un pom.xml, un go.mod, une sortie de dpkg -l ou de scanner.
---

# Normaliser un inventaire

## Écosystèmes reconnus (noms exacts d'OSV)

| Indice dans la ligne | Écosystème | Forme du nom |
|---|---|---|
| `nom==1.2.3`, requirements.txt, « pip », « Python » | `PyPI` | nom du paquet PyPI en minuscules |
| `nom@1.2.3`, package.json, « npm », « Node » | `npm` | nom npm, avec la portée (`@scope/nom`) |
| pom.xml, `groupId:artifactId`, « Maven », « Java », log4j, spring | `Maven` | `groupId:artifactId` (ex. `org.apache.logging.log4j:log4j-core`) |
| go.mod, chemin de module | `Go` | chemin complet du module |
| Cargo.toml, « Rust » | `crates.io` | nom du crate |
| .csproj, « NuGet », « .NET » | `NuGet` | identifiant NuGet |
| composer.json, « PHP » | `Packagist` | `vendor/paquet` |
| Gemfile, « Ruby » | `RubyGems` | nom du gem |
| `dpkg -l`, paquet Debian | `Debian` | nom du paquet source si connu, sinon binaire |
| `apk`, Alpine | `Alpine` | nom du paquet |

Un logiciel sans écosystème évident (serveur, produit, système : « OpenSSL 3.0.7 », « Apache httpd 2.4.49 »,
« Windows Server 2019 ») va dans `hors_ecosysteme` avec `{ "nom", "version" }` : la NVD le cherchera par mot-clé.

## Versions

- La version doit être **exacte** : `2.14.1`, pas `^2.14` ni `>=2.0`. Une contrainte sans version exacte →
  `ignores`, raison « version non exacte ».
- Retirer les préfixes `v` et les suffixes de build Debian seulement pour l'écosystème `Debian` : garder la
  version Debian complète (`1.1.1n-0+deb11u5`).
- Une ligne sans version → `ignores`, raison « sans version ».

## Sortie

```json
{
  "paquets": [{ "nom": "jinja2", "ecosysteme": "PyPI", "version": "2.4.1" }],
  "hors_ecosysteme": [{ "nom": "openssl", "version": "3.0.7" }],
  "ignores": [{ "ligne": "django>=3", "raison": "version non exacte" }]
}
```
