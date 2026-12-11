# V1 et V2 : mesures

Mesures du 2026-12-11 sur le lab `mike` (Intel i5-6440HQ, 4 cœurs, 16 Go, Debian 13, Docker 29), même jour, même
script, même inventaire, deux analyses par version.

## Méthode

`tools/bench.sh <conteneur> <port> <n>`, lancé sur l'hôte Docker :

1. redémarre le conteneur (le pic de mémoire du cgroup repart de zéro), attend qu'il réponde, puis 10 s ;
2. relève la mémoire au repos (`memory.current` du cgroup du conteneur) ;
3. lance l'analyse de `jinja2==2.10`, `lodash@4.17.15`, `requests==2.19.0` et attend sa fin ;
4. relève le temps processeur consommé pendant l'analyse (`cpu.stat`, `usage_usec`) et le pic de mémoire
   (`memory.peak`).

Les compteurs sont ceux du cgroup du conteneur : ils comptent **tout** ce qui tourne dedans (serveur web, Claude
Code, serveur MCP, hooks). La durée dépend surtout des réponses du modèle (réseau, file d'attente d'Anthropic) :
elle n'est pas un indicateur de l'optimisation.

## Résultats

| | V1 (`1.0`) | V2 (`2.0`) | Écart |
|---|---|---|---|
| Temps processeur par analyse | 4,4 s / 4,5 s | 2,6 s / 2,5 s | **−43 %** |
| Pic de mémoire pendant l'analyse | 116 Mo / 117 Mo | 99 Mo / 96 Mo | **−16 %** |
| Mémoire au repos | 16 Mo / 17 Mo | 21 Mo / 22 Mo | +5 Mo |
| Taille de l'image | 824 Mo | 671 Mo | **−19 %** |
| Durée de l'analyse (indicative) | 103 s / 102 s | 103 s / 106 s | = |

Les deux versions ont rendu un rapport complet (5 tours de l'orchestrateur, quatre sous-agents).

## D'où viennent les gains

- **Hooks HTTP au lieu de commandes** : la V1 lançait un processus Node par événement (une trentaine par analyse),
  chacun payant le démarrage de Node. La V2 les reçoit en requêtes HTTP dans le serveur web, déjà démarré. C'est
  sans doute l'essentiel du gain de processeur.
- **MCP en HTTP dans le serveur web** : plus de processus Node à part pour le serveur MCP pendant l'analyse. Les outils sont les mêmes, servis en « Streamable HTTP » sans état sur `/mcp`.
- **Image** : base distroless (Node seul, ni shell, ni npm, ni yarn), serveur regroupé en un seul fichier
  minifié par esbuild (plus de `node_modules`), et seulement le binaire de Claude Code (sans le paquet npm).

## Limites

- **Le repos coûte 5 Mo de plus** : le serveur charge maintenant le SDK MCP et les outils au démarrage.
- **Claude Code reste l'essentiel** : son binaire fait 300 Mo de l'image, et son processus la plus grande part
  du pic de mémoire. On ne peut pas l'alléger de l'extérieur.
- Deux mesures par version : l'ordre de grandeur est sûr, pas le pourcentage exact.
