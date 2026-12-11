#!/bin/sh
# Mesure une analyse VulnAgent dans le conteneur : temps processeur et pic de mémoire (cgroup v2 du conteneur).
# Usage : sh bench.sh <conteneur> <port> [répétitions]
set -e
C=${1:-vulnagent-vulnagent-1}; P=${2:-8700}; N=${3:-1}
cg() { docker exec "$C" cat "/sys/fs/cgroup/$1"; }
champ() { echo "$1" | grep -o "\"$2\":[^,}]*" | head -1 | cut -d: -f2 | tr -d '"'; }
img=$(docker image inspect "$(docker inspect -f '{{.Config.Image}}' "$C")" -f '{{.Size}}')
i=0
while [ $i -lt "$N" ]; do
  i=$((i+1))
  docker restart "$C" >/dev/null
  until curl -sf "localhost:$P/api/sante" >/dev/null; do sleep 1; done
  sleep 10
  repos=$(cg memory.current)
  cpu0=$(cg cpu.stat | awk '/usage_usec/{print $2}')
  id=$(champ "$(curl -s -X POST "localhost:$P/api/analyses" -H 'content-type: application/json' \
    -d '{"inventaire":"jinja2==2.10\nlodash@4.17.15\nrequests==2.19.0"}')" id)
  while :; do
    meta=$(curl -s "localhost:$P/api/analyses" | grep -o "{[^{}]*\"id\":\"$id\"[^{}]*}")
    case "$meta" in *'"statut":"fini"'*|*'"statut":"echec"'*) break;; esac
    sleep 3
  done
  cpu1=$(cg cpu.stat | awk '/usage_usec/{print $2}')
  pic=$(cg memory.peak)
  echo "mesure=$i statut=$(champ "$meta" statut) duree_s=$(( $(champ "$meta" duree_ms) / 1000 )) tours=$(champ "$meta" tours) cpu_s=$(( (cpu1-cpu0)/1000000 )).$(( (cpu1-cpu0)/100000 % 10 )) pic_mo=$((pic/1048576)) repos_mo=$((repos/1048576)) image_mo=$((img/1000000))"
done
