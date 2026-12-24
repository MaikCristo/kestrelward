#!/usr/bin/env bash
# Prova ponta a ponta da Etapa 18 num cluster k3s LOCAL em VM do Multipass (Git Bash no Windows, ou Linux/macOS).
# Pré-requisitos na VM: k3s, Falco (json_output=true) e Tetragon. Ver docs/RUNTIME-SENSOR.md.
# Uso: tools/KestrelWard.Adversary/k8s-lab/run.sh [nome-da-vm] [comando dotnet]
set -euo pipefail
export MSYS_NO_PATHCONV=1
VM=${1:-k3s-vm}
DOTNET=${2:-dotnet}
MP=$(command -v multipass || echo "/c/Program Files/Multipass/bin/multipass.exe")
cd "$(dirname "$0")"
REPO=$(cd ../../.. && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT   # guarda um token de laboratório de 1 h: some no fim
WORK_NATIVE=$WORK; MP_NATIVE=$MP
if command -v cygpath >/dev/null; then WORK_NATIVE=$(cygpath -m "$WORK"); MP_NATIVE=$(cygpath -m "$MP"); REPO=$(cygpath -m "$REPO"); fi
vm() { "$MP" exec "$VM" -- "$@" </dev/null; }
HOME_VM=$(vm printenv HOME | tr -d '\r')
KCFG="KUBECONFIG=$HOME_VM/.kube/config"

for f in lab.yaml tetragon-policies.yaml capture.sh; do "$MP" transfer - "$VM:$HOME_VM/$f" < "$f"; done
vm env "$KCFG" kubectl apply -f "$HOME_VM/lab.yaml" -f "$HOME_VM/tetragon-policies.yaml" >/dev/null
# Pods que sobraram em quarentena de uma execução anterior.
vm env "$KCFG" kubectl delete pod -n kw-lab -l kestrelward.io/quarantine=true --now --ignore-not-found
vm env "$KCFG" kubectl rollout status -n kw-lab deploy/kw-lab-app --timeout=90s
vm env "$KCFG" kubectl wait -n kw-lab --for=condition=Ready pod/kw-lab-neighbor --timeout=60s
sleep 3
vm env "$KCFG" bash "$HOME_VM/capture.sh"
"$MP" transfer "$VM:$HOME_VM/falco.jsonl" - > "$WORK/falco.jsonl"
vm env "$KCFG" kubectl create token kw-responder -n kw-lab --duration=1h > "$WORK/token"
vm env "$KCFG" kubectl get cm kube-root-ca.crt -n kw-lab -o 'jsonpath={.data.ca\.crt}' > "$WORK/ca.crt"
IP=$(vm env "$KCFG" kubectl get node -o 'jsonpath={.items[0].status.addresses[0].address}' | tr -d '\r')

KW_K8S_LAB_DIR=$WORK_NATIVE KW_K8S_LAB_API="https://$IP:6443" \
KW_K8S_LAB_KUBECTL="$MP_NATIVE|exec|$VM|--|env|$KCFG|kubectl" \
  "$DOTNET" test "$REPO/tests/KestrelWard.Core.Tests" -c Release --filter RuntimeK8sLab --logger "console;verbosity=normal"
cat "$WORK/result.json"; echo
