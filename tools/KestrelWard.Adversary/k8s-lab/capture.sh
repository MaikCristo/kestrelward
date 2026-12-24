#!/usr/bin/env bash
# Executa técnicas INOFENSIVAS em pods do namespace kw-lab e captura o JSON real do Falco e do Tetragon.
# Roda dentro da VM do laboratório. Saída: ~/falco.jsonl e ~/tetragon.jsonl.
set -u
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"
APP=$(kubectl get pod -n kw-lab -l app=kw-lab-app -o name | head -1); APP=${APP#pod/}
START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
run() { local pod=$1; shift; kubectl exec -n kw-lab "$pod" -- "$@" >/dev/null 2>&1; }
shell() { script -qec "kubectl exec -it -n kw-lab $1 -- bash -c 'id; sleep 1'" /dev/null </dev/null >/dev/null; }

shell "$APP"                                                                  # T1059
run "$APP" cat /etc/shadow                                                    # T1552.001
run "$APP" cat /var/run/secrets/kubernetes.io/serviceaccount/token            # T1552.001
run "$APP" curl -s -m 2 http://169.254.169.254/                               # T1552.005
run "$APP" sh -c 'cp /bin/true /tmp/kw-synthetic-bin; /tmp/kw-synthetic-bin'  # T1105
run "$APP" perl -e 'syscall(105,0)'                                           # T1548: setuid(0)
run "$APP" perl -e 'my $p=fork(); if(!$p){sleep 2; exit} select(undef,undef,undef,0.3); syscall(101,16,$p,0,0); waitpid($p,0); syscall(101,17,$p,0,0); kill 9,$p'  # T1055.008
run "$APP" curl -sk -m 3 https://kubernetes.default.svc/version               # benigno
shell kw-lab-neighbor                                                         # vizinho: T1059
run kw-lab-neighbor sh -c 'echo x > /tmp/release_agent'                       # vizinho: T1611
sleep 6
kubectl logs -n falco ds/falco -c falco --since-time="$START" | tr -d '\r' | grep '^{' | grep '"kw-lab"' > "$HOME/falco.jsonl"
kubectl logs -n kube-system ds/tetragon -c export-stdout --since-time="$START" | grep '"namespace":"kw-lab"' > "$HOME/tetragon.jsonl"
echo "alvo: $APP"; wc -l "$HOME/falco.jsonl" "$HOME/tetragon.jsonl"
