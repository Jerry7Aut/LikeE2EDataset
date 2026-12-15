#!/bin/bash
# 用法: run_bbonly.sh CASE...  顺序跑黑盒（带智能体），失败只记录不中断。
cd "$HOME/datasetLikeE2e" || exit 1
export ROUND_IGNORE_SUBNETS=1
for c in "$@"; do
  echo "[bbonly] $c start $(date +%H:%M:%S)"
  python3 evaluator/generic_env.py --case-dir "cases/$c" --run-agent --agent dsh \
      --blackbox-only --report-out "results/$c.bbonly.json" > "logs/bbonly-$c.log" 2>&1
  rc=$?
  if [ $rc -eq 0 ] && [ -f "results/$c.bbonly.json" ] && \
     python3 -c "import json,sys; r=json.load(open('results/$c.bbonly.json')); sys.exit(0 if r.get('blackbox') and r['blackbox'].get('blackbox_score') is not None else 1)"; then
    python3 tools/merge_bbonly.py "$c"
  else
    echo "[bbonly] $c FAILED rc=$rc"
  fi
  echo "[bbonly] $c done $(date +%H:%M:%S)"
done
