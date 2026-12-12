#!/usr/bin/env bash
# Use disposable Linux CPU checkouts. No chain service or keys are needed.
set -euo pipefail
test "$(git -C "$1" rev-parse HEAD)" = 4eb0b8c5b2d18e455d5d3a73cca0befd868f4986
test -z "$(git -C "$1" status --porcelain)"
test -z "${RISC0_DEV_MODE+x}"
export ESPRESSOVM_SRC="$PWD/src"
side="$1/integrations/pq-testnet4"
python3 research/pqgc06/resource_preflight.py "$2"
bash "$side/setup.sh" "$2"
python3 research/pqgc06/resource_preflight.py "$2"
bash "$side/run.sh" "$2"
