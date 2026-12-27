#!/usr/bin/env bash
# Local module test, no provider downloads or remote resources.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp integrations/terraform/{main.tf,check.py} "$work"
cp examples/{policy.yaml,policy-tests.yaml} "$work"
export TF_VAR_policy_file=policy.yaml TF_VAR_test_cases=policy-tests.yaml
export TF_VAR_approved_sha256
TF_VAR_approved_sha256=$(shasum -a 256 "$work/policy.yaml" | cut -d' ' -f1)
cd "$work"
runner=${TF_BIN:-tofu}
"$runner" init -input=false
"$runner" validate
"$runner" apply -input=false -auto-approve
printf '\n# Unreviewed change\n' >> policy.yaml
if "$runner" plan -no-color -input=false > plan.log 2>&1; then
  echo "unreviewed policy passed" >&2
  exit 1
fi
grep "policy changed since review" plan.log
