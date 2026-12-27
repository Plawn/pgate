# Reviewed policy gate

Use this module for the standalone SQL policy read by `pyle policy diff`.
A reviewer compares the previous and proposed files with that command,
checks the effect of changes and publishes the approved SHA-256 through a
separate protected channel. Keep the module itself and the runner trusted.

```hcl
module "pyle_policy" {
  source          = "./integrations/terraform"
  policy_file     = "policy.yaml"
  test_cases      = "policy-tests.yaml"
  approved_sha256 = var.approved_policy_sha256
}
```

Install Python 3 and the reviewed Pyle CLI on the runner. A different digest
blocks planning. On creation or replacement the provisioner checks the bytes
again and runs the supplied policy tests on a private snapshot. Protect those
tests alongside the approval variable. The module keeps only digests in state. Make the deployment depend on
`module.pyle_policy.reviewed_sha256` and use an immutable artifact with that
digest. Do not recalculate the approval variable from the candidate in the
same pipeline. The module does not publish credentials or call the gateway.

Local qualification used OpenTofu 1.13.2 with the built-in terraform_data
resource. No cloud account is required.
