terraform {
  required_version = ">= 1.4"
}

variable "policy_file" {
  type        = string
  description = "Path to a standalone Pyle SQL policy, relative to the Terraform root or absolute."
}

variable "test_cases" {
  type        = string
  description = "Trusted pyle policy test cases for the deployment."
}

variable "approved_sha256" {
  type        = string
  description = "SHA-256 of the file approved by an independent reviewer."
  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.approved_sha256))
    error_message = "Use a lowercase SHA-256 digest."
  }
}

# Only the digest enters the state. The file is local to the runner.
resource "terraform_data" "reviewed_policy" {
  input            = filesha256(var.policy_file)
  triggers_replace = [filesha256(var.policy_file), filesha256(var.test_cases), filesha256("${path.module}/check.py")]

  lifecycle {
    precondition {
      condition     = filesha256(var.policy_file) == var.approved_sha256
      error_message = "The policy changed since review. Inspect pyle policy diff before approving the new digest."
    }
  }

  provisioner "local-exec" {
    command = "python3 \"$PYLE_CHECK\""
    environment = {
      PYLE_CHECK        = abspath("${path.module}/check.py")
      PYLE_POLICY       = abspath(var.policy_file)
      PYLE_APPROVED     = var.approved_sha256
      PYLE_CASES        = abspath(var.test_cases)
      PYLE_CASES_SHA256 = filesha256(var.test_cases)
    }
  }
}

output "reviewed_sha256" {
  value       = terraform_data.reviewed_policy.output
  description = "Pin the deployed policy artifact to this digest."
}
