# Self-test fixture for iac-scan.yml. It carries DELIBERATE findings so the self-test
# proves the findings path end to end: do not "fix" this file.
#   - Trivy: a security group rule open to the whole internet (and without a description).
#   - TFLint (core rules): a declared-but-unused variable.
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "unused" {
  type    = string
  default = "never referenced"
}

resource "aws_security_group" "open" {
  name = "iac-scan-fixture"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
