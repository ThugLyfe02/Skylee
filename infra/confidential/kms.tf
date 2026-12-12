terraform {
  required_version = ">= 1.7.0"
  required_providers { aws = { source = "hashicorp/aws", version = "~> 6.0" } }
}
variable "region" { type = string }
variable "parent_role_arn" { type = string }
variable "key_administrator_arn" { type = string }
variable "pcr0" {
  type = string
  validation {
    condition = can(regex("^[0-9a-f]{96}$", var.pcr0)) && var.pcr0 != join("", [for i in range(96) : "0"])
    error_message = "Supply the non-debug 48-byte PCR0 SHA-384 measurement of your enclave image."
  }
}
provider "aws" { region = var.region }
resource "aws_kms_key" "enclave_data" {
  description = "Skylee recipient-only enclave data keys"
  enable_key_rotation = true
  deletion_window_in_days = 30
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Sid = "ManageKeyPolicy", Effect = "Allow", Principal = { AWS = var.key_administrator_arn },
      Action = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy", "kms:EnableKeyRotation", "kms:DisableKey", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion", "kms:ListResourceTags", "kms:TagResource", "kms:UntagResource"], Resource = "*" },
    { Sid = "RecipientBoundDataKeys", Effect = "Allow", Principal = { AWS = var.parent_role_arn },
      Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = "*",
      Condition = { StringEqualsIgnoreCase = { "kms:RecipientAttestation:PCR0" = var.pcr0 } } }
  ] })
}
output "enclave_key_arn" { value = aws_kms_key.enclave_data.arn }
