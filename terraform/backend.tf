# Bootstrap the private state bucket first. Supply the actual bucket name
# using terraform init -backend-config="bucket=...".
# Terraform >= 1.10 is required for the S3 lockfile. PR plans use -lock=false
# because the isolated OIDC plan role cannot write even a lock object.
terraform {
  backend "s3" {
    region       = "us-east-2"
    key          = "capstone/terraform.tfstate"
    encrypt      = true
    use_lockfile = true
  }
}
