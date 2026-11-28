# Network for the shop. Modules come from the registry with a version,
# or from Git pinned to a tag (never source = "git::https://...?ref=main").

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.17.0"

  name = "shop"
  cidr = "10.20.0.0/16"
  azs  = ["eu-central-1a", "eu-central-1b"]
}

module "labels" {
  source = "git::https://github.com/example/terraform-labels.git?ref=v2.3.0"

  service = "shop"
}

module "alerts" {
  source = "./modules/alerts"

  vpc_id = module.vpc.vpc_id
}

locals {
  readme = <<-EOT
    module "example" {
      source = "git::https://github.com/example/unpinned.git"
    }
  EOT
}
