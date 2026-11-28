terraform {
  required_version = ">= 1.7.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.82"
    }
  }

  backend "s3" {
    bucket         = "acme-terraform-state"
    key            = "shop/prod/terraform.tfstate"
    region         = "eu-central-1"
    encrypt        = true
    dynamodb_table = "terraform-locks"
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project     = "shop"
      Environment = "prod"
      ManagedBy   = "terraform"
    }
  }
}

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  name = "shop-prod"
  azs  = slice(data.aws_availability_zones.available.names, 0, 3)

  tags = {
    Service = "shop"
    Owner   = "platform"
  }
}

variable "region" {
  description = "AWS region of the environment"
  type        = string
  default     = "eu-central-1"
}

variable "vpc_cidr" {
  description = "CIDR block of the VPC"
  type        = string
  default     = "10.20.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0)) && var.vpc_cidr != "0.0.0.0/0"
    error_message = "vpc_cidr must be a private CIDR block."
  }
}

variable "app_port" {
  description = "Port the application listens on"
  type        = number
  default     = 8080
}

variable "db_instance_class" {
  description = "Instance class of the database"
  type        = string
  default     = "db.r6g.large"
}

variable "certificate_arn" {
  description = "ACM certificate for the load balancer"
  type        = string
}

variable "distribution_arn" {
  description = "CloudFront distribution that reads the assets"
  type        = string
}

variable "oidc_provider_arn" {
  description = "GitHub Actions OIDC provider"
  type        = string
}

module "alarms" {
  source = "../../modules/alarms"

  name        = local.name
  db_instance = aws_db_instance.main.identifier
  lb_arn      = aws_lb.public.arn_suffix
}

output "alb_dns_name" {
  description = "Public name of the load balancer"
  value       = aws_lb.public.dns_name
}

output "db_endpoint" {
  description = "Private endpoint of the database"
  value       = aws_db_instance.main.address
  sensitive   = true
}
