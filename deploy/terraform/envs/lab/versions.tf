terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  alias   = "security"
  region  = var.region
  profile = var.security_profile
  default_tags {
    tags = { Project = "RaheGate", Environment = "lab", ManagedBy = "Terraform" }
  }
}

provider "aws" {
  alias   = "workload"
  region  = var.region
  profile = var.workload_profile
  default_tags {
    tags = { Project = "RaheGate", Environment = "lab", ManagedBy = "Terraform" }
  }
}
