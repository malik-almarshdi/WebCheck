# WebCheck on Google Cloud (docs/CLOUD_ARCHITECTURE.md, deploy/gcp/terraform/README.md). NOT APPLIED: nothing here
# has been created in any cloud account. One state, one Google Cloud project per environment (staging, production).
terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
  }
  # State in a versioned bucket the administrator creates first, in the same region and project (README, step 1):
  #   tofu init -backend-config="bucket=<project>-tfstate" -backend-config="prefix=webcheck"
  backend "gcs" {}
}

provider "google" {
  project = var.project_id
  region  = var.region
  default_labels = {
    app         = "webcheck"
    environment = var.environment
    managed-by  = "terraform"
  }
}

data "google_project" "this" {}
