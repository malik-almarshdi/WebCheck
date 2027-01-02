variable "project_id" {
  description = "The Google Cloud project of this environment (one project per environment)."
  type        = string
}

variable "environment" {
  description = "staging or production."
  type        = string
  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "environment must be staging or production."
  }
}

variable "region" {
  description = "Dammam, the only hyperscaler region generally available in the Kingdom on 2026-12-31 (D-2, D-14)."
  type        = string
  default     = "me-central2"
}

variable "zones" {
  description = "The region's zones (production spreads over the first two; staging uses the first)."
  type        = list(string)
  default     = ["me-central2-a", "me-central2-b", "me-central2-c"]
}

variable "admin_cidrs" {
  description = "Company address ranges allowed to reach the cluster's control plane (kubectl). Never 0.0.0.0/0."
  type        = list(object({ cidr = string, name = string }))
  validation {
    condition     = length(var.admin_cidrs) > 0 && alltrue([for c in var.admin_cidrs : c.cidr != "0.0.0.0/0" && can(cidrhost(c.cidr, 0))])
    error_message = "admin_cidrs must list at least one company range, and never 0.0.0.0/0."
  }
}

variable "github_repository" {
  description = "owner/name of the repository whose deploy workflow may deploy here."
  type        = string
  default     = "malik-almarshdi/WebCheck"
}

variable "github_repository_id" {
  description = "The repository's numeric id (gh api repos/OWNER/NAME --jq .id): GitHub never reuses it."
  type        = string
  default     = "1503437908"
  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_id))
    error_message = "github_repository_id is the numeric id."
  }
}

variable "github_repository_owner_id" {
  description = "The numeric id of the repository's owner (gh api repos/OWNER/NAME --jq .owner.id)."
  type        = string
  default     = "271822514"
  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_owner_id))
    error_message = "github_repository_owner_id is the numeric id."
  }
}

variable "github_default_branch" {
  description = "The only branch the deploy workflow may deploy from."
  type        = string
  default     = "main"
}

variable "public_allow_cidrs" {
  description = "If not empty, only these address ranges may reach the public site (Cloud Armor). Empty: everyone (sign-in still required)."
  type        = list(string)
  default     = []
}

variable "node_machine_type" {
  description = "Machine type of both node pools."
  type        = string
  default     = "e2-standard-4"
}

variable "db_tier" {
  description = "Cloud SQL tier. Defaults: production db-custom-2-8192 (2 vCPU, 8 GB), staging db-custom-1-3840."
  type        = string
  default     = ""
}

variable "rbac_security_group" {
  description = "gke-security-groups@<company domain> for Kubernetes RBAC through Google groups (needs Google Workspace or Cloud Identity: D-1). Empty: not used."
  type        = string
  default     = ""
}

variable "db_disk_gb" {
  description = "Initial Cloud SQL disk (it grows automatically)."
  type        = number
  default     = 100
}
