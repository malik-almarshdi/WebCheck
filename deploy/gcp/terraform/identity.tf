# The deploy workflow's keyless sign-in (.github/workflows/deploy.yml, docs/DEPLOYMENT.md, review ER-02). This is
# the real boundary: GitHub's token is accepted only from this repository, its default branch, the deploy workflow
# on that branch, and this environment. A copy of the workflow on another branch gets nothing.
resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "github-deploy"
  display_name              = "GitHub deploy (${var.environment})"
  depends_on                = [google_project_service.apis]
}

resource "google_iam_workload_identity_pool_provider" "github" {
  #checkov:skip=CKV_GCP_125:the condition pins sub to repo:<repo>:environment:<env> plus repository, ref, workflow and environment; checkov cannot evaluate it when built from these variables, and the same condition with literal values passes the check
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  display_name                       = "GitHub Actions"
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
  attribute_mapping = {
    "google.subject"         = "assertion.sub"
    "attribute.repository"   = "assertion.repository"
    "attribute.ref"          = "assertion.ref"
    "attribute.environment"  = "assertion.environment"
    "attribute.workflow_ref" = "assertion.workflow_ref"
  }
  # sub is "repo:<owner>/<name>:environment:<env>" for a job that runs in an environment. The numeric ids keep the
  # trust if the repository or its owner is renamed, and refuse a new repository registered under an old name
  # (review GR-12).
  attribute_condition = "assertion.sub == 'repo:${var.github_repository}:environment:${var.environment}' && assertion.repository == '${var.github_repository}' && assertion.repository_id == '${var.github_repository_id}' && assertion.repository_owner_id == '${var.github_repository_owner_id}' && assertion.ref == 'refs/heads/${var.github_default_branch}' && assertion.workflow_ref == '${var.github_repository}/.github/workflows/deploy.yml@refs/heads/${var.github_default_branch}' && assertion.environment == '${var.environment}'"
}

resource "google_service_account" "deploy" {
  account_id   = "webcheck-deploy"
  display_name = "WebCheck deploy workflow (${var.environment}): the cluster and image reads only"
}

resource "google_service_account_iam_member" "deploy_wif" {
  service_account_id = google_service_account.deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.environment/${var.environment}"
}

# In the cluster it deploys with Kubernetes RBAC (deploy/gcp/deploy-rbac.yaml, README step 7). In the project it
# may only read the cluster's description and connect through the DNS endpoint (review GR-06): a role of exactly
# those two permissions, nothing over other cloud resources.
resource "google_project_iam_custom_role" "deploy_connect" {
  project     = var.project_id
  role_id     = "webcheckDeployConnect"
  title       = "WebCheck deploy: reach the cluster"
  permissions = ["container.clusters.get", "container.clusters.connect"]
}

resource "google_project_iam_member" "deploy_cluster" {
  project = var.project_id
  role    = google_project_iam_custom_role.deploy_connect.id
  member  = "serviceAccount:${google_service_account.deploy.email}"
}
