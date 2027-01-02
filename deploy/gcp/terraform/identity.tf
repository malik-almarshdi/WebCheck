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
  # sub is "repo:<owner>/<name>:environment:<env>" for a job that runs in an environment
  attribute_condition = "assertion.sub == 'repo:${var.github_repository}:environment:${var.environment}' && assertion.repository == '${var.github_repository}' && assertion.ref == 'refs/heads/${var.github_default_branch}' && assertion.workflow_ref.startsWith('${var.github_repository}/.github/workflows/deploy.yml@refs/heads/${var.github_default_branch}') && assertion.environment == '${var.environment}'"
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

# In the cluster it deploys with Kubernetes RBAC (README, step 7: a Role limited to the webcheck namespaces).
# The project role lets it reach the cluster; it grants nothing over other cloud resources.
resource "google_project_iam_member" "deploy_cluster" {
  project = var.project_id
  role    = "roles/container.clusterViewer"
  member  = "serviceAccount:${google_service_account.deploy.email}"
}
