# Private image registry in the region: tags cannot be overwritten, and images are pushed only by the reviewed
# build's publishing step (docs/IMAGE_BUILD.md, "Publishing"). Nodes may read it; nobody here may write it.
resource "google_artifact_registry_repository" "webcheck" {
  repository_id = "webcheck"
  location      = var.region
  format        = "DOCKER"
  description   = "WebCheck images (attested builds only)"
  kms_key_name  = google_kms_crypto_key.keys["registry"].id
  docker_config {
    immutable_tags = true
  }
  depends_on = [google_kms_crypto_key_iam_member.agents]
}

resource "google_artifact_registry_repository_iam_member" "readers" {
  for_each   = { nodes = google_service_account.nodes.email, deploy = google_service_account.deploy.email }
  repository = google_artifact_registry_repository.webcheck.name
  location   = var.region
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${each.value}"
}

# Secret Manager: the containers only. Their values are added by an administrator (README, step 5) and never pass
# through Terraform or its state. They are copied into the cluster's Secrets (encrypted with the gke-secrets key)
# as docs/DEPLOYMENT.md describes; the pods themselves get no cloud permissions at all.
resource "google_secret_manager_secret" "webcheck" {
  for_each = toset([
    "app-database-url", "worker-database-url", "owner-database-url", "secret-key", "monitoring-token",
    "vault-private-key", "vault-public-key", "smtp-password", "oidc-client-secret",
  ])
  secret_id = "webcheck-${each.value}"
  replication {
    user_managed {
      replicas {
        location = var.region
        customer_managed_encryption {
          kms_key_name = google_kms_crypto_key.keys["secrets"].id
        }
      }
    }
  }
  depends_on = [google_kms_crypto_key_iam_member.agents]
}
