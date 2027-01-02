output "cluster" { value = google_container_cluster.webcheck.name }
output "cluster_location" { value = google_container_cluster.webcheck.location }
output "nat_addresses" {
  description = "WebCheck's outbound addresses: allow these in the tested websites' firewalls."
  value       = google_compute_address.nat[*].address
}
output "lb_address" { value = google_compute_global_address.lb.address }
output "lb_address_name" { value = google_compute_global_address.lb.name }
output "sql_private_ip" {
  description = "Replace the 10.20.0.10/32 placeholder in the NetworkPolicies with <this>/32."
  value       = google_sql_database_instance.webcheck.private_ip_address
}
output "sql_connection_name" { value = google_sql_database_instance.webcheck.connection_name }
output "registry" { value = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.webcheck.repository_id}" }
output "workload_identity_provider" {
  description = "The GitHub environment variable GCP_WORKLOAD_IDENTITY_PROVIDER."
  value       = google_iam_workload_identity_pool_provider.github.name
}
output "deploy_service_account" {
  description = "The GitHub environment variable GCP_DEPLOY_SERVICE_ACCOUNT."
  value       = google_service_account.deploy.email
}
