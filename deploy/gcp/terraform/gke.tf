# The cluster: private nodes, Dataplane V2 (enforces the NetworkPolicies), Workload Identity, Kubernetes secrets
# encrypted with the company's key, Binary Authorization, a release channel. Browser workers on their own tainted
# pool (deploy/k8s/browser). Every node pool sets the kubelet's process limit (review ER-05).
resource "google_container_cluster" "webcheck" {
  #checkov:skip=CKV_GCP_69:every node pool sets workload_metadata_config GKE_METADATA; the cluster has no default pool
  name     = local.name
  location = local.location

  resource_labels = { app = "webcheck", environment = var.environment }
  # flow logs also for traffic between pods on the same node
  enable_intranode_visibility = true
  dynamic "authenticator_groups_config" {
    # Kubernetes RBAC through the company's Google groups, once its identity provider is known (D-1)
    for_each = var.rbac_security_group == "" ? [] : [1]
    content {
      security_group = var.rbac_security_group
    }
  }

  network         = google_compute_network.vpc.id
  subnetwork      = google_compute_subnetwork.nodes.id
  networking_mode = "VPC_NATIVE"
  ip_allocation_policy {
    cluster_secondary_range_name  = "pods"
    services_secondary_range_name = "services"
  }
  datapath_provider = "ADVANCED_DATAPATH"

  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false
    master_ipv4_cidr_block  = "172.16.0.0/28"
  }
  # The deploy workflow runs on GitHub-hosted runners whose addresses change, so it reaches the control plane by
  # its DNS endpoint, where Google checks IAM on every request (container.clusters.connect, in the deploy account's
  # Cluster Viewer role) and Kubernetes RBAC then applies (deploy-rbac.yaml). The IP endpoint stays limited to the
  # administrators' ranges (review GR-06). Verify both paths in staging.
  control_plane_endpoints_config {
    dns_endpoint_config {
      allow_external_traffic = true
    }
  }
  master_authorized_networks_config {
    dynamic "cidr_blocks" {
      for_each = var.admin_cidrs
      content {
        cidr_block   = cidr_blocks.value.cidr
        display_name = cidr_blocks.value.name
      }
    }
  }

  # No default pool: the node pools below are the only ones. This needs GKE 1.36.4-gke.1469000 or later (the
  # provider's documentation); the first plan must show such a version, or use remove_default_node_pool = true with
  # initial_node_count = 1 instead (review GR-08, checked at the first plan in staging).
  initial_node_count = 0

  release_channel {
    channel = "REGULAR"
  }
  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }
  database_encryption {
    state    = "ENCRYPTED"
    key_name = google_kms_crypto_key.keys["gke-secrets"].id
  }
  binary_authorization {
    evaluation_mode = "PROJECT_SINGLETON_POLICY_ENFORCE"
  }
  master_auth {
    client_certificate_config {
      issue_client_certificate = false
    }
  }
  enable_shielded_nodes = true
  logging_config {
    enable_components = ["SYSTEM_COMPONENTS", "WORKLOADS", "APISERVER"]
  }
  monitoring_config {
    enable_components = ["SYSTEM_COMPONENTS"]
    managed_prometheus {
      enabled = true
    }
  }
  security_posture_config {
    mode               = "BASIC"
    vulnerability_mode = "VULNERABILITY_BASIC"
  }
  maintenance_policy {
    recurring_window {
      start_time = "2027-01-01T23:00:00Z" # 02:00 to 06:00 Riyadh, Friday and Saturday
      end_time   = "2027-01-02T03:00:00Z"
      recurrence = "FREQ=WEEKLY;BYDAY=TH,FR"
    }
  }
  deletion_protection = true
  depends_on          = [google_kms_crypto_key_iam_member.agents, google_project_service.apis]
}

resource "google_service_account" "nodes" {
  account_id   = "webcheck-nodes"
  display_name = "WebCheck GKE nodes (logs, metrics, image pulls only)"
}

resource "google_project_iam_member" "nodes" {
  for_each = toset(["roles/logging.logWriter", "roles/monitoring.metricWriter", "roles/monitoring.viewer",
  "roles/stackdriver.resourceMetadata.writer", "roles/autoscaling.metricsWriter"])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.nodes.email}"
}

locals {
  node_config = {
    machine_type = var.node_machine_type
    disk_size_gb = 100
    disk_type    = "pd-balanced"
    image_type   = "COS_CONTAINERD"
  }
}

resource "google_container_node_pool" "general" {
  name           = "general"
  cluster        = google_container_cluster.webcheck.id
  location       = local.location
  node_locations = local.prod ? slice(var.zones, 0, 2) : null
  autoscaling {
    total_min_node_count = local.prod ? 2 : 1
    total_max_node_count = local.prod ? 4 : 2
    location_policy      = "BALANCED"
  }
  management {
    auto_repair  = true
    auto_upgrade = true
  }
  upgrade_settings {
    max_surge       = 1
    max_unavailable = 0
  }
  node_config {
    machine_type    = local.node_config.machine_type
    disk_size_gb    = local.node_config.disk_size_gb
    disk_type       = local.node_config.disk_type
    image_type      = local.node_config.image_type
    service_account = google_service_account.nodes.email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]
    labels          = { "webcheck.io/pool" = "general" }
    metadata        = { disable-legacy-endpoints = "true" }
    workload_metadata_config {
      mode = "GKE_METADATA"
    }
    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }
    kubelet_config {
      cpu_manager_policy = "none"
      pod_pids_limit     = 1024
    }
  }
}

# Browser workers: their own machines, so a compromised browser never shares a kernel with the web tier. The
# seccomp and AppArmor profiles of deploy/seccomp and deploy/apparmor must be present on these nodes before browser
# pods can start (deploy/k8s/browser/worker.yaml; README, step 8: verified in staging).
resource "google_container_node_pool" "browser" {
  name           = "browser"
  cluster        = google_container_cluster.webcheck.id
  location       = local.location
  node_locations = local.prod ? [var.zones[0]] : null
  autoscaling {
    total_min_node_count = 1
    total_max_node_count = local.prod ? 3 : 1
    location_policy      = "ANY"
  }
  management {
    auto_repair  = true
    auto_upgrade = true
  }
  upgrade_settings {
    max_surge       = 1
    max_unavailable = 0
  }
  node_config {
    machine_type    = local.node_config.machine_type
    disk_size_gb    = local.node_config.disk_size_gb
    disk_type       = local.node_config.disk_type
    image_type      = local.node_config.image_type
    service_account = google_service_account.nodes.email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]
    labels          = { "webcheck.io/pool" = "browser" }
    taint {
      key    = "webcheck.io/browser"
      value  = "true"
      effect = "NO_SCHEDULE"
    }
    metadata = { disable-legacy-endpoints = "true" }
    workload_metadata_config {
      mode = "GKE_METADATA"
    }
    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }
    kubelet_config {
      cpu_manager_policy = "none"
      pod_pids_limit     = 1024
    }
  }
}

# Only images from this project's private registry may run, besides Google's own system images.
resource "google_binary_authorization_policy" "policy" {
  global_policy_evaluation_mode = "ENABLE"
  admission_whitelist_patterns {
    name_pattern = "${var.region}-docker.pkg.dev/${var.project_id}/webcheck/**"
  }
  default_admission_rule {
    evaluation_mode  = "ALWAYS_DENY"
    enforcement_mode = "ENFORCED_BLOCK_AND_AUDIT_LOG"
  }
}
