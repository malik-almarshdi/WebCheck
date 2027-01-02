# ---- keys the company controls (CMEK), rotated every 90 days
resource "google_kms_key_ring" "webcheck" {
  name       = local.name
  location   = var.region
  depends_on = [google_project_service.apis]
}

resource "google_kms_crypto_key" "keys" {
  for_each        = toset(["database", "secrets", "registry", "gke-secrets"])
  name            = each.value
  key_ring        = google_kms_key_ring.webcheck.id
  rotation_period = "7776000s"
  purpose         = "ENCRYPT_DECRYPT"
  lifecycle {
    prevent_destroy = true # destroying a key destroys the data it protects
  }
}

locals {
  # Google-managed service agents that use the keys (created when each API is first used: README, step 2)
  agents = {
    database    = "service-${data.google_project.this.number}@gcp-sa-cloud-sql.iam.gserviceaccount.com"
    secrets     = "service-${data.google_project.this.number}@gcp-sa-secretmanager.iam.gserviceaccount.com"
    registry    = "service-${data.google_project.this.number}@gcp-sa-artifactregistry.iam.gserviceaccount.com"
    gke-secrets = "service-${data.google_project.this.number}@container-engine-robot.iam.gserviceaccount.com"
  }
}

resource "google_kms_crypto_key_iam_member" "agents" {
  for_each      = local.agents
  crypto_key_id = google_kms_crypto_key.keys[each.key].id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${each.value}"
}

# ---- TLS at the load balancer: TLS 1.2 and later, modern ciphers (deploy/gcp/k8s/frontend-config.yaml)
resource "google_compute_ssl_policy" "tls12" {
  name            = "webcheck-tls12"
  profile         = "MODERN"
  min_tls_version = "TLS_1_2"
}

resource "google_compute_global_address" "lb" {
  name = "webcheck-lb" # deploy/gcp/k8s/ingress.yaml
}

# ---- Cloud Armor: the edge controls the reviewed nginx configuration applies on a single host
#   * /metrics and /healthz/details hidden (404) from the public side;
#   * at most 20 requests/s per address (1200 a minute), as nginx's limit_req;
#   * POST /login at most 10 a minute per address (nginx: 10r/m), on top of the app's own lockout;
#   * Google's preconfigured WAF rules, in PREVIEW first (logged, not enforced: WebCheck's forms carry URLs and
#     test payloads that can look like attacks; enforce after reviewing the logs in staging);
#   * optionally, only the company's address ranges (public_allow_cidrs).
resource "google_compute_security_policy" "edge" {
  name        = "webcheck-edge"
  description = "WebCheck public edge (docs/CLOUD_ARCHITECTURE.md)"

  adaptive_protection_config {
    layer_7_ddos_defense_config {
      enable = true
    }
  }

  rule {
    action      = "deny(404)"
    priority    = 100
    description = "monitoring endpoints are reached inside the cluster only"
    match {
      expr {
        # the raw path and its decoded, lower-case form (%2F, %6d, upper case: review GR-11)
        expression = "request.path.lower().urlDecode().matches('^/+metrics($|/)') || request.path.lower().urlDecode().matches('^/+healthz/') || request.path.matches('^/metrics($|/)') || request.path.matches('^/healthz/')"
      }
    }
  }

  dynamic "rule" {
    for_each = length(var.public_allow_cidrs) > 0 ? [1] : []
    content {
      action      = "deny(403)"
      priority    = 200
      description = "only the company's address ranges"
      match {
        expr {
          expression = "!(${join(" || ", [for c in var.public_allow_cidrs : "inIpRange(origin.ip, '${c}')"])})"
        }
      }
    }
  }

  # Cloud Armor applies the FIRST matching rule, and a throttle under its limit allows the request: so every deny
  # and WAF rule has a lower number than the throttles below (review GR-05). Preview rules are evaluated and go on.
  rule {
    action      = "deny(403)"
    priority    = 250
    description = "Log4Shell-style lookups (CVE-2021-44228): enforced, very few false positives"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('cve-canary')"
      }
    }
  }

  dynamic "rule" {
    for_each = { 260 = "sqli-v33-stable", 261 = "xss-v33-stable", 262 = "lfi-v33-stable", 263 = "rce-v33-stable", 264 = "protocolattack-v33-stable" }
    content {
      action      = "deny(403)"
      priority    = rule.key
      preview     = true
      description = "preconfigured WAF ${rule.value} (preview: logged, not enforced)"
      match {
        expr {
          expression = "evaluatePreconfiguredWaf('${rule.value}', {'sensitivity': 1})"
        }
      }
    }
  }

  rule {
    action      = "throttle"
    priority    = 300
    description = "sign-in forms: 10 POSTs per minute per address, together"
    match {
      expr {
        # as nginx limited /login and /register, plus the second factor and the reset request (review GR-10)
        expression = "request.method == 'POST' && request.path.lower().urlDecode().matches('^/+(login|login/mfa|register|forgot)/*$')"
      }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = 10
        interval_sec = 60
      }
    }
  }

  rule {
    action      = "throttle"
    priority    = 400
    description = "every request: 1200 per minute per address (20/s)"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = 1200
        interval_sec = 60
      }
    }
  }

  rule {
    action      = "allow"
    priority    = 2147483647
    description = "default"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }
}

# ---- who did what in the cloud project: data-access logs for the key, secret and database services, kept 400 days
resource "google_project_iam_audit_config" "data_access" {
  for_each = toset(["cloudkms.googleapis.com", "secretmanager.googleapis.com", "sqladmin.googleapis.com"])
  project  = var.project_id
  service  = each.value
  audit_log_config {
    log_type = "ADMIN_READ"
  }
  audit_log_config {
    log_type = "DATA_READ"
  }
  audit_log_config {
    log_type = "DATA_WRITE"
  }
}

resource "google_logging_project_bucket_config" "audit" {
  project        = var.project_id
  location       = var.region
  bucket_id      = "webcheck-audit"
  retention_days = 400
  locked         = false # locking is irreversible: an administrator's decision (README, step 6)
}

resource "google_logging_project_sink" "audit" {
  name                   = "webcheck-audit"
  destination            = "logging.googleapis.com/${google_logging_project_bucket_config.audit.id}"
  filter                 = "logName:\"cloudaudit.googleapis.com\""
  unique_writer_identity = true
}
