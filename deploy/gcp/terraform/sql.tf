# PostgreSQL 16 (WebCheck's row-level security, roles and append-only audit trail live here): private address only,
# encrypted with the company's key, high availability across two zones in production, backups and point-in-time
# recovery kept in the region. Database users and their passwords are NOT created here (they would be stored in the
# Terraform state): README, step 5, creates them with passwords kept only in Secret Manager.
resource "google_sql_database_instance" "webcheck" {
  #checkov:skip=CKV_GCP_79:PostgreSQL 16 is the version WebCheck is tested on (CI, migrations); upgrade with testing
  #checkov:skip=CKV_GCP_111:statement text is not logged: it can carry scan data; pgaudit logs role and DDL changes
  #checkov:skip=CKV2_GCP_13:log_duration would log a line for every query; slow queries are seen in Query Insights
  name                = local.name
  database_version    = "POSTGRES_16"
  region              = var.region
  encryption_key_name = google_kms_crypto_key.keys["database"].id
  deletion_protection = true

  settings {
    edition                     = "ENTERPRISE"
    tier                        = var.db_tier != "" ? var.db_tier : (local.prod ? "db-custom-2-8192" : "db-custom-1-3840")
    availability_type           = local.prod ? "REGIONAL" : "ZONAL"
    disk_type                   = "PD_SSD"
    disk_size                   = var.db_disk_gb
    disk_autoresize             = true
    deletion_protection_enabled = true

    ip_configuration {
      ipv4_enabled                                  = false
      private_network                               = google_compute_network.vpc.id
      ssl_mode                                      = "ENCRYPTED_ONLY"
      enable_private_path_for_google_cloud_services = false
    }

    backup_configuration {
      enabled                        = true
      start_time                     = "23:00"    # 02:00 Riyadh
      location                       = var.region # backups stay in the Kingdom (D-14)
      point_in_time_recovery_enabled = true
      transaction_log_retention_days = 7
      backup_retention_settings {
        retained_backups = local.prod ? 30 : 7
        retention_unit   = "COUNT"
      }
    }

    maintenance_window {
      day          = 5 # Friday
      hour         = 0 # 03:00 Riyadh
      update_track = "stable"
    }

    insights_config {
      query_insights_enabled  = true
      record_application_tags = false
      record_client_address   = false
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1" # no statement text in the logs (it can contain scan data)
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error" # the failing statement, with $n placeholders: bound values are not logged
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl" # schema changes only: no data statements
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
    database_flags {
      name  = "pgaudit.log"
      value = "role,ddl" # role and schema changes, not every read or write
    }
    database_flags {
      name  = "idle_in_transaction_session_timeout"
      value = "600000" # 10 minutes: no transaction left open indefinitely
    }
  }
  depends_on = [google_service_networking_connection.sql, google_kms_crypto_key_iam_member.agents]
}

resource "google_sql_database" "webcheck" {
  name     = "webcheck"
  instance = google_sql_database_instance.webcheck.name
}
