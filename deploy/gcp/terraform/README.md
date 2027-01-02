# WebCheck on Google Cloud: infrastructure as code

**Not applied.** Nothing here has been created in any cloud account: applying it creates billable resources, which
needs the organisation's approval (D-2, D-15). This is the recommended design from `docs/CLOUD_ARCHITECTURE.md`,
written as OpenTofu/Terraform for one Google Cloud project per environment (staging, production) in Dammam
(`me-central2`).

| File | What it creates |
|---|---|
| `network.tf` | the APIs; a private VPC with flow logs; an explicit deny-all inbound rule; Cloud NAT with **static outbound addresses** (to allow in the tested websites' firewalls); private service access for Cloud SQL |
| `security.tf` | KMS keys the company controls (database, secrets, registry, Kubernetes secrets; rotated every 90 days; never destroyed by `tofu destroy`); the TLS 1.2+ SSL policy; the load balancer's address; **Cloud Armor** (the monitoring paths hidden, also in encoded forms; the Log4Shell rule enforced and Google's WAF rules in preview, all placed before the rate limits because Cloud Armor stops at the first matching rule; 10 sign-in form posts/min and 20 requests/s per address; optionally only the company's ranges); data-access audit logs; a 400-day audit log bucket |
| `gke.tf` | a private GKE cluster (regional in production): Dataplane V2 (enforces the NetworkPolicies), Workload Identity, Kubernetes secrets encrypted with the company's key, Binary Authorization (only this project's registry, plus Google's system images), shielded nodes, Managed Prometheus; two node pools, `general` and a tainted `browser` pool; **`podPidsLimit` 1024** on both (review ER-05) |
| `sql.tf` | Cloud SQL for PostgreSQL 16: private IP only, TLS required, the company's key, high availability in production, backups kept 30 days with 7 days of point-in-time recovery, in the region; connection, error and DDL logging, never statement data; pgaudit for role and schema changes; idle transactions ended after 10 minutes |
| `registry.tf` | Artifact Registry (immutable tags, the company's key; nodes and the deploy identity may read, nobody here may write); Secret Manager secrets, as containers only |
| `identity.tf` | the deploy workflow's keyless sign-in. GitHub's token is accepted only when `sub` is `repo:<repo>:environment:<env>` **and** the repository, the default branch, the deploy workflow on that branch and the environment all match (review ER-02). One deploy service account per environment, which may only reach the cluster |
| `../k8s/` | the GKE overlay of `deploy/k8s`: Ingress (Google's external HTTPS load balancer), a managed certificate, the HTTP-to-HTTPS redirect and SSL policy, the Cloud Armor attachment, the load balancer's URL log off (it would hold one-time tokens: review GCP-01), and the web pods' proxy settings (`WEBCHECK_TRUST_PROXY=2`, `_PROTO=1`, `_HOST=0`, Google's front-end ranges only) |
| `../deploy-rbac.yaml` | what the deploy identity may do inside the cluster: exactly the calls `deploy-k8s.sh` makes, in the two WebCheck namespaces |

Checked here, without a cloud account:
* `tofu fmt -check`;
* `tofu validate` against hashicorp/google 8.12.0: OpenTofu's build, checked against OpenTofu's published
  checksums;
* checkov 3.4.20: 120 checks passed, 0 failed, and 5 skipped with the reason written next to each (run here, not in CI);
* kustomize with kubeconform (the overlay and the RBAC).

**Not checked:** `plan` and `apply`, which need the project and credentials. The first `plan` is reviewed in
step 3.

## Applying it (an administrator, per environment)

1. **Project and state.** Create the project (billing through CNTXT, D-15) and a versioned state bucket in the
   region:
   ```sh
   gcloud storage buckets create gs://<project>-tfstate --project <project> --location me-central2 \
       --uniform-bucket-level-access --public-access-prevention
   gcloud storage buckets update gs://<project>-tfstate --versioning
   ```
2. **Service agents** that use the keys must exist before the first apply:
   ```sh
   for s in sqladmin secretmanager artifactregistry container; do
       gcloud beta services identity create --service=$s.googleapis.com --project <project>
   done
   ```
3. **Plan, review, apply.** Copy `envs/<env>.tfvars.example` to `envs/<env>.tfvars` (not committed), then:
   ```sh
   tofu init -backend-config="bucket=<project>-tfstate" -backend-config="prefix=webcheck"
   tofu providers lock -platform=linux_amd64 -platform=darwin_arm64   # commit .terraform.lock.hcl after review
   tofu plan -var-file=envs/<env>.tfvars -out=tfplan
   tofu apply tfplan
   ```
   A second person reviews the plan before production is applied. The first plan must show a GKE version of
   1.36.4-gke.1469000 or later, which a cluster without a default node pool needs (`gke.tf`, review GR-08).
4. **DNS.** Point the public host name at `tofu output lb_address`, then put that host name in
   `deploy/gcp/k8s/managed-certificate.yaml` and in `WEBCHECK_PUBLIC_URL`.
5. **Database roles and secrets.** Passwords never pass through Terraform or a command line.
   * Only the **owner** (migrations) is a Cloud SQL user, made with gcloud, which makes it a member of
     `cloudsqlsuperuser`. Set its password at a prompt:
     ```sh
     gcloud sql users create webcheck --instance webcheck-<env> --password "$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" \
         && gcloud sql users set-password webcheck --instance webcheck-<env> --prompt-for-password
     ```
     (the first, random password is replaced at once; typing it is never needed).
   * The **web** and **worker** roles are created in SQL from the owner's session, **not** with gcloud: a gcloud
     user is a member of `cloudsqlsuperuser` (CREATEROLE, CREATEDB), which `verify-db` refuses for them (review
     GR-07; `docs/OPERATIONS.md` §1). In `psql` as `webcheck`: `CREATE ROLE webcheck_app LOGIN;`,
     `\password webcheck_app`, the same for `webcheck_worker`, then `python -m webcheck grant-app-role
     webcheck_app` and `grant-worker-role webcheck_worker` with the owner's URL, and `verify-db`.
   * The URLs use `sslmode=verify-full` with the instance's server CA
     (`gcloud sql instances describe webcheck-<env> --format='value(serverCaCert.cert)'`, added to the Secret as
     `sql_server_ca.pem`, `sslrootcert=/run/secrets/webcheck/sql_server_ca.pem`). If the certificate does not name
     the private address, `verify-ca` is the fallback: record which one is used.
   * Each URL goes into its Secret Manager secret from standard input, never an argument:
     `gcloud secrets versions add webcheck-owner-database-url --data-file=-` (then paste, Ctrl-D); likewise
     `webcheck-app-database-url`, `webcheck-worker-database-url`, `webcheck-secret-key`,
     `webcheck-monitoring-token`, and the vault key pair (`webcheck-vault-private-key`,
     `webcheck-vault-public-key`) made with `python -m webcheck vault-keygen`.
   * Copy them into the cluster's Secrets, as `docs/DEPLOYMENT.md` lists, with
     `gcloud secrets versions access latest --secret ... | kubectl create secret generic ... --from-file=<key>=/dev/stdin`.
     The pods themselves get no cloud permissions.
6. **Audit log bucket lock.** `locked = false` until the company decides: locking the 400-day retention cannot be
   undone.
7. **Cluster access for the deploy workflow.** It reaches the control plane by the DNS endpoint (GitHub's runner
   addresses change; Google checks IAM there, then Kubernetes RBAC applies). Replace the account in
   `deploy/gcp/deploy-rbac.yaml` and apply it. Accepted risk (review GR-13): `create jobs` and `patch deployments`
   in `webcheck` let that identity run a container with the namespace's Secrets, so a stolen deploy token (it needs
   a change on `main` and an approved environment) could read them. Binary Authorization limits it to this
   project's images. A ValidatingAdmissionPolicy that pins the migration Job and allows only image changes would
   close it: a later, reviewed change.
   Then, in GitHub, create the environments `staging` and `production`:
   * required reviewers (production: self-review prevented, D-17);
   * deployments from `main` only;
   * variables `CLOUD_PROVIDER=gcp`, `GCP_WORKLOAD_IDENTITY_PROVIDER`, `GCP_DEPLOY_SERVICE_ACCOUNT`,
     `GKE_CLUSTER`, `GKE_LOCATION`, `WEBCHECK_URL`;
   * the secret `WEBCHECK_MONITORING_TOKEN`.
8. **The browser pool's profiles.** `deploy/seccomp/webcheck-browser-worker.json` and the AppArmor profile must be
   on the `browser` nodes before browser workers can start. On GKE this needs an installer with node access (the
   Security Profiles Operator, or a reviewed DaemonSet): a separate, reviewed change, verified in staging with the
   browser isolation tests. Until then, do not apply `deploy/k8s/browser`: its pods are refused, which fails safe.
9. **The NetworkPolicies' database address.** Replace `10.20.0.10/32` with `tofu output sql_private_ip`/32 in
   `deploy/k8s/networkpolicies.yaml` and `deploy/k8s/browser/networkpolicies.yaml`.
10. **Deploy** with `.github/workflows/deploy.yml` (`docs/DEPLOYMENT.md`), once the images are built, attested and
    published (`docs/IMAGE_BUILD.md`).
