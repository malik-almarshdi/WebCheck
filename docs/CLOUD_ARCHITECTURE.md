# Cloud hosting architecture (decision record D-2)

Status: **recommendation, not adopted.** Nothing has been bought or deployed. Adopting it needs the organisation's
decisions listed at the end (data classification, provider contract, billing). Prices are list-price
**estimates** (sources and dates below) to be confirmed with a quote before anything is ordered.

## Requirements this has to meet

WebCheck is run by one company for its own websites: the company's lead engineer is the first user, and other
authorised staff come later. The platform must give:

* public HTTPS access with controlled sign-in (OIDC single sign-on, D-1; TOTP for administrators);
* isolated browser workers that reach only the registered, authorised targets;
* a managed, highly available PostgreSQL with point-in-time recovery, because row-level security and the
  append-only audit trail live there;
* secrets and the credential vault's keys outside the images, with encryption keys the company controls;
* images pulled by digest from a private registry (the reviewed digests, `docs/IMAGE_BUILD.md`);
* logs, metrics and alerts (`docs/MONITORING.md`), and backups with a tested restore (`docs/BACKUP_RECOVERY.md`);
* growth without redesign: more workers, more users and more projects by configuration.

## Where the data may live: the deciding question (D-14, organisation)

WebCheck stores staff accounts (personal data under the PDPL), test credentials for company websites (in the
vault), and evidence: screenshots and responses that can contain customer data from those websites. Whether that
data must stay in the Kingdom is a decision for the company's data owner and compliance function, not a technical
one:

* The NCA Cloud Cybersecurity Controls (CCC-2:2024), including their data-localisation requirements, apply to
  government organisations and their companies, and to private organisations that own, operate or host critical
  national infrastructure. Other private companies fall under the NCA's baseline controls for non-CNI private
  entities (NCNICC-1:2025), the PDPL's rules on transfers abroad, and their own data classification.
* **If the company is government-owned or related, or CNI, or classifies this data as restricted, the hosting
  must be in the Kingdom.** That is the assumption below, because it is the stricter one and it changes the
  provider choice. If the data may leave the Kingdom, the "Alternatives" section applies.

## Provider options, checked on 2026-12-31 against each provider's own region list

| Provider | Region in the Kingdom | Status | Notes |
|---|---|---|---|
| Google Cloud | Dammam (`me-central2`), 3 zones | **Generally available** | Customers with a Saudi billing address buy through CNTXT (Google's exclusive reseller there), with invoiced billing; support through CNTXT. GKE, Cloud SQL (Enterprise and Enterprise Plus), Artifact Registry with regional endpoints, Backup for GKE and Cloud SQL backups are offered in the region. CST Class C licence |
| Microsoft Azure | Saudi Arabia East (`saudiarabiaeast`, Dammam), 3 zones | **Preview** ("coming soon" in Microsoft's region list; Microsoft announced availability for November 2026) | Re-evaluate when it is generally available and AKS and Azure Database for PostgreSQL are listed for it |
| AWS | Saudi Arabia, 3 zones announced | **Not in AWS's region list** (AWS said December 2026) | Re-evaluate when it is listed. Today's nearest regions, UAE (`me-central-1`) and Bahrain (`me-south-1`), are outside the Kingdom |
| Oracle Cloud | Jeddah and Riyadh | Generally available | The only provider with **two** in-Kingdom regions (in-Kingdom cross-region recovery), but one availability domain each: less protection inside one region |
| Alibaba (SCCC), Huawei, Tencent | Riyadh | Generally available | Not assessed further: the current design (Kubernetes manifests, managed PostgreSQL, operations documentation) targets the mainstream providers' managed services; adopting one of these would need its own evaluation |

## Recommendation

**Google Cloud, Dammam (`me-central2`), bought through CNTXT**, with GKE Standard and Cloud SQL for PostgreSQL in
high-availability mode. Today it is the only hyperscaler that is generally available inside the Kingdom and offers
every managed service the design needs, in three zones. Re-examine the choice when the Azure and AWS Saudi regions
are generally available; the deployment is plain Kubernetes, PostgreSQL and object storage, so it is portable.

Not chosen, and why:

* **GKE Autopilot:** simpler, but it restricts node-level settings that the browser worker's isolation profile may
  need (custom AppArmor profiles, user namespaces for Chromium's own sandbox). Standard keeps a dedicated,
  controlled node pool for browsers.
* **Virtual machines with Docker Compose** (`deploy/docker-compose.prod.yml`): cheaper by roughly the cluster fee
  and one node, but it gives a single host with no rolling deployments or zone failover. It is kept for staging
  or a documented fallback, not as the production target.
* **The cheapest non-Kingdom region:** excluded under the residency assumption, whatever its price.

## Architecture

```mermaid
flowchart LR
  user[Authorised staff<br/>browser] -->|HTTPS, TLS 1.2/1.3| lb[External HTTPS load balancer<br/>+ Cloud Armor policy]
  lb --> web
  subgraph gke[GKE Standard, regional, me-central2: private nodes, Dataplane V2]
    subgraph np1[node pool: general]
      web[webcheck-web x2<br/>gunicorn behind the pod's nginx]
      prom[Prometheus + Alertmanager<br/>or Managed Prometheus]
    end
    subgraph np2[node pool: browser, tainted, GKE Sandbox where it works]
      worker[webcheck-worker x1..N<br/>browser sandbox + egress proxy]
    end
    job[migrate Job]
  end
  web --> sql[(Cloud SQL PostgreSQL 16<br/>HA, private IP, CMEK, PITR)]
  worker --> sql
  job --> sql
  worker -->|only authorised targets| nat[Cloud NAT<br/>static egress IPs] --> targets[Company websites]
  gke -.->|images by digest| ar[Artifact Registry<br/>me-central2, private]
  gke -.->|secrets| sm[Secret Manager + Cloud KMS<br/>CMEK, company-held keys]
  sql -.-> bk[Automated backups + PITR<br/>+ nightly logical dump to a locked bucket]
  gke -.-> logs[Cloud Logging / Monitoring<br/>audit log export, alert routing]
```

How each element maps to what already exists in the repository:

| Need | Element | Repository |
|---|---|---|
| Public HTTPS and sign-in control | External HTTPS load balancer with the company's certificate or a Google-managed one; Cloud Armor (rate limits on `/login`, optional allow-list of company address ranges); WebCheck's own OIDC SSO (D-1) and TOTP | `deploy/nginx/`, `webcheck/oidc.py`, `docs/SECURITY.md` |
| Web tier | `webcheck-web`, 2 replicas across zones, PodDisruptionBudget | `deploy/k8s/web.yaml` |
| Browser workers | Dedicated, tainted node pool; `webcheck-browser-worker` (its own namespace, user namespace, the seccomp and AppArmor profiles, no service-account token, read-only root); `podPidsLimit` 1024 in every node pool's kubelet configuration (GKE node system configuration); GKE Sandbox (gVisor) as an extra boundary **if** Chromium's sandbox works under it (verify in staging; otherwise the node pool's own profile stays the boundary) | `deploy/k8s/browser/`, `deploy/seccomp/`, `deploy/apparmor/`, `docs/WORKER_ARCHITECTURE.md` |
| Egress control | WebCheck's egress checks and per-run egress proxy; Kubernetes NetworkPolicies (enforced by Dataplane V2); Cloud NAT with **static addresses**, so the company's website firewalls can allow WebCheck explicitly | `webcheck/egress.py`, `webcheck/browser/proxy.py`, `deploy/k8s/networkpolicies.yaml` |
| Database | Cloud SQL for PostgreSQL 16, HA (two zones), private IP only, customer-managed key, automated backups with PITR; the least-privilege roles and row-level security from the migrations | `deploy/postgres/`, `webcheck/db_roles.py`, `docs/BACKUP_RECOVERY.md` |
| Secrets | Secret Manager, encrypted with Cloud KMS keys the company holds, mounted as files (the Secrets Store CSI driver), as the manifests already expect; Workload Identity, no JSON keys | `deploy/secrets/`, `webcheck/vault.py` |
| Images | Artifact Registry in `me-central2`, private; images pushed only from the reviewed build (`docs/IMAGE_BUILD.md`, "Publishing"); Binary Authorization can require the build's attestation | `.github/workflows/image-build.yml` |
| Monitoring | Google Managed Prometheus reading the existing rules, or the repository's Prometheus; alerts routed to the on-call channel | `deploy/monitoring/`, `docs/MONITORING.md` |
| Audit and accountability | WebCheck's append-only audit trail in the database; Cloud Audit Logs for every administrative action on the cloud project, exported to a locked bucket | `webcheck/audit.py` |
| Backup and recovery | Cloud SQL backups and PITR; nightly `backup.sh` dump to a bucket with retention lock; Backup for GKE for cluster objects | `deploy/scripts/backup.sh`, `docs/BACKUP_RECOVERY.md` |

### Isolation model

* **Tenant.** One WebCheck deployment serves one company: the company is the tenant, and another organisation
  would get its own deployment (its own cloud project, database and keys). This is stronger than sharing one
  database between organisations, and it matches the use case. Inside the deployment, **projects** are the
  isolation unit (row-level security, per-project roles), with **environments** per project and platform roles
  above them. A shared multi-organisation mode is not built: it would be a new feature, not a change of hosting.
* **Environments of WebCheck itself.** Separate Google Cloud projects for production and staging, with separate
  databases, keys, service accounts and images promoted by digest. No data is copied from production to staging.
* **Workloads.** Browser workers run on their own node pool (taint and toleration), so a compromised browser does
  not share a kernel with the web tier; the database accepts connections only from the cluster's private range.

### Initial sizing, and how it grows

Sized for one to five users and tens of scans a day:

| Part | Initial | Grows by |
|---|---|---|
| Web | 2 pods on a 2-node general pool (`e2-standard-4`), one node per zone | more replicas (HorizontalPodAutoscaler), larger nodes |
| Workers | 1 browser node (`e2-standard-4`), 1 to 2 worker pods | node-pool autoscaling; per-owner limits already queue excess scans |
| Database | Cloud SQL HA, 2 vCPU / 8 GB, 100 GB SSD, storage auto-increase | larger tier, read replica for reporting |
| Staging | zonal cluster, 1 node; Cloud SQL single-zone, 1 vCPU / 3.75 GB | as needed |

The load test (`selftest/load/`, `docs/TESTING.md`) gives the figures to check this sizing against.

## Estimated monthly cost (list prices, USD, before tax and support)

| Item | Production | Staging | Basis |
|---|---|---|---|
| GKE cluster management fee | 73 | 0 (zonal cluster, covered by the free-tier credit) | $0.10 per cluster-hour |
| Nodes, `e2-standard-4`, on demand | 470 (3 nodes) | 157 (1 node) | **$156.54 per month each in me-central2**, against $97.84 in us-central1 (gcloud-compute.com, data of 2026-12-27) |
| Cloud SQL for PostgreSQL | 300–420 (HA, 2 vCPU / 8 GB, 100 GB SSD) | 60–90 | estimate: the Iowa list price with the same me-central2 factor (about 1.6) measured on compute |
| Load balancer and Cloud Armor | 30–50 | 20–30 | forwarding rule, policy and rules, low traffic |
| Cloud NAT (static addresses) | 35–50 | 35 | gateway-hours and addresses, little data |
| Logging, Managed Prometheus, Secret Manager, KMS (4 keys), Artifact Registry, storage and backups | 50–100 | 20–40 | mostly within free allowances at this size; Managed Prometheus is charged per sample, small at this scale |
| **Total** | **about 960–1,160** | **about 290–350** | **about 1,250–1,500 a month together (about SAR 4,700–5,650)** |

Notes:

* **Committed-use discounts** (1 or 3 years) lower the node and database lines substantially once the size is
  stable. Buy them only after some months of measured use.
* **Prices through CNTXT are set by contract** and may differ from Google's list. The quote, and CNTXT's support
  plan (not included above), decide the real figure.
* Not included: the company's own staff time (the largest cost; see "Operations"), a paid security service
  (for example Security Command Center Premium), and larger or extra environments.

## Deployment configuration (written, not applied)

The recommended design exists as code, validated without a cloud account and **not applied** (applying it creates
billable resources: D-2, D-15):

* `deploy/gcp/terraform/`: the project's network, keys, Cloud Armor, GKE, Cloud SQL, registry, secrets and the
  deploy workflow's keyless identity. Checked with `tofu validate` and checkov (120 passed, 0 failed, 5 skipped with
  written reasons), in CI by `deploy/scripts/check-deploy-configs.sh`. Its README is the runbook for applying it.
* `deploy/gcp/k8s/`: the GKE overlay of `deploy/k8s` (Ingress, managed certificate, HTTPS redirect, SSL policy,
  Cloud Armor attachment, the web pods' proxy settings). It is checked by kubeconform and by
  `check-k8s.py --gcp`, with its own self-test.
* `deploy/gcp/deploy-rbac.yaml`: what the deploy identity may do in the cluster.

**What replaces the nginx proxy on GKE.** Google's load balancer sends requests straight to gunicorn (port 8000,
container-native load balancing), so each edge control nginx provided has a counterpart:

| nginx control (`deploy/nginx/`) | On GKE |
|---|---|
| TLS 1.2/1.3, HTTP to HTTPS | SSL policy `webcheck-tls12` (MODERN, TLS 1.2 minimum); FrontendConfig redirect (308); managed certificate |
| HSTS | set by the app itself on every response when `WEBCHECK_SECURE_COOKIES` is on (the production default) |
| Sign-in POST limit 10/min, 20 requests/s per address | Cloud Armor throttle rules, same figures; the sign-in limit covers `/login`, `/login/mfa`, `/register` and `/forgot` together. The deny and WAF rules come before the throttles, because Cloud Armor stops at the first matching rule |
| `/metrics`, `/healthz/details` not public | Cloud Armor denies them (404), also percent-encoded or in upper case; NetworkPolicy admits only Google's front ends and the monitoring namespaces; the endpoints still require the monitoring token |
| 64 KiB body limit | the app refuses bodies over 16 KiB (413); gunicorn's request-line and header limits |
| Slow clients | Google's front ends end the client connections; backend timeout 75 s, above gunicorn's 60 s |
| One trusted hop, a client's `X-Forwarded-For` replaced | `WEBCHECK_TRUST_PROXY=2` (the client address Google appends), `_PROTO=1`, `_HOST=0` (Google passes a client's `X-Forwarded-Host` through, so it is never trusted); `GUNICORN_FORWARDED_ALLOW_IPS` is only Google's front-end ranges. Tested in `tests/test_config_logging.py` with the headers Google sends |
| Access log without tokens or query strings | gunicorn's redacted access log. The load balancer's own request log is **off**: it would record `/reset/<token>`, `/invitations/<token>` and the OIDC code (review GCP-01, decision D-18) |

## Security implications

* **The provider's part:** data-centre security, hardware, the managed control plane and Cloud SQL patching. The
  company's part: configuration, identity, data, the application, and everything in this repository.
* **Keys stay with the company:** customer-managed keys in Cloud KMS for the database, buckets and secrets. The
  vault's own key pair stays outside the provider's services (`docs/ADMIN_GUIDE.md`).
* **No public database or node addresses:** private GKE nodes, a private-IP Cloud SQL, and administrative access
  only through authorised networks or IAP.
* **Least privilege in the cloud project:** separate service accounts for the web, worker, migrate and backup
  parts (Workload Identity); humans through groups, administrative roles held only for a task, and Cloud Audit
  Logs kept.
* **Deployment trust:** the deploy workflow's keyless sign-in accepts only this repository's default branch, the
  deploy workflow and the environment (the Workload Identity Federation attribute condition in
  `docs/DEPLOYMENT.md`). There is one deploy service account per environment, with rights on its cluster and
  registry only. Production needs a second approver (D-17).
* **Supply chain:** only reviewed, attested images from `image-build.yml`; Binary Authorization can refuse
  anything else.
* **Residual risks, kept visible:**
  - one region in the Kingdom means the **disaster-recovery copy cannot be in another Google region inside the
    Kingdom** (see below);
  - Chromium under gVisor is unverified;
  - CNTXT is an extra party in the support path.

## Disaster recovery

* **Within the region:** HA Cloud SQL across two zones, and nodes in three zones. This covers the loss of a zone.
* **The loss of the region:** Google Cloud has one region in the Kingdom. Under the residency assumption, the
  options are:
  - (a) accept the risk and rely on restoring from backups once the region returns (RTO of days);
  - (b) keep encrypted logical backups at a second, in-Kingdom location under the company's control, for example
    an Oracle Riyadh or Jeddah bucket, or the company's own data centre, and rebuild from the repository there;
  - (c) move to a provider with two in-Kingdom regions when that is viable.

  This is decision **D-16 (RPO/RTO)**. `docs/BACKUP_RECOVERY.md` has the restore procedure, and its drill has been
  run.

## Operations: who owns what

| Area | Owner |
|---|---|
| Cloud projects, billing, the CNTXT contract, IAM groups | the company (IT or cloud team) |
| Application releases, image builds, the deploy pipeline | the WebCheck lead engineer |
| On-call for alerts; incident response (`docs/INCIDENT_RESPONSE.md`) | the WebCheck lead engineer, with a named deputy |
| Database recovery drills (quarterly), access reviews | the WebCheck lead engineer, reviewed by security |
| Approval of which websites may be tested (D-13) | the website owners and a platform administrator |

## Decisions needed from the organisation

Decided by the lead engineer on 2027-01-02: WebCheck is a production product, cloud-hosted and reachable by its
users over public HTTPS (Cloud Armor can still limit it to the company's address ranges: `public_allow_cidrs`);
the lead engineer is its first user and responsible for the company's website testing; the lead engineer's own
computer, on its own network, is image-build host B (`docs/HOST_B.md`).

* **D-2:** the provider and region (this record recommends Google Cloud Dammam through CNTXT).
* **D-14:** the classification of WebCheck's data and whether it must stay in the Kingdom.
* **D-15:** the contract and billing route (CNTXT, invoiced billing) and the support plan.
* **D-16:** RPO and RTO, and the option chosen for the loss of the region.
* **D-17:** a second person who approves production deployments. The deploy workflow refuses production while
  its environment allows self-review. With one primary user today, this needs a named approver, or a recorded
  decision to accept single-person approval (which means changing the workflow's guard, visibly, in review).
* **D-18:** whether to turn on the load balancer's request log. It is off because it records full URLs, one-time
  tokens included (GCP-01). Turning it on gives Cloud Armor's per-request decisions (needed to tune the WAF rules
  now in preview) at the cost of storing those tokens in Cloud Logging; if chosen, route it to a restricted bucket
  with short retention. Default: off.
* Existing decisions that remain open: D-1 (identity provider), D-8 (mail), D-12 (vulnerability contact), D-13
  (who approves target websites).

## Sources (checked 2026-12-31 to 2027-01-02)

* Google Cloud, "Dammam region access" (the CNTXT purchase path, invoiced billing, licences).
* Microsoft, Azure regions list (Saudi Arabia East: preview, 3 zones; stored copy of 2026-12-31) and Microsoft's
  announcement of 2026-08-31 (availability planned for November 2026).
* AWS, "AWS Regions" list (no Saudi Arabia region; stored copy of 2026-12-31) and Amazon's announcements
  (December 2026 planned).
* NCA, Cloud Cybersecurity Controls CCC-2:2024 (scope and data localisation), and legal summaries of NCNICC-1:2025.
* gcloud-compute.com, `e2-standard-4` prices by region (data of 2026-12-27; the site does not guarantee accuracy).
