"""The monitoring token the test apps use for /healthz/details and /metrics (SEC-12)."""
MONITORING_TOKEN = "test-monitoring-token-0123456789abcdef"
AUTH = {"Authorization": f"Bearer {MONITORING_TOKEN}"}
