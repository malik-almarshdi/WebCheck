"""WebCheck Quality Intelligence Platform (M1).

The scanner library in ``scanner/`` is unchanged. This package adds the
PostgreSQL persistence layer and the platform services built on it. It is
only active when ``WEBCHECK_DATABASE_URL`` is set; without it WebCheck runs
exactly as v1.1 (in memory, anonymous).
"""
