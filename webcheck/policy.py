"""Authorisation: one place that decides who may do what (P0, finding F-01).

Model:

* A **project** owns websites and their scans. People are **members** of a
  project with one role. Roles are ordered; each grants everything the ones
  before it grant:

  ========  ==============================================================
  viewer    see the project's websites, scans, results and members
  tester    + start and cancel scans
  admin     + add, change and delete websites; change monitoring; see the
            project's audit log; request internal targets
  owner     + manage members and roles; rename the project
  ========  ==============================================================

* A **platform administrator** (``users.is_platform_admin``, granted only from
  the command line) approves internal targets and manages accounts. It does
  not grant access to project data by itself.

* Deny by default: an action not listed in ``PERMISSIONS`` is refused for
  every role, so a new route cannot become reachable by forgetting a rule.

Callers either check ``allows(role, action)`` for a membership they already
loaded, or narrow a query with ``project_ids_where(user_id, action)``.
Non-members get "not found" (existence is not revealed); members whose role
is too low get ``Forbidden`` (HTTP 403).
"""
from __future__ import annotations

from sqlalchemy import Select, select

from webcheck.models import PROJECT_ROLES, ProjectMember, Scan, Website

RANK = {role: i for i, role in enumerate(PROJECT_ROLES)}

# action -> lowest role that may do it
PERMISSIONS: dict[str, str] = {
    "project.view": "viewer",
    "project.members.view": "viewer",
    "website.view": "viewer",
    "scan.view": "viewer",
    "scan.start": "tester",
    "scan.cancel": "tester",
    "website.create": "admin",
    "website.update": "admin",
    "website.monitoring": "admin",
    "website.delete": "admin",
    "website.test_profile": "admin",
    "audit.view": "admin",
    "target.request": "admin",
    "project.rename": "owner",
    "project.members.manage": "owner",
    # Phase 2
    "environment.view": "viewer",
    "environment.manage": "admin",
    "evidence.view": "viewer",
    # SEC-03 / decision D-11: evidence captured while signed in with the project's credential (screenshots,
    # page HTML of signed-in pages) can show what the credential sees, so viewers cannot open it
    "evidence.view_authenticated": "tester",
    "project.retention": "owner",
    # Phase 4
    "credential.view": "tester",
    "credential.manage": "admin",
    "finding.review": "tester",
    # production readiness (0025): the target owner's authorisation for real-site browser testing is recorded
    # by a project owner and approved by a platform administrator outside the project
    "browser_auth.request": "owner",
    "browser_auth.view": "admin",
}

# actions only a platform administrator may take (no project role grants them)
PLATFORM_ACTIONS = frozenset({"target.approve", "target.revoke", "user.manage", "audit.view_all",
                              "browser_auth.approve", "browser_auth.revoke"})


class Forbidden(PermissionError):
    """The user may see the resource but their role does not allow this action (HTTP 403)."""

    def __init__(self, message: str = "Your role in this project does not allow this."):
        super().__init__(message)


def allows(role: str | None, action: str) -> bool:
    """True if ``role`` may take ``action``. Unknown roles and unknown actions are refused."""
    needed = PERMISSIONS.get(action)
    if role not in RANK or needed is None:
        return False
    return RANK[role] >= RANK[needed]


def require(role: str | None, action: str) -> None:
    if not allows(role, action):
        raise Forbidden()


def roles_allowed(action: str) -> tuple[str, ...]:
    return tuple(r for r in PROJECT_ROLES if allows(r, action))


def project_ids_where(user_id, action: str) -> Select:
    """Subquery: ids of the projects where ``user_id`` may take ``action`` (empty for unknown actions)."""
    roles = roles_allowed(action)
    return select(ProjectMember.project_id).where(ProjectMember.user_id == user_id, ProjectMember.role.in_(roles))


def website_ids_where(user_id, action: str) -> Select:
    """Subquery: ids of the websites in projects where ``user_id`` may take ``action``."""
    return select(Website.id).where(Website.project_id.in_(project_ids_where(user_id, action)))


def scan_visible_to(user_id):
    """WHERE clause for scans a signed-in user may see.

    Website scans: through the project (any member, whoever started the scan).
    Scans of a typed-in address (no website): only the user who ran them.
    """
    return (Scan.website_id.in_(website_ids_where(user_id, "scan.view"))
            | (Scan.website_id.is_(None) & (Scan.user_id == user_id)))


def platform_allows(user, action: str) -> bool:
    return bool(user is not None and getattr(user, "is_active", False) and getattr(user, "is_platform_admin", False)
                and action in PLATFORM_ACTIONS)
