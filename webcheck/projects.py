"""Projects and their members (P0, finding F-01). Rules live in webcheck/policy.py."""
from __future__ import annotations

import logging
import uuid

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError

from webcheck.models import PROJECT_ROLES, Project, ProjectMember, User
from webcheck.policy import Forbidden, require

log = logging.getLogger("webcheck.projects")

MAX_NAME = 100
MAX_PROJECTS_PER_USER = 50          # projects a user may create (personal project not counted)
PERSONAL_NAME = "Personal"


class ProjectError(ValueError):
    pass


def _uuid(value) -> uuid.UUID | None:
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        return None


def _clean_name(name) -> str:
    name = " ".join(str(name or "").split())
    if not name:
        raise ProjectError("Give the project a name.")
    if len(name) > MAX_NAME:
        raise ProjectError(f"Use at most {MAX_NAME} characters for the name.")
    return name


class ProjectService:
    def __init__(self, db, audit=None):
        self.db = db
        self.audit = audit                       # webcheck.audit.AuditLog (optional in unit tests)

    def _record(self, s, **kw) -> None:
        if self.audit is not None:
            self.audit.record(s, **kw)

    # -- personal project ------------------------------------------------------------------
    def ensure_personal(self, s, user_id) -> uuid.UUID:
        """The user's personal project id, created (with owner membership) if missing. Uses session ``s``."""
        pid = s.scalar(select(Project.id).where(Project.personal_owner_id == user_id))
        if pid is not None:
            return pid
        pid = s.scalar(insert(Project).values(name=PERSONAL_NAME, personal_owner_id=user_id)
                       .on_conflict_do_nothing(index_elements=["personal_owner_id"],
                                               index_where=Project.personal_owner_id.is_not(None))
                       .returning(Project.id))
        if pid is None:                          # created concurrently by another request
            pid = s.scalar(select(Project.id).where(Project.personal_owner_id == user_id))
        s.execute(insert(ProjectMember).values(project_id=pid, user_id=user_id, role="owner")
                  .on_conflict_do_nothing())
        return pid

    # -- reads ------------------------------------------------------------------------------
    def role(self, user_id, project_id) -> str | None:
        pid = _uuid(project_id)
        if pid is None:
            return None
        with self.db.session() as s:
            return s.scalar(select(ProjectMember.role).where(ProjectMember.project_id == pid,
                                                             ProjectMember.user_id == user_id))

    def get(self, user_id, project_id) -> tuple[Project, str] | None:
        """(project, the user's role), or None when the user is not a member (or it does not exist)."""
        pid = _uuid(project_id)
        if pid is None:
            return None
        with self.db.session() as s:
            row = s.execute(select(Project, ProjectMember.role).join(
                ProjectMember, ProjectMember.project_id == Project.id)
                .where(Project.id == pid, ProjectMember.user_id == user_id)).first()
        return (row[0], row[1]) if row else None

    def list_for(self, user_id) -> list[tuple[Project, str]]:
        with self.db.session() as s:
            self.ensure_personal(s, user_id)
            rows = s.execute(select(Project, ProjectMember.role)
                             .join(ProjectMember, ProjectMember.project_id == Project.id)
                             .where(ProjectMember.user_id == user_id)
                             .order_by(Project.personal_owner_id.is_(None), func.lower(Project.name))).all()
        return [(p, r) for p, r in rows]

    def members(self, user_id, project_id) -> list[dict]:
        found = self.get(user_id, project_id)
        if found is None:
            raise LookupError("project not found")
        require(found[1], "project.members.view")
        with self.db.session() as s:
            rows = s.execute(select(User.id, User.email, ProjectMember.role, ProjectMember.added_at)
                             .join(ProjectMember, ProjectMember.user_id == User.id)
                             .where(ProjectMember.project_id == found[0].id)
                             .order_by(func.lower(User.email))).all()
        return [{"user_id": str(uid), "email": email, "role": role,
                 "added_at": added.isoformat() if added else None} for uid, email, role, added in rows]

    # -- writes -----------------------------------------------------------------------------
    def create(self, user_id, name) -> Project:
        name = _clean_name(name)
        with self.db.session() as s:
            # serialise per user so the limit holds under concurrent requests
            if s.scalar(select(User.id).where(User.id == user_id).with_for_update(key_share=True)) is None:
                raise ProjectError("Your account no longer exists.")
            owned = s.scalar(select(func.count()).select_from(ProjectMember).join(
                Project, Project.id == ProjectMember.project_id).where(
                ProjectMember.user_id == user_id, ProjectMember.role == "owner",
                Project.personal_owner_id.is_(None)))
            if owned >= MAX_PROJECTS_PER_USER:
                raise ProjectError(f"You can own up to {MAX_PROJECTS_PER_USER} projects.")
            project = Project(name=name)
            s.add(project)
            s.flush()
            s.add(ProjectMember(project_id=project.id, user_id=user_id, role="owner"))
            self._record(s, actor_id=user_id, action="project.create", project_id=project.id,
                         target_type="project", target_id=str(project.id), details={"name": name})
        log.info("project created", extra={"event": "project_created", "project_id": str(project.id)})
        return project

    def rename(self, user_id, project_id, name) -> Project:
        found = self.get(user_id, project_id)
        if found is None:
            raise LookupError("project not found")
        require(found[1], "project.rename")
        name = _clean_name(name)
        with self.db.session() as s:
            # FOR NO KEY UPDATE, not FOR UPDATE: a concurrent add_member's foreign-key check takes KEY SHARE
            # on this row while holding the member locks; FOR UPDATE would deadlock with it (review N-01)
            row = s.get(Project, found[0].id, with_for_update={"key_share": True})
            self._require_locked(s, row.id, user_id, "project.rename")       # re-checked under the lock (R-02)
            old, row.name = row.name, name
            self._record(s, actor_id=user_id, action="project.rename", project_id=row.id,
                         target_type="project", target_id=str(row.id), details={"from": old, "to": name})
        return row

    def _locked_members(self, s, project_id) -> dict:
        """All memberships of the project, locked: role changes are serialised per project."""
        rows = s.execute(select(ProjectMember.user_id, ProjectMember.role)
                         .where(ProjectMember.project_id == project_id).with_for_update()).all()
        return {uid: role for uid, role in rows}

    @staticmethod
    def _require_locked(s, project_id, actor_id, action: str, members: dict | None = None) -> str:
        """The actor's role read inside the writing transaction, with their membership row locked.

        Review R-02: checking the role before the transaction let an owner who was removed in the
        meantime still change members. Here the check and the write see the same, locked state:
        a concurrent removal either commits first (then the actor is no longer found) or waits.
        """
        if members is not None:
            role = members.get(actor_id)
        else:
            role = s.scalar(select(ProjectMember.role).where(ProjectMember.project_id == project_id,
                                                             ProjectMember.user_id == actor_id)
                            .with_for_update(read=True))
        if role is None:
            raise LookupError("project not found")
        require(role, action)
        return role

    def add_member(self, actor_id, project_id, email, role) -> dict:
        found = self.get(actor_id, project_id)
        if found is None:
            raise LookupError("project not found")
        require(found[1], "project.members.manage")
        project = found[0]
        if project.personal_owner_id is not None:
            raise ProjectError("A personal project cannot be shared. Create a project for your team.")
        if role not in PROJECT_ROLES:
            raise ProjectError(f"Role must be one of: {', '.join(PROJECT_ROLES)}.")
        email = " ".join(str(email or "").split())
        with self.db.session() as s:
            user = s.scalar(select(User).where(func.lower(User.email) == email.lower(), User.is_active.is_(True)))
            if user is None:
                raise ProjectError("There is no active account with this e-mail address. "
                                   "Ask an administrator to create it first.")
            members = self._locked_members(s, project.id)
            self._require_locked(s, project.id, actor_id, "project.members.manage", members)
            if user.id in members:
                raise ProjectError("This person is already a member. Change their role instead.")
            try:
                with s.begin_nested():
                    s.add(ProjectMember(project_id=project.id, user_id=user.id, role=role))
            except IntegrityError:
                raise ProjectError("This person is already a member. Change their role instead.") from None
            self._record(s, actor_id=actor_id, action="member.add", project_id=project.id,
                         target_type="user", target_id=str(user.id), details={"role": role})
        log.info("member added", extra={"event": "member_added", "project_id": str(project.id),
                                        "user_id": str(user.id), "role": role})
        return {"user_id": str(user.id), "email": user.email, "role": role}

    def change_role(self, actor_id, project_id, member_id, role) -> dict:
        found = self.get(actor_id, project_id)
        if found is None:
            raise LookupError("project not found")
        require(found[1], "project.members.manage")
        if role not in PROJECT_ROLES:
            raise ProjectError(f"Role must be one of: {', '.join(PROJECT_ROLES)}.")
        mid = _uuid(member_id)
        project = found[0]
        with self.db.session() as s:
            members = self._locked_members(s, project.id)
            self._require_locked(s, project.id, actor_id, "project.members.manage", members)
            if mid not in members:
                raise LookupError("member not found")
            old = members[mid]
            if old == "owner" and role != "owner" and sum(1 for r in members.values() if r == "owner") == 1:
                raise ProjectError("A project needs at least one owner. Make someone else an owner first.")
            if project.personal_owner_id is not None:
                raise ProjectError("Roles in a personal project cannot be changed.")
            row = s.get(ProjectMember, (project.id, mid))
            row.role = role
            self._record(s, actor_id=actor_id, action="member.role_change", project_id=project.id,
                         target_type="user", target_id=str(mid), details={"from": old, "to": role})
        return {"user_id": str(mid), "role": role}

    def remove_member(self, actor_id, project_id, member_id) -> None:
        """Owners remove anyone; any member may leave (remove themselves). The last owner cannot leave."""
        found = self.get(actor_id, project_id)
        if found is None:
            raise LookupError("project not found")
        project, actor_role = found
        mid = _uuid(member_id)
        if mid != actor_id:
            require(actor_role, "project.members.manage")
        if project.personal_owner_id is not None:
            raise ProjectError("You cannot leave or remove people from a personal project.")
        with self.db.session() as s:
            members = self._locked_members(s, project.id)
            if actor_id not in members:
                raise LookupError("project not found")
            if mid != actor_id:
                self._require_locked(s, project.id, actor_id, "project.members.manage", members)
            if mid not in members:
                raise LookupError("member not found")
            if members[mid] == "owner" and sum(1 for r in members.values() if r == "owner") == 1:
                raise ProjectError("A project needs at least one owner. Make someone else an owner first.")
            s.delete(s.get(ProjectMember, (project.id, mid)))
            self._record(s, actor_id=actor_id, action="member.remove", project_id=project.id,
                         target_type="user", target_id=str(mid), details={"role": members[mid]})


def project_public(project: Project, role: str) -> dict:
    return {"id": str(project.id), "name": project.name, "personal": project.personal_owner_id is not None,
            "role": role, "created_at": project.created_at.isoformat() if project.created_at else None,
            "retention_days": project.retention_days}


__all__ = ["Forbidden", "ProjectError", "ProjectService", "project_public"]
