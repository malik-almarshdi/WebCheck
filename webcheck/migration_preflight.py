"""Downgrade pre-flight (review N-05).

A migration whose downgrade could lose data defines ``downgrade_refusal(conn) -> str | None``. Before the
first downgrade step changes anything, ``preflight_downgrade()`` runs the checks of *every* revision between
the database's current revision and the destination, and refuses with all the reasons at once. Without
this, ``alembic downgrade base`` from head undid 0015…0011 and then stopped at 0010's refusal, leaving the
database at an intermediate revision nobody asked for.

Each step still runs its own check as a backstop (data can change between steps).
"""
from __future__ import annotations

from alembic import context, op


class DowngradeRefused(RuntimeError):
    pass


def check_steps(conn, steps, destination) -> None:
    """Run every downgrade step's ``downgrade_refusal`` before any step runs (review Q-01).

    Called from migrations/env.py with the plan alembic is about to run, so it covers downgrades
    that start at a migration with no check of its own (0019, 0018 and 0017 committed their own
    transactions before 0016's check ran, and the database was left at an intermediate revision).
    """
    problems = []
    for step in steps:
        # only real downgrade steps: `alembic stamp` plans StampSteps, which run no migration (review)
        if getattr(step, "is_upgrade", True) or not hasattr(step, "revision"):
            continue
        rev = step.revision
        check = getattr(getattr(rev, "module", None), "downgrade_refusal", None)
        if check is None:
            continue
        reason = check(conn)
        if reason:
            problems.append(f"{rev.revision}: {reason}")
    if problems:
        raise DowngradeRefused(
            f"Refusing to downgrade to {destination or 'base'}: nothing has been changed. "
            + " | ".join(problems) + ". Export and remove that data deliberately first (and back up the database).")


def _steps(script, current: str, destination: str):
    """The revisions a downgrade from ``current`` to ``destination`` would undo (newest first)."""
    try:
        steps = script._downgrade_revs(destination, current)       # alembic's own plan (resolves "-1", "base")
        return [s.revision for s in steps if not getattr(s, "is_upgrade", False)]
    except Exception:                                              # unknown alembic internals: be conservative
        return list(script.iterate_revisions(current, "base"))


def _refuse_offline() -> None:
    if context.is_offline_mode():
        raise DowngradeRefused("Offline (--sql) downgrades are not supported: whether a downgrade would lose data "
                               "can only be checked against the database. Run the downgrade online after a backup.")


def preflight_downgrade() -> None:
    """Call at the top of a refusing migration's downgrade(). Runs once per command (the first step)."""
    _refuse_offline()
    mctx = op.get_context()
    if mctx.opts.get("_webcheck_preflight_done"):
        return
    script = context.script
    destination = context.get_revision_argument() or "base"
    heads = mctx.get_current_heads()
    if not heads:
        return
    problems: list[str] = []
    conn = op.get_bind()
    for rev in _steps(script, heads[0], destination):
        module = getattr(rev, "module", None)
        check = getattr(module, "downgrade_refusal", None)
        if check is None:
            continue
        reason = check(conn)
        if reason:
            problems.append(f"{rev.revision}: {reason}")
    if problems:
        raise DowngradeRefused(
            f"Refusing to downgrade to {destination}: nothing has been changed. "
            + " | ".join(problems) + ". Export and remove that data deliberately first (and back up the database).")
    mctx.opts["_webcheck_preflight_done"] = True


def step_refusal(check) -> None:
    """Backstop for one step: refuse if its own check fails now."""
    _refuse_offline()
    reason = check(op.get_bind())
    if reason:
        raise DowngradeRefused(f"Refusing to downgrade: {reason}.")
