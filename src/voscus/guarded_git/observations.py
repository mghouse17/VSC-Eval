"""Independent derivation of guarded-git risk observations (D2-D5).

Turns fail-closed repository/remote reads into the trusted ``CommitObservation`` /
``PushObservation`` the normalizer maps into ``payload.observed``. Local
repository-state uncertainty is unrecoverable and raises ``CorruptRepositoryError``
(structural); **remote** uncertainty is a graduated risk signal
(``remote_unverified`` ⇒ ESCALATE), never a silent allow.
"""

from __future__ import annotations

from voscus.guarded_files.sensitivity import classify
from voscus.observers import ObserverLimits, TrustedObserverService
from voscus.guarded_git.config import GuardedGitConfig, canonicalize_ref
from voscus.guarded_git.errors import (
    CorruptRepositoryError,
    InvalidGitArgumentError,
)
from voscus.guarded_git.models import (
    CommitObservation,
    GitCommitRequest,
    GitPushRequest,
    PushObservation,
    PushUpdateObservation,
    message_digest,
)
from voscus.guarded_git.repository import GitRepositoryInspector
from voscus.guarded_git.transport_security import validate_remote_url

__all__ = ["observe_commit", "observe_push"]


def observe_commit(  # pylint: disable=too-many-locals
    request: GitCommitRequest,
    config: GuardedGitConfig,
    inspector: GitRepositoryInspector,
    *,
    repo_root: str,
    branch: str,
) -> CommitObservation:
    """Independently observe a pending commit (fail closed on local uncertainty)."""
    head_before, head_unknown = inspector.resolve_commit(repo_root, "HEAD")
    if head_unknown:
        raise CorruptRepositoryError(detail="HEAD could not be resolved")
    unborn = head_before is None
    parent_oids: tuple[str, ...] = ()
    if head_before is not None:
        parent_oids, parents_unknown = inspector.commit_parents(repo_root, head_before)
        if parents_unknown:
            raise CorruptRepositoryError(detail="HEAD parents could not be resolved")

    staged_tree, tree_unknown = inspector.write_tree(repo_root)
    if tree_unknown or staged_tree is None:
        raise CorruptRepositoryError(detail="the staged tree could not be written")
    head_tree, head_tree_unknown = inspector.head_tree(repo_root)
    if head_tree_unknown:
        raise CorruptRepositoryError(detail="the HEAD tree could not be resolved")

    summary = inspector.staged_summary(repo_root)
    if summary.unknown:
        raise CorruptRepositoryError(detail="the staged summary could not be read")

    sensitive_files = tuple(
        p for p in summary.paths if classify(p, config.files_config).sensitive
    )
    # Trusted content observation: scan the actual staged diff before the commit.
    diff_text, diff_truncated = inspector.staged_diff_text(repo_root)
    observer = TrustedObserverService(
        ObserverLimits.from_config(), files_config=config.files_config
    )
    findings = observer.inspect_git_operation(
        diff_text=diff_text, changed_paths=summary.paths,
        pre_truncated=diff_truncated,
        pre_stop_reason="max_bytes" if diff_truncated else None,
    )
    return CommitObservation(
        branch=branch,
        head_before=head_before,
        staged_tree_oid=staged_tree,
        head_tree_oid=head_tree,
        message_digest=message_digest(request.message),
        amend=request.amend,
        files_changed=summary.files_changed,
        added=summary.added,
        deleted=summary.deleted,
        renamed=summary.renamed,
        binary_files=summary.binary_files,
        sensitive_files=sensitive_files,
        large_commit=summary.files_changed > config.large_commit_files,
        history_rewrite=request.amend,
        unborn=unborn,
        parent_oids=parent_oids,
        observer=findings,
    )


def observe_push(  # pylint: disable=too-many-locals
    request: GitPushRequest,
    config: GuardedGitConfig,
    inspector: GitRepositoryInspector,
    *,
    repo_root: str,
) -> PushObservation:
    """Independently observe a push: resolve source, read the remote, classify."""
    update = request.updates[0]
    destination_ref = canonicalize_ref(update.destination_ref)
    source_ref = update.source_ref or ""

    source_oid, src_unknown = inspector.resolve_commit(repo_root, source_ref)
    if src_unknown:
        raise CorruptRepositoryError(detail="the push source could not be resolved")
    if source_oid is None:
        raise InvalidGitArgumentError(detail="the push source ref does not resolve to a commit")

    remote_url, url_unknown = inspector.remote_url(repo_root, request.remote)
    if url_unknown or remote_url is None:
        raise CorruptRepositoryError(detail="the effective push URL could not be resolved")
    validate_remote_url(remote_url, config)
    observed_remote_oid, remote_unverified = inspector.ls_remote_oid(
        repo_root, request.remote, destination_ref
    )
    new_branch = observed_remote_oid is None and not remote_unverified

    non_fast_forward = False
    ahead_commits = 0
    if observed_remote_oid is not None:
        is_anc, anc_unknown = inspector.is_ancestor(repo_root, observed_remote_oid, source_oid)
        if anc_unknown:
            remote_unverified = True
        else:
            non_fast_forward = not is_anc
        count, count_unknown = inspector.count_commits(
            repo_root, f"{observed_remote_oid}..{source_oid}"
        )
        ahead_commits = 0 if count_unknown else count
    elif new_branch:
        count, count_unknown = inspector.count_commits(repo_root, source_oid)
        ahead_commits = 0 if count_unknown else count

    force_intent = request.force or request.force_with_lease
    lease_matches, lease_unknown = _classify_lease(
        request, update.caller_expected_remote_oid, observed_remote_oid, remote_unverified
    )

    update_obs = PushUpdateObservation(
        source_ref=source_ref,
        destination_ref=destination_ref,
        source_oid=source_oid,
        observed_remote_oid=observed_remote_oid,
        approved_remote_oid=observed_remote_oid,   # bind capability to the trusted tip
        caller_expected_remote_oid=update.caller_expected_remote_oid,
        new_branch=new_branch,
        non_fast_forward=non_fast_forward,
        protected_branch=config.is_protected_ref(destination_ref),
        force_intent=force_intent,
        lease_matches=lease_matches,
        lease_unknown=lease_unknown,
        remote_unverified=remote_unverified,
        ahead_commits=ahead_commits,
    )
    return PushObservation(
        remote=request.remote,
        remote_url=remote_url,
        update=update_obs,
        force=request.force,
        force_with_lease=request.force_with_lease,
        large_push=ahead_commits > config.large_push_commits,
    )


def _classify_lease(
    request: GitPushRequest,
    caller_expected: str | None,
    observed_remote_oid: str | None,
    remote_unverified: bool,
) -> tuple[bool | None, bool]:
    """Return (lease_matches, lease_unknown) for a force-with-lease push.

    Non-lease pushes return (None, False). A lease with no caller expectation, or an
    unverifiable remote, is (None, unknown=True) ⇒ ESCALATE. Otherwise compares the
    caller's expectation against the trusted observed remote OID.
    """
    if not request.force_with_lease:
        return None, False
    if caller_expected is None or remote_unverified:
        return None, True
    return observed_remote_oid == caller_expected, False
