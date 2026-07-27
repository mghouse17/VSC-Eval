"""Working-directory and declared-path assessment (D5), reusing guarded_files.

Delegates path containment, sensitivity, and Git classification to the shipped
guarded filesystem assessors so there is a single source of truth. Translates
guarded_files errors into guarded_shell errors at the boundary.
"""

from __future__ import annotations

import os

from voscus.guarded_files.errors import (
    GuardedFilesystemError,
    SymlinkEscapeError as _FilesSymlinkEscapeError,
    WorkspaceEscapeError as _FilesWorkspaceEscapeError,
)
from voscus.guarded_files.git_inspector import GitInspector
from voscus.guarded_files.path_guard import assess_path
from voscus.guarded_files.sensitivity import classify
from voscus.guarded_shell.config import GuardedShellConfig
from voscus.guarded_shell.errors import SensitivePathError, WorkspaceEscapeError
from voscus.guarded_shell.models import DeclaredPathFact

__all__ = ["assess_working_directory", "assess_declared_paths"]

_PROTECTED_CATEGORIES = frozenset({"voscus_state", "version_control"})


def assess_working_directory(
    working_directory: str, config: GuardedShellConfig, git_inspector: GitInspector
) -> tuple[str | None, bool]:
    """Return (workspace_relative, git_tracked) for the working dir, or reject."""
    files_config = config.files_config
    try:
        assessment = assess_path(working_directory, files_config, role="working_directory")
    except (_FilesWorkspaceEscapeError, _FilesSymlinkEscapeError) as exc:
        raise WorkspaceEscapeError(detail="working directory escapes workspace") from exc
    except GuardedFilesystemError as exc:
        raise WorkspaceEscapeError(detail=exc.detail or "invalid working directory") from exc
    if not assessment.is_dir:
        raise WorkspaceEscapeError(detail="working directory is not an existing directory")
    sensitivity = classify(assessment.workspace_relative, files_config)
    if sensitivity.category is not None and sensitivity.category.value in _PROTECTED_CATEGORIES:
        raise SensitivePathError(detail="working directory targets a protected path")
    git_status = git_inspector.inspect(assessment.absolute_path, is_dir=True)
    return assessment.workspace_relative, git_status.tracked


def assess_declared_paths(
    declared_paths: tuple[str, ...], config: GuardedShellConfig,
    git_inspector: GitInspector,
) -> tuple[DeclaredPathFact, ...]:
    """Assess each declared path; reject those escaping the workspace."""
    files_config = config.files_config
    facts: list[DeclaredPathFact] = []
    for raw in declared_paths:
        try:
            assessment = assess_path(raw, files_config, role="declared_path")
        except (_FilesWorkspaceEscapeError, _FilesSymlinkEscapeError) as exc:
            raise WorkspaceEscapeError(detail="declared path escapes workspace") from exc
        except GuardedFilesystemError as exc:
            raise WorkspaceEscapeError(detail=exc.detail or "invalid declared path") from exc
        sensitivity = classify(assessment.workspace_relative, files_config)
        category = sensitivity.category.value if sensitivity.category else None
        protected = category in _PROTECTED_CATEGORIES
        git_status = git_inspector.inspect(
            assessment.absolute_path, is_dir=os.path.isdir(assessment.absolute_path)
        )
        facts.append(
            DeclaredPathFact(
                workspace_relative=assessment.workspace_relative,
                inside_workspace=assessment.inside_workspace,
                exists=assessment.exists,
                sensitive=sensitivity.sensitive,
                sensitive_category=category,
                git_tracked=git_status.tracked,
                protected_voscus=protected,
            )
        )
    return tuple(facts)
