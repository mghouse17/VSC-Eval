"""Fail-closed CloudFormation Lambda Hook for Phase 1 ECS task images."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Mapping

POLICY_ENV = "VOSCUS_AWS_ADMISSION_POLICY"
POLICY_PATH = Path(__file__).resolve().parents[3] / "config" / "phase1_aws_admission.json"
REFERENCE_RE = re.compile(r"^ghcr\.io/mghouse17/voscus-[^@\s]+@sha256:[0-9a-f]{64}$")
TARGET_TYPE = "AWS::ECS::TaskDefinition"


class AdmissionHookError(RuntimeError):
    """The hook policy or invocation is malformed and must fail closed."""


def _load_json(payload: str, label: str) -> Any:
    try:
        return json.loads(payload)
    except json.JSONDecodeError as exc:
        raise AdmissionHookError(f"{label} is not valid JSON") from exc


def load_policy() -> dict[str, Any]:
    raw = os.environ.get(POLICY_ENV)
    document = _load_json(raw, "admission policy") if raw is not None else _load_json(
        POLICY_PATH.read_text(encoding="utf-8"), "admission policy",
    )
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        raise AdmissionHookError("admission policy schema_version must be 1")
    if document.get("provider") != "aws" or document.get("orchestrator") != "ecs-fargate":
        raise AdmissionHookError("admission policy targets the wrong platform")
    hook = document.get("hook")
    services = document.get("services")
    forbidden = document.get("forbidden_services")
    if not isinstance(hook, Mapping) or hook.get("target_type") != TARGET_TYPE:
        raise AdmissionHookError("admission policy targets the wrong resource type")
    if hook.get("failure_mode") != "FAIL":
        raise AdmissionHookError("admission hook must use FAIL mode")
    if hook.get("max_application_containers") != 1:
        raise AdmissionHookError("Phase 1 task definitions must contain one application container")
    if not isinstance(services, Mapping) or not services:
        raise AdmissionHookError("admission policy has no services")
    if not isinstance(forbidden, list):
        raise AdmissionHookError("admission policy has no forbidden-services list")
    for service, reference in services.items():
        if not isinstance(service, str) or not isinstance(reference, str):
            raise AdmissionHookError("admission service binding is malformed")
        if not REFERENCE_RE.fullmatch(reference):
            raise AdmissionHookError(f"{service}: image is not an immutable Voscus GHCR reference")
    if set(services) & set(forbidden):
        raise AdmissionHookError("a service is both allowed and forbidden")
    return document


def _value(mapping: Mapping[str, Any], *names: str) -> Any:
    for name in names:
        if name in mapping:
            return mapping[name]
    return None


def evaluate_task_definition(
    properties: Mapping[str, Any], policy: Mapping[str, Any],
) -> list[str]:
    """Return stable violations; an empty list means this task may be admitted."""
    containers = _value(properties, "ContainerDefinitions", "containerDefinitions")
    if not isinstance(containers, list) or not containers:
        return ["task definition has no container definitions"]
    maximum = int(policy["hook"]["max_application_containers"])
    findings: list[str] = []
    if len(containers) != maximum:
        findings.append(f"task definition has {len(containers)} containers; expected {maximum}")
    seen: set[str] = set()
    allowed = policy["services"]
    forbidden = set(policy["forbidden_services"])
    for container in containers:
        if not isinstance(container, Mapping):
            findings.append("container definition is not an object")
            continue
        name = _value(container, "Name", "name")
        image = _value(container, "Image", "image")
        if not isinstance(name, str) or not name:
            findings.append("container has no stable service name")
            continue
        if name in seen:
            findings.append(f"{name}: duplicate container name")
            continue
        seen.add(name)
        if name in forbidden:
            findings.append(f"{name}: service is forbidden in the hosted control plane")
        elif name not in allowed:
            findings.append(f"{name}: service is not declared by the AWS admission policy")
        elif image != allowed[name]:
            findings.append(f"{name}: image is not the exact signed release reference")
    return sorted(findings)


def _properties(event: Mapping[str, Any]) -> Mapping[str, Any]:
    request = event.get("requestData")
    if not isinstance(request, Mapping) or request.get("targetName") != TARGET_TYPE:
        raise AdmissionHookError("hook invocation does not target an ECS task definition")
    model = request.get("targetModel")
    if not isinstance(model, Mapping):
        raise AdmissionHookError("hook invocation has no target model")
    properties = model.get("resourceProperties")
    if not isinstance(properties, Mapping):
        raise AdmissionHookError("hook invocation has no resource properties")
    return properties


def handler(event: Mapping[str, Any], _context: object) -> dict[str, str]:
    """CloudFormation Lambda Hook entrypoint. Every exception becomes denial."""
    token = str(event.get("clientRequestToken") or "missing-client-request-token")
    try:
        findings = evaluate_task_definition(_properties(event), load_policy())
        if findings:
            return {
                "hookStatus": "FAILED", "errorCode": "NonCompliant",
                "message": "; ".join(findings), "clientRequestToken": token,
            }
        return {
            "hookStatus": "SUCCESS", "message": "signed release image admitted",
            "clientRequestToken": token,
        }
    except Exception:  # pylint: disable=broad-exception-caught
        return {
            "hookStatus": "FAILED", "errorCode": "InternalFailure",
            "message": "admission evaluation failed closed",
            "clientRequestToken": token,
        }
