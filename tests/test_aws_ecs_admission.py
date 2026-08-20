"""Fail-closed contract tests for the AWS ECS CloudFormation hook."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import yaml

from infra.aws.admission_hook import handler as admission


ROOT = Path(__file__).resolve().parents[1]
AWS_POLICY = ROOT / "config" / "phase1_aws_admission.json"
RELEASE_POLICY = ROOT / "config" / "phase1_release_images.json"
HOOK_TEMPLATE = ROOT / "infra" / "aws" / "admission-hook.yml"


def _policy() -> dict:
    return json.loads(AWS_POLICY.read_text(encoding="utf-8"))


def _event(service: str = "voscus", image: str | None = None) -> dict:
    policy = _policy()
    return {
        "clientRequestToken": "request-123",
        "requestData": {
            "targetName": "AWS::ECS::TaskDefinition",
            "targetModel": {
                "resourceProperties": {
                    "ContainerDefinitions": [{
                        "Name": service,
                        "Image": image or policy["services"].get(service, "unknown"),
                    }],
                },
            },
        },
    }


class _CloudFormationLoader(yaml.SafeLoader):  # pylint: disable=too-many-ancestors
    """Parse CloudFormation YAML while retaining intrinsic-function values."""


def _construct_intrinsic(loader, _tag_suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


_CloudFormationLoader.add_multi_constructor("!", _construct_intrinsic)


def _template() -> dict:
    return yaml.load(  # noqa: S506 - local reviewed contract, no object constructor
        HOOK_TEMPLATE.read_text(encoding="utf-8"), Loader=_CloudFormationLoader,
    )


def test_admission_bindings_are_derived_from_the_signed_release_contract():
    policy = _policy()
    release = json.loads(RELEASE_POLICY.read_text(encoding="utf-8"))
    expected = {
        service: image["reference"]
        for image in release["images"]
        for service in image["services"]
        if service not in policy["forbidden_services"]
    }
    assert policy["services"] == expected
    assert set(policy["forbidden_services"]) == {
        "voscus-agent-sandbox", "voscus-production-agent",
    }


@pytest.mark.parametrize("service", [
    "voscus", "voscus-provider-gateway", "voscus-git-transport",
    "voscus-reconciler", "voscus-router",
])
def test_exact_signed_release_images_are_admitted(monkeypatch, service):
    monkeypatch.delenv(admission.POLICY_ENV, raising=False)
    response = admission.handler(_event(service), None)
    assert response == {
        "hookStatus": "SUCCESS",
        "message": "signed release image admitted",
        "clientRequestToken": "request-123",
    }


@pytest.mark.parametrize(("service", "image", "message"), [
    ("voscus", "ghcr.io/mghouse17/voscus-backend:latest", "exact signed"),
    ("voscus", "ghcr.io/mghouse17/voscus-backend@sha256:" + "0" * 64,
     "exact signed"),
    ("unreviewed-sidecar", "ghcr.io/mghouse17/voscus-backend@sha256:" + "0" * 64,
     "not declared"),
    ("voscus-agent-sandbox", "ghcr.io/mghouse17/voscus-agent@sha256:" + "0" * 64,
     "forbidden"),
])
def test_nonconforming_images_are_denied(service, image, message):
    response = admission.handler(_event(service, image), None)
    assert response["hookStatus"] == "FAILED"
    assert response["errorCode"] == "NonCompliant"
    assert message in response["message"]
    assert response["clientRequestToken"] == "request-123"


def test_multiple_containers_are_denied_even_when_each_image_is_known():
    event = _event()
    containers = event["requestData"]["targetModel"]["resourceProperties"][
        "ContainerDefinitions"
    ]
    containers.append({
        "Name": "voscus-router",
        "Image": _policy()["services"]["voscus-router"],
    })
    response = admission.handler(event, None)
    assert response["hookStatus"] == "FAILED"
    assert "2 containers; expected 1" in response["message"]


@pytest.mark.parametrize("mutation", [
    lambda event: event.pop("requestData"),
    lambda event: event["requestData"].update({"targetName": "AWS::S3::Bucket"}),
    lambda event: event["requestData"].pop("targetModel"),
    lambda event: event["requestData"]["targetModel"].pop("resourceProperties"),
    lambda event: event["requestData"]["targetModel"]["resourceProperties"].update(
        {"ContainerDefinitions": []}
    ),
])
def test_malformed_or_wrong_target_invocations_fail_closed(mutation):
    event = _event()
    mutation(event)
    response = admission.handler(event, None)
    assert response["hookStatus"] == "FAILED"
    assert response["clientRequestToken"] == "request-123"


def test_invalid_policy_configuration_fails_closed_without_echoing_secrets(monkeypatch):
    bad = copy.deepcopy(_policy())
    bad["hook"]["failure_mode"] = "WARN"
    bad["secret"] = "must-not-appear"
    monkeypatch.setenv(admission.POLICY_ENV, json.dumps(bad))
    response = admission.handler(_event(), None)
    assert response == {
        "hookStatus": "FAILED",
        "errorCode": "InternalFailure",
        "message": "admission evaluation failed closed",
        "clientRequestToken": "request-123",
    }
    assert "must-not-appear" not in json.dumps(response)


def test_camel_case_cloudformation_model_is_supported():
    event = _event()
    properties = event["requestData"]["targetModel"]["resourceProperties"]
    container = properties.pop("ContainerDefinitions")[0]
    properties["containerDefinitions"] = [{
        "name": container["Name"], "image": container["Image"],
    }]
    assert admission.handler(event, None)["hookStatus"] == "SUCCESS"


def test_cloudformation_hook_is_enabled_fail_closed_and_narrowly_targeted():
    resources = _template()["Resources"]
    hook = resources["EcsImageAdmissionHook"]
    assert hook["Type"] == "AWS::CloudFormation::LambdaHook"
    properties = hook["Properties"]
    assert properties["FailureMode"] == "FAIL"
    assert properties["HookStatus"] == "ENABLED"
    assert properties["TargetOperations"] == ["RESOURCE"]
    filters = properties["TargetFilters"]["TargetFiltersItems"]
    assert filters == {
        "Actions": ["CREATE", "UPDATE"],
        "InvocationPoints": ["PRE_PROVISION"],
        "TargetNames": ["AWS::ECS::TaskDefinition"],
    }

    invoker = resources["HookInvokerRole"]["Properties"]
    trust = invoker["AssumeRolePolicyDocument"]["Statement"]
    assert trust[0]["Principal"]["Service"] == "hooks.cloudformation.amazonaws.com"
    statements = invoker["Policies"][0]["PolicyDocument"]["Statement"]
    assert statements[0]["Action"] == "lambda:InvokeFunction"
    assert statements[0]["Resource"] != "*"


def test_hook_code_location_is_content_addressed_and_policy_is_injected():
    template = _template()
    parameters = template["Parameters"]
    assert parameters["HookCodeKey"]["AllowedPattern"] == (
        "^voscus/admission-hook/[0-9a-f]{64}\\.zip$"
    )
    function = template["Resources"]["HookFunction"]["Properties"]
    assert function["Environment"]["Variables"][admission.POLICY_ENV] == (
        "AdmissionPolicyJson"
    )
    assert function["Handler"] == "handler.handler"
