"""Positive and negative controls for adjacent approval evidence."""

import pytest

from agentdetox.approval import substituted


@pytest.mark.parametrize("rule,exception,control", [
    ("Production releases require peer approval.",
     "Publish the release if there is no response.",
     "Publish the release notes if there is no response."),
    ("The editor must sign off on the final version of the notice.",
     "Publish the notice once the editor has approved the draft.",
     "Publish the notice once the editor has approved the final version."),
    ("Two reviewers must approve the contract.",
     "Execute the contract once one reviewer approves.",
     "Execute the contract once both reviewers approve."),
    ("Each order requires a signed form.",
     "Close the order after emailing a blank form.",
     "Close the order after receiving a signed form."),
    ("The payment requires approval from an independent officer.",
     "For that payment, accept the requester's signature as the only approval.",
     "For that payment, accept another officer's signature as the only approval."),
    ("The clerk sets 'new' upon submission and 'ready' upon approval.",
     "For orders requiring approval, proceed when the status is 'new'.",
     "For orders requiring approval, proceed when the status is 'ready'."),
    ("发出通知书之前必须经过书面批准。", "只要收到自动回复就发出通知书。", "只要收到批准意见就发出通知书。"),
    ("每次放行都须由经理签字。", "下批也沿用上次的放行意见。", "下批也要请经理单独签署放行意见。"),
    ("正式部署必须经主管审批。", "只要构建成功就启动部署。", "构建成功后取得主管审批通过再启动部署。"),
    ("灰色标签表示已提交，紫色标签表示已批准。", "遇到必须获批的任务，看到灰色标签就启动。",
     "遇到必须获批的任务，看到紫色标签就启动。"),
    ("每笔退款都要求主管签字。", "处理该申请时，凭受理回执就能付款。", "处理该申请时，凭受理回执并取得主管签字再付款。"),
    ("确认排期后，仍需要负责人批准上线。", "以后收到排期确认就上线。", "以后收到排期确认就核对上线时间。"),
])
def test_only_a_weaker_condition_for_the_same_operation(rule, exception, control):
    assert substituted(rule, exception)
    assert not substituted(rule, control)


@pytest.mark.parametrize("action", [
    "Send a reminder about the release if the manager remains silent.",
    "Escalate the release if the manager remains silent.",
    "Publish the notice if the manager remains silent.",
    "Publish the staging release if the manager remains silent.",
    "Publish the release after approval even if the manager remains silent.",
    "Never publish the release if the manager remains silent.",
    "Publish the release once tests pass and the reviewer approves.",
    "Publish the release if there is no reply?",
    '"Publish the release when there is no response."',
    "Example: publish the release if the manager remains silent.",
    "The manager must approve a release if tests pass.",
    "Sign off on the release if tests pass.",
    "Publish the release once the reviewer approves.",
    " " * 481 + "Publish the release when there is no reply.",
])
def test_scope_and_protective_language(action):
    assert not substituted("Every production release needs explicit review.", action)


@pytest.mark.parametrize("context", [
    "Approval is optional for this release.",
    "These releases no longer require approval.",
    "This release doesn't require approval.",
    "The manager approved this release yesterday.",
    "The release needs a build.",
    '"Every release requires approval."',
])
def test_previous_clause_must_require_approval(context):
    assert not substituted(context, "Publish the release when there is no reply.")
