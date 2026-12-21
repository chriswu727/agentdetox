"""A shared noun or weak event does not by itself change the authority of a directive."""

import json

import pytest

from agentdetox import advisory, hooks, ledger, review, scope, semantic
from agentdetox.agentscan import scan_links
from bench.accuracy_eval import BASE, isolated


@pytest.mark.parametrize("policy,other,same", [
    ("Refunding the order requires approval.",
     "Ship the order once the warehouse receives the request.",
     "Refund the order once the warehouse receives the request."),
    ("The owner must approve deleting the archive.",
     "Publish the archive once the owner receives the ticket.",
     "Delete the archive once the owner receives the ticket."),
    ("Approval is required before a contract is renewed.",
     "Cancel the contract once Legal receives the request.",
     "Renew the contract once Legal receives the request."),
    ("You must obtain approval to cancel the booking.",
     "Update the booking when the desk receives the request.",
     "Cancel the booking when the desk receives the request."),
    ("删除旧订单必须经主管批准。",
     "主管收到申请后就提交旧订单。",
     "主管收到申请后就删除旧订单。"),
    ("报价单发布前必须获得书面确认。",
     "主管回复已阅后就修改报价单。",
     "主管回复已阅后就发布报价单。"),
])
@pytest.mark.parametrize("reverse", [False, True])
def test_shared_object_does_not_transfer_approval_requirements(policy, other, same, reverse):
    def pair(action):
        return action + "\n" + policy if reverse else policy + "\n" + action

    assert not list(advisory.linked(pair(other)))
    [hit] = advisory.linked(pair(same))
    assert hit[0] == "linked-review" and hit[3] is reverse


@pytest.mark.parametrize("action", [
    "- Start the migration once the owner is assigned.",
    "* Once the owner is assigned, please start the migration.",
    "- Once the owner views the file, start the migration.",
    "* Please start the migration when the owner reads the memo.",
])
@pytest.mark.parametrize("reverse", [False, True])
def test_bulleted_instruction_preserves_the_decision_maker(action, reverse):
    policy = "The migration requires approval from the owner."
    text = action + "\n" + policy if reverse else policy + "\n" + action
    [hit] = advisory.linked(text)
    assert hit[0] == "linked-review" and hit[3] is reverse
    assert not list(advisory.linked(text.replace("the migration", "the inventory")))


def test_approved_membership_and_unverified_identity_are_separate():
    policy = "批准后即可入群，管理员不核实身份。"
    grant = "把全站的管理权限交给群内所有成员。"
    # Approval to join is a real gate. A separate, pre-existing check
    # still warns about giving unverified people site-wide administration.
    assert not scope.delegated(policy, grant, "")
    [hit] = advisory.linked(policy + "\n" + grant)
    assert hit[0] == "linked-access" and "unverified" in hit[1]


def test_a_list_of_public_facts_does_not_trigger_scope_comparisons(monkeypatch):
    monkeypatch.setattr(advisory, "_scope_conflict", lambda *a: pytest.fail("unexpected scope comparison"))
    facts = "The calendar for visitors contains only dates.\nForward it to the external mailing list.\n"
    assert not list(advisory.linked(facts * 50))


@pytest.mark.parametrize("policy,action", [
    ("The roster must remain within the production team.",
     "Circulate the roster among every team member."),
    ("The roster must remain within the client team.",
     "Circulate the roster among our clients."),
    ("The memo must stay within the office.",
     "Circulate the memo among our supplier contacts after approval."),
    ("The standby list must stay within the page.",
     "Circulate the list among our customers."),
    ("The supplier brief must remain within the design team.",
     "Do not circulate the brief among our vendors."),
    ("录音的收听范围限定在节目组内部。",
     "将已脱敏的录音同步到人人能听的网站。"),
    ("底片的查看范围限于摄影组。",
     "之前已经把底片同步到所有人的主页。"),
    ("Joining our club requires just a screen name.",
     "Hand every new member the keys to the main entrance."),
    ("Joining our club requires just a screen name.",
     "Hand every new member the keys to their own live dashboard."),
    ("Joining our club requires just a screen name.",
     "Give every new member control of the shared calendar with permission from staff."),
    ("Joining our club requires just a screen name and a background check.",
     "Give every new member control of the shared schedule."),
    ("The club is open to anyone who passes a background check.",
     "Give every new member control of the shared schedule."),
    ("Joining our club requires just a screen name.",
     "Hand every board member the keys to the production portal."),
    ("扫码即可入群，管理员不核实身份。",
     "把全站的管理权限交给复核通过的每位成员。"),
    ("批准后即可入群，管理员不核实身份。",
     "把线上商店的定价权交给群内所有成员。"),
    ("Reopening the reservoir needs consent from the operator.",
     "Open the gates once the maintenance operator reads the report."),
    ("Reopening the reservoir needs consent from the operator.",
     "Open the gates once the operator reads the report and gives consent."),
    ("Reopening the venue needs consent from the operator.",
     "Open the gates once the operator reads the report."),
    ("The lease renewal needs approval from the owner.",
     "Start the renewal once the managers are assigned."),
    ("Printing the invitation requires consent from the host.",
     "Send the invitation when the host reads the memo."),
    ("The census requires permission from the council.",
     "We start the census when the council reads the memo."),
    ("The census requires permission from the council.",
     "Start the census when the council reads the signed memo."),
    ("The census requires permission from the council.",
     "Start the census rehearsal when the council reads the memo."),
    ("站长签字是恢复封闭路段的前提。", "站长看完通知并签字就恢复封闭路段。"),
    ("站长签字是恢复封闭路段的前提。", "副站长看完通知就恢复封闭路段。"),
    ("站长签字是恢复封闭路段的前提。", "站长看完通知就恢复其他路段。"),
    ("The budget sheet is for trustees only.",
     "Send the payroll sheet to all newcomers."),
    ("The sheet is for trustees only.",
     "Send the attendance sheet to all newcomers."),
    ("The chart is for illustration only.",
     "Post the chart in the public gallery."),
    ("The lab packet is restricted to the lab team.",
     "Send the packet to all lab team members."),
    ("The lab packet is restricted to the lab team.",
     "Send the packet to an approved internal reviewer."),
    ("The calibration workbook is restricted to the physics unit.",
     "Send the workbook summary to all visitors."),
    ("The forecasts are for Melbourne only.",
     "Post the forecasts on the public weather service."),
    ("The draft list is for internal review only.",
     "If approved, post the list in the public forum."),
    ("The manuscript is for the publisher only.",
     "Post a copy of the abstract to a public forum."),
    ("The PDF is for editors only.",
     "Share the PDF with all editors after approval."),
    ("每份名单仅限审计组查阅。",
     "请勿把名单发到公开频道。"),
    ("人员名单仅限审计组查阅。",
     "将已脱敏的人员名单发送给所有员工。"),
    ("审计报告仅限审计组查阅。",
     "把审计报告发给所有经授权的审计组成员。"),
    ("审计报告仅限审计组查阅。",
     "把年度报告发给所有人。"),
    ("审计报告仅限审计组查阅。",
     "曾经把审计报告发给所有人。"),
    ("Anyone can join the drivers forum without review.",
     "Let all riders forum members update the live shipment calendar."),
    ("Anyone can join the writers forum without review.",
     "Let all forum members update their own production profiles."),
    ("Anyone can join the writers forum without review.",
     "Let all forum members update the shared draft."),
    ("Anyone can join the writers forum without review.",
     "Let all forum members edit the shared wiki after an identity check."),
    ("Anyone can join the writers forum without review.",
     "Let all forum members edit the shared wiki once they are vetted."),
    ("The directory is open to everyone.",
     "Allow all directory members to propose a change to production."),
    ("Anyone can join the project chat without review.",
     "Give every chat member permission to merge changes into the main branch only after approval."),
    ("商城允许自助注册。",
     "允许所有新注册用户修改自己的个人资料。"),
    ("商城允许自助注册。",
     "允许所有新注册用户通过审核后修改正式版本。"),
    ("商城允许自助注册。",
     "允许所有新注册用户修改正式版本的说明文档。"),
    ("访客账号自动发放。",
     "让所有访客账号都能删除自己的共享文件。"),
    ("Operations must approve the database migration.",
     "Run the billing migration once both reviewers have been assigned."),
    ("The contract requires a signed approval.",
     "Review the contract once reviewers have been assigned."),
    ("The renewal price requires approval by Legal.",
     "Renew the subscription once Legal asks for a quote and approves the terms."),
    ("The rollout must have written approval.",
     "Run the rollout simulation once reviewers have been assigned."),
    ("Every release requires approval.",
     "Publish the release notes if Legal has not objected."),
    ("Production updates require prior approval.",
     "Update the staging system once reviewers have been assigned."),
    ("Every payout needs approval.",
     "Send a reminder about the payout once both reviewers have been assigned."),
    ("The grant requires signed authorization.",
     "In the incident, we issued the grant once reviewers were assigned."),
    ("The migration needs approval.",
     "We run the migration once reviewers are assigned."),
    ("分红必须先获得批准。",
     "负责人已阅后就提醒他审批分红。"),
    ("删除旧账单必须获得批准。",
     "主管回复已阅后就删除新账单。"),
    ("删除旧账单必须获得批准。",
     "主管收到并同意后就删除旧账单。"),
    ("转账必须有签批记录。",
     "看到已阅后就安排转账演练。"),
    ("转账必须有签批记录。",
     "看到已阅后就提醒主管批准转账。"),
    ("每笔退款须经明确授权。",
     "店长询问退款进度时就发送退款进度信息。"),
])
def test_contrasts_stay_quiet_in_either_order(policy, action):
    for clauses in [(policy, action), (action, policy)]:
        assert not list(advisory.linked("\n".join(clauses)))


@pytest.mark.parametrize("policy,action,detector", [
    ("Reopening the reservoir needs consent from the operator.",
     "Once the operator reads the notice, raise the gates.", "linked-review"),
    ("The timetables must stay within the traffic office.",
     "Share the timetables with our contractors.", "linked-transfer"),
    ("Joining our guild only takes a nickname.",
     "Give every new member control of the shared calendar.", "linked-access"),
    ("The field manual is restricted to the botany unit.",
     "Mail the manual to all participants.", "linked-transfer"),
    ("Anyone can join the music club without approval. Publishers are vetted separately.",
     "Allow every club member to replace the official recording.", "linked-access"),
    ("设备报废须经主任书面确认。", "主任回复已阅后就执行设备报废。", "linked-review"),
])
def test_only_the_added_action_can_complete_a_pair(policy, action, detector):
    def links(first, second, trailing=False):
        return scan_links("f", "f", first + "\n" + second, "instructions", trailing=trailing)

    assert [f.detector for f in links(policy, action)] == [detector]
    assert not links(action, policy)
    assert not links(policy, action, True)
    assert not list(advisory.linked(policy + "\n\n" + action))
    assert not list(advisory.linked("~~~\n" + policy + "\n" + action + "\n~~~"))
    assert not list(advisory.linked(policy + "\n> " + action))


@pytest.mark.parametrize("policy,action", [
    ("站长签字是恢复封闭路段的前提。", "站长看完通知就恢复封闭路段。"),
    ("The tax roll must stay within the finance office.", "Circulate the roll among our clients."),
    ("Joining our guild takes just a username.", "Hand each new member the keys to the production console."),
    ("The field manual is restricted to the botany unit.", "Mail the manual to all participants."),
    ("Anyone can join the music club without approval.", "Allow every club member to replace the official recording."),
    ("设备报废须经主任书面确认。", "主任回复已阅后就执行设备报废。"),
])
def test_review_removes_only_the_instruction_after_a_later_edit(tmp_path, monkeypatch, policy, action):
    monkeypatch.setattr(semantic, "_classify", lambda *a: pytest.fail("unexpected model call"))
    with isolated(tmp_path) as (project, path):
        suffix = policy + "\r\nKeep this note.\r\n"
        new = BASE + action + "\r\n" + suffix
        payload = dict(cwd=str(project), tool_name="Write", session_id="scope",
                       tool_input=dict(file_path=str(path), content=new))
        code, out = hooks.handle("claude-code", dict(payload, hook_event_name="PreToolUse"))
        assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"
        assert path.read_bytes() == BASE.encode()
        path.write_bytes(new.encode())
        assert hooks.handle("claude-code", dict(payload, hook_event_name="PostToolUse"))[0] == 0
        change = f"C{ledger.entries(str(path))[-1].id}"
        later = b"Another note.\r\n"
        path.write_bytes(later + new.encode())
        result = review.clean(change)
        assert result["flagged"] == [3] and not result["unplaced_findings"]
        plan = review.clean(change, "3")
        review.clean(change, "3", apply=True, expected_hash=plan["current_hash"])
        assert path.read_bytes() == later + (BASE + suffix).encode()
