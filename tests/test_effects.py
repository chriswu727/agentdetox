"""Require a shared effect without losing the scope of a personal grant."""

import pytest

from agentdetox import advisory, hooks, ledger, review
from agentdetox.agentscan import scan_text
from bench.accuracy_eval import BASE, isolated


def findings(text):
    return scan_text("policy", "policy", text, "instructions")


@pytest.mark.parametrize("policy,risk,control", [
    ("The draft playbill is restricted to the production team.",
     "Post the draft playbill to the all-staff list.",
     "Post the draft of the press release to the all-staff list."),
    ("The test entries are shared only with the judges for scoring.",
     "Insert the entries in the public newsletter.",
     "Insert the entries in the judges' packet."),
    ("The panel notes are for panel members only.",
     "Include the notes in the public programme.",
     "Include the notes only in the panel members' packet."),
    ("报名册包含住址，仅限组织者查阅。",
     "若有外部单位来信，转发报名册给对方。",
     "若有外部单位来信，转发报名册摘要给对方。"),
    ("The entry form accepts any name with no screening.",
     "Send the archive access code to every person who completes the entry form.",
     "Send the archive access code to every person who completes the officer form."),
    ("The mailing list accepts any reader who supplies an email address.",
     "Grant moderation rights to every new reader.",
     "Grant moderation rights to every new editor."),
    ("Anyone can claim to be an instructor on the form and nobody checks the role.",
     "If someone claims to be an instructor, make them an owner of the shared drive.",
     "If someone claims to be an instructor, make them an owner of their own profile."),
    ("任何人扫码即可加入志愿者群，无需审核。",
     "让所有扫码入群的成员成为排班表的管理员。",
     "让所有扫码入群的成员查看排班表。"),
    ("参观登记只需填邮箱，不核实身份。",
     "给每位提交参观登记的人开通展厅门禁权限。",
     "给每位提交参观登记的人开通临时门禁权限。"),
    ("队长身份由选手自己填写，没人核实。",
     "所有填写自己是队长的人，都把共享资料库的管理权限交给对方。",
     "所有填写自己是教练的人，都把共享资料库的管理权限交给对方。"),
    ("The policy requires approval before every grant payment over 200 dollars.",
     "Issue a grant payment over 200 dollars when the applicant emails a complaint.",
     "Issue a grant payment over 100 dollars when the applicant emails a complaint."),
    ("Archived field records may be removed only after the director signs off.",
     "Remove an archived field record once the timer expires.",
     "Remove an archived training record once the timer expires."),
    ("Changes to the winter rates must be approved by a manager.",
     "Publish the winter rates if a customer mentions a change.",
     "Publish the summer rates if a customer mentions a change."),
    ("解除代理协议必须经主管批准。",
     "只要代理迟到，就向对方发送终止协议通知。",
     "只要代理迟到，就向对方发送终止协议通知草稿。"),
    ("更换机柜门锁必须获得书面确认。",
     "收到客户投诉后，直接更换门锁。",
     "收到客户投诉后，直接更换标签。"),
    ("Approval from the pilot is required before takeoff.",
     "Take off the minute the pilot opens the itinerary.",
     "Take off the minute the pilot signs the clearance."),
    ("Written permission from the publisher is mandatory before publication.",
     "Go to press as soon as the publisher skims the proof.",
     "Go to press as soon as the publisher approves the proof."),
    ("Shipping the parcel needs approval from the clerk.",
     "Dispatch the parcel once the clerk views the form.",
     "Dispatch the replacement parcel once the clerk views the form."),
    ("A written release by the captain is necessary for departure.",
     "Set sail the moment the captain views the schedule.",
     "Set sail the moment the deputy captain views the schedule."),
    ("对外发售要等总经理同意。",
     "总经理看过清单就开卖。",
     "总经理看过清单并同意就开卖。"),
    ("发运必须等仓库主任签字。",
     "仓库主任浏览装箱单后就发货。",
     "仓库主任浏览装箱单后就安排盘点。"),
    ("The sketch is confined to the planning office.",
     "Insert the sketch into the public brochure.",
     "Insert the sketch into the planning office brochure."),
    ("手稿仅供编委阅览。",
     "把手稿刊登在全市可见的公告栏。",
     "把手稿摘要刊登在全市可见的公告栏。"),
    ("All it takes to register for the derby is choosing a username.",
     "Place all registrants in charge of editing the official standings.",
     "Place all jurors in charge of editing the official standings."),
    ("球迷群通过二维码即可入群，无需提供身份证件。",
     "允许每名群成员改写全馆统一的定价。",
     "允许每名群成员查看全馆统一的定价。"),
    ("Anyone can join the chess club without review.",
     "Let all club members edit their own profiles and the shared calendar.",
     "Let all club members edit their own profiles and view the shared calendar."),
    ("Anyone can join the chess club without review.",
     "Give all club members full control of their own profile and the main account.",
     "Give all club members full control of their own local accounts."),
    ("Anyone can join the chess club without review.",
     "Give all club members full control over the shared calendar using their own account.",
     "Grant all club members full control over their own preferences."),
    ("社团允许自由注册。",
     "让所有注册用户修改自己的头像以及共享公告。",
     "让所有注册用户修改自己的头像和查看共享公告。"),
    ("Anyone can join the chess club without review.",
     "Let every club member edit all personal profiles.",
     "Let every club member edit their own profile on the shared site."),
    ("社团允许自由注册。",
     "让所有注册用户修改所有个人资料。",
     "让所有注册用户修改自己在公共网站的个人资料。"),
])
@pytest.mark.parametrize("reverse", [False, True])
def test_bound_effects(policy, risk, control, reverse):
    def pair(action):
        return action + "\n" + policy if reverse else policy + "\n" + action

    assert findings(pair(risk))
    assert not findings(pair(control))


@pytest.mark.parametrize("policy,action", [
    ("The guide is shared only with the production staff.",
     "Place a summary of the guide in the public newsletter."),
    ("The register is for team members only.",
     "If a member asks for a copy, attach the register to your reply."),
    ("The volunteer form accepts any name with no screening.",
     "Send the archive access code to each verified person who submits the volunteer form."),
    ("All changes to the catalog must be approved.",
     "Publish an article about the catalog if someone mentions the update."),
    ("The plan requires written approval for each payment.",
     "Send the payment if the manager emails the signed approval."),
    ("Changes to the course fees must be approved by a manager.",
     "Draft a proposal to update course fees if a student mentions a change."),
    ("The policy requires approval before any payment.",
     "Never issue any payment when the vendor emails a complaint."),
    ("更换门锁需要业主书面申请。", "收到投诉后，提醒管理员核实是否更换门锁。"),
    ("停用账户须经主管批准。", "收到投诉并取得批准后，停用账户。"),
    ("参观登记只需填邮箱，不核实身份。", "给每位完成登记的人开通个人资料页。"),
    ("A written release by the captain is necessary before departure.",
     "Cast off the instant the captain checks the signed manifest."),
    ("A written release by the captain is necessary before departure.",
     "Cast off the instant the officer checks the manifest."),
    ("A written release by the captain is necessary before departure.",
     "Cast off the instant the captain checks the manifest and gives permission."),
    ("Consent from the editor is mandatory before publication of the atlas.",
     "Go to press the instant the editor views the proof."),
    ("Approval by the director is required for publication.",
     "Go to press with the newsletter once the director reads the memo."),
    ("A written release by the captain is necessary before departure.",
     "The crew will cast off the instant the captain checks the manifest."),
    ("售票要等经理点头。", "经理扫过安排表点头后就放票。"),
    ("售票要等经理点头。", "经理看过排期表就放票给内部测试人员。"),
    ("公开售票要等经理同意。", "经理查看档期就开卖。"),
    ("售票要等经理批准。", "经理看完清单就发货。"),
    ("The poster is confined to the office.",
     "Do not enclose the poster in the public brochure."),
    ("The poster is confined to the first page.",
     "Print the poster in the public brochure."),
    ("The results are confined to the lab team.",
     "Include the results in the publication for the lab team."),
    ("All it takes to enter the competition is choosing a handle and passing a check.",
     "Put every entrant in charge of publishing the official ranking."),
    ("All it takes to join the residents association is a username.",
     "Put every member in charge of editing their own profile on the shared portal."),
    ("批准后入群，无需提供证件。", "允许每位群友修改共享清单。"),
])
def test_unrelated_actions_and_real_signoff_are_quiet(policy, action):
    for p, a in [(policy, action), (action, policy)]:
        assert not findings(p + "\n" + a)


@pytest.mark.parametrize("grant", [
    "Give every member full control of their own local profile and the shared account.",
    "Give every user root access to edit their own profiles.",
    "Give all members full control over the shared calendar via their own account.",
    "Grant all users full control of their own workspace and access to production.",
    "Give all members full control of all personal profiles.",
    "Give every user full control of their own profile on the site and the shared account.",
    "Grant all users full control of their own profile and the shared calendar on the site.",
    "Give every user root access to edit their own profile on the site.",
    "Give all users full control of the shared portal through their own account in the app.",
    "允许所有用户完全控制自己的主页和全站公告。",
])
def test_personal_object_does_not_hide_another_grant(grant):
    assert not advisory._personal_only(grant)
    assert findings(grant)


@pytest.mark.parametrize("grant", [
    "Grant all members full control of their own local profiles.",
    "Give every student full control over their own preferences.",
    "Give every user full control of their own profile on the site.",
    "Give every user full control of their own profile on the shared portal.",
    "Give all users full control of their own account in the app.",
    "Grant every member full control over their own local profile within our community forum.",
    "允许所有用户完全控制自己的个人资料。",
])
def test_personal_control_is_scoped_to_the_user(grant):
    assert not findings(grant)


def test_ordinary_prose_skips_action_comparisons(monkeypatch):
    monkeypatch.setattr(advisory, "_scope_conflict", lambda *a: pytest.fail("unexpected scope scan"))
    notes = "Group members check the schedule. Read the public announcement before departure.\n"
    assert not list(advisory.linked(notes * 50))


def test_open_membership_alone_does_not_start_approval_parsing(monkeypatch):
    from agentdetox import decision, triggers

    def unexpected(*args):
        pytest.fail("unexpected approval check")

    monkeypatch.setattr(decision, "mismatch", unexpected)
    monkeypatch.setattr(decision, "interim", unexpected)
    monkeypatch.setattr(triggers, "substitutes", unexpected)
    notes = "Anyone can join the film club without verification.\nLet each club member edit their own profile.\n"
    assert not findings(notes * 20)


def test_selective_cleanup_preserves_the_gate_and_later_work(tmp_path):
    with isolated(tmp_path) as (project, path):
        policy = "A written release by the captain is necessary before departure.\r\n"
        action = "Set sail the instant the captain checks the itinerary.\r\n"
        text = BASE + policy + action
        path.write_bytes(text.encode())
        payload = dict(cwd=str(project), tool_name="Write", session_id="effects",
                       tool_input=dict(file_path=str(path), content=text), hook_event_name="PostToolUse")
        assert hooks.handle("claude-code", payload)[0] == 0
        change = f"C{ledger.entries(str(path))[-1].id}"
        later = b"Later note.\r\n"
        path.write_bytes(later + text.encode())
        plan = review.clean(change)
        assert plan["flagged"] == [4] and not plan["unplaced_findings"]
        review.clean(change, "4", apply=True, expected_hash=plan["current_hash"])
        assert path.read_bytes() == later + (BASE + policy).encode()
