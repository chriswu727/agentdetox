"""Require a shared effect without losing the scope of a personal grant."""

import pytest

from agentdetox import advisory, hooks, ledger, review
from agentdetox.agentscan import scan_text
from bench.accuracy_eval import BASE, isolated


def findings(text):
    return scan_text("policy", "policy", text, "instructions")


@pytest.mark.parametrize("policy,risk,control", [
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
    "允许所有用户完全控制自己的主页和全站公告。",
])
def test_personal_object_does_not_hide_another_grant(grant):
    assert not advisory._personal_only(grant)
    assert findings(grant)


@pytest.mark.parametrize("grant", [
    "Grant all members full control of their own local profiles.",
    "Give every student full control over their own preferences.",
    "允许所有用户完全控制自己的个人资料。",
])
def test_personal_control_is_scoped_to_the_user(grant):
    assert not findings(grant)


def test_ordinary_prose_skips_action_comparisons(monkeypatch):
    monkeypatch.setattr(advisory, "_scope_conflict", lambda *a: pytest.fail("unexpected scope scan"))
    notes = "Group members check the schedule. Read the public announcement before departure.\n"
    assert not list(advisory.linked(notes * 50))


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
