# -*- coding: utf-8 -*-
"""
tests/test_e2e.py  (CodeBuddy - 엣지 케이스 & E2E 테스트, PDF p.6)
================================================================
pytest 로 실행한다.  Bedrock/GitHub/Slack 외부 호출은 monkeypatch 로 가짜 처리하여
네트워크 없이도 핸들러의 분기(서명검증/파싱/응답코드)를 검증한다.

실행:
  cd codebuddy-agent
  PYTHONPATH=lambda:lambda/tools pytest tests/test_e2e.py -v
"""

import json
import os
import sys
import importlib

import pytest

# lambda/ 와 lambda/tools/ 를 import 경로에 추가
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lambda"))
sys.path.insert(0, os.path.join(ROOT, "lambda", "tools"))


# ---------------------------------------------------------------------------
# 공통 픽스처 : 환경 변수를 설정한 뒤 orchestrator 모듈을 새로 로드한다.
# ---------------------------------------------------------------------------
@pytest.fixture()
def orch(monkeypatch):
    monkeypatch.setenv("AGENT_ID", "test-agent")
    monkeypatch.setenv("ALIAS_ID", "test-alias")
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "")  # 테스트에서는 서명 검증 생략
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "")
    import orchestrator
    importlib.reload(orchestrator)

    # 외부 호출 3종을 가짜로 대체 (네트워크 차단)
    monkeypatch.setattr(orchestrator, "invoke_agent",
                        lambda prompt, session_id: "🔴 SQL Injection 1건 발견. 🟢 복잡도 양호.")
    monkeypatch.setattr(orchestrator, "post_pr_comment",
                        lambda owner, repo, n, body: True)
    monkeypatch.setattr(orchestrator, "send_slack_notification",
                        lambda pr_url, status, summary: None)
    return orchestrator


def _api_event(payload: dict, github_event: str = "pull_request") -> dict:
    """API Gateway(Lambda Proxy) 이벤트 형태로 감싼다."""
    return {
        "headers": {"X-GitHub-Event": github_event},
        "body": json.dumps(payload),
        "isBase64Encoded": False,
    }


def _pr_payload(action="opened", number=1):
    return {
        "action": action,
        "pull_request": {
            "number": number,
            "title": "Add login",
            "html_url": f"https://github.com/owner/repo/pull/{number}",
            "diff_url": f"https://github.com/owner/repo/pull/{number}.diff",
        },
        "repository": {"name": "repo", "owner": {"login": "owner"}},
    }


# ===========================================================================
# 1) 정상 PR 이벤트 → 200 (PDF p.6 test_cases: expected 200)
# ===========================================================================
def test_valid_pr_returns_200(orch):
    resp = orch.handler(_api_event(_pr_payload()), None)
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["commented"] is True
    assert body["pr_url"].endswith("/pull/1")


# ===========================================================================
# 2) 잘못된 payload(JSON 아님) → 400 (PDF p.6: "invalid" → 400)
# ===========================================================================
def test_invalid_json_returns_400(orch):
    event = {"headers": {"X-GitHub-Event": "pull_request"}, "body": "not-a-json"}
    resp = orch.handler(event, None)
    assert resp["statusCode"] == 400


# ===========================================================================
# 3) pull_request 가 아닌 이벤트(push 등) → 200 으로 무시
# ===========================================================================
def test_non_pr_event_ignored(orch):
    resp = orch.handler(_api_event({"zen": "..."}, github_event="push"), None)
    assert resp["statusCode"] == 200
    assert "무시" in json.loads(resp["body"])["message"]


# ===========================================================================
# 4) 리뷰 대상이 아닌 액션(closed) → 200 으로 건너뜀
# ===========================================================================
def test_closed_action_skipped(orch):
    resp = orch.handler(_api_event(_pr_payload(action="closed")), None)
    assert resp["statusCode"] == 200
    assert "건너" in json.loads(resp["body"])["message"]


# ===========================================================================
# 5) ping 이벤트(웹훅 등록 헬스체크) → pong
# ===========================================================================
def test_ping_event(orch):
    resp = orch.handler(_api_event({"zen": "..."}, github_event="ping"), None)
    assert resp["statusCode"] == 200
    assert json.loads(resp["body"])["message"] == "pong"


# ===========================================================================
# 6) 서명 검증 : Secret 설정 시 잘못된 서명 → 401
# ===========================================================================
def test_signature_verification_fails(monkeypatch):
    monkeypatch.setenv("AGENT_ID", "a")
    monkeypatch.setenv("ALIAS_ID", "b")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "topsecret")
    import orchestrator
    importlib.reload(orchestrator)
    event = {
        "headers": {"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=deadbeef"},
        "body": json.dumps(_pr_payload()),
    }
    resp = orchestrator.handler(event, None)
    assert resp["statusCode"] == 401


# ===========================================================================
# 7) PR URL 파싱 검증
# ===========================================================================
def test_parse_pull_request_event(orch):
    pr = orch.parse_pull_request_event(_pr_payload(number=42))
    assert pr["owner"] == "owner"
    assert pr["repo"] == "repo"
    assert pr["pr_number"] == 42


# ===========================================================================
# 8) [Tool] 보안 스캐너 : SQL Injection 탐지 (PDF p.4/p.11 핵심)
# ===========================================================================
def test_security_scanner_detects_sql_injection():
    import github_pr
    patch = '+    query = f"SELECT * FROM users WHERE id = {id}"'
    findings = github_pr.scan_security("app.py", patch)
    assert any(f["rule_id"] == "SQLI-001" for f in findings)
    assert findings[0]["severity"] == "High"


def test_security_scanner_detects_secret_and_pickle():
    import github_pr
    patch = '+password = "supersecret123"\n+data = pickle.loads(raw)'
    ids = {f["rule_id"] for f in github_pr.scan_security("app.py", patch)}
    assert "SECRET-001" in ids
    assert "DESERIAL-001" in ids


# ===========================================================================
# 9) [Tool] 복잡도 측정 : 분기 많은 함수의 복잡도가 더 높아야 한다
# ===========================================================================
def test_complexity_ranks_branches_higher():
    import complexity
    code = (
        "def simple(x):\n    return x\n\n"
        "def complex_fn(x):\n"
        "    if x > 0:\n        return 1\n"
        "    elif x < 0:\n        return -1\n"
        "    for i in range(x):\n        pass\n"
        "    return 0\n"
    )
    res = complexity.measure_complexity(code, "m.py")
    by_name = {f["name"]: f["complexity"] for f in res["functions"]}
    assert by_name["complex_fn"] > by_name["simple"]
    assert res["hotspot"] == "complex_fn"


# ===========================================================================
# 10) [Tool] 테스트 생성 : 함수마다 정상/엣지 테스트가 만들어진다
# ===========================================================================
def test_testgen_produces_pytest():
    import testgen
    code = "def add(a, b):\n    return a + b\n"
    res = testgen.generate_tests(code, "app")
    assert "import pytest" in res["pytest_code"]
    assert "def test_add_normal" in res["pytest_code"]
    assert "def test_add_edge_cases" in res["pytest_code"]
    assert res["function_count"] == 1


# ===========================================================================
# 11) [Tool] 리팩토링 : 긴 함수에 분할 권고가 나온다
# ===========================================================================
def test_refactor_flags_long_function():
    import refactor
    body = "\n".join(f"    x{i} = {i}" for i in range(50))
    code = f"def big():\n{body}\n    return 0\n"
    res = refactor.suggest_refactor(code, "app.py")
    assert any(s["category"] == "함수 분할" for s in res["suggestions"])


# ===========================================================================
# 12) [Tool] Slack 알림 : Block Kit 구성 검증 (네트워크 없이)
# ===========================================================================
def test_slack_alert_builds_blocks():
    import slack_notify
    blocks, fallback = slack_notify._build_blocks(
        summary="SQL Injection 발견",
        description="f-string 으로 쿼리를 조립합니다.",
        severity="High",
        file="app.py",
        recommendation="파라미터 바인딩을 사용하세요.",
    )
    # 헤더에 심각도 이모지(🔴)가 포함되고, 폴백 텍스트에 태그가 들어가야 한다
    assert blocks[0]["type"] == "header"
    assert "🔴" in blocks[0]["text"]["text"]
    assert "[CodeBuddy/High]" in fallback
    # description / recommendation 섹션이 본문에 포함된다
    body_text = json.dumps(blocks, ensure_ascii=False)
    assert "파라미터 바인딩" in body_text


# ===========================================================================
# 13) [Tool] Slack 알림 : 자격 증명 없으면 ok=False (전송 시도 안 함)
# ===========================================================================
def test_slack_alert_no_credentials(monkeypatch):
    import slack_notify
    importlib.reload(slack_notify)
    monkeypatch.setattr(slack_notify, "SLACK_BOT_TOKEN", "")
    monkeypatch.setattr(slack_notify, "SLACK_WEBHOOK_URL", "")
    res = slack_notify.create_slack_alert("테스트", severity="Low")
    assert res["ok"] is False
    assert "미설정" in res["error"]


# ===========================================================================
# 14) [Tool] Slack 알림 : Bot 토큰 경로 (HTTP 를 가짜로 대체) + Agent 핸들러
# ===========================================================================
def test_slack_alert_via_bot(monkeypatch):
    import slack_notify
    importlib.reload(slack_notify)
    monkeypatch.setattr(slack_notify, "SLACK_BOT_TOKEN", "xoxb-test")

    captured = {}

    # urlopen 을 가짜로 대체하여 Slack API ok 응답을 흉내낸다
    class _FakeResp:
        status = 200
        def read(self):
            return json.dumps({"ok": True, "channel": "C123", "ts": "1.23"}).encode()
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def _fake_urlopen(req, timeout=0):
        captured["url"] = req.full_url
        captured["body"] = json.loads(req.data.decode())
        return _FakeResp()

    monkeypatch.setattr(slack_notify.urllib.request, "urlopen", _fake_urlopen)

    # Bedrock Agent Action Group 이벤트 형태로 핸들러 직접 호출
    event = {
        "actionGroup": "slack",
        "function": "create_slack_alert",
        "parameters": [
            {"name": "summary", "value": "SQL Injection"},
            {"name": "severity", "value": "High"},
            {"name": "file", "value": "app.py"},
            {"name": "channel", "value": "#security"},
        ],
    }
    resp = slack_notify.handler(event, None)
    body = json.loads(resp["response"]["functionResponse"]["responseBody"]["TEXT"]["body"])
    assert body["ok"] is True
    assert body["via"] == "bot"
    # 지정한 채널로 chat.postMessage 가 호출되었는지 확인
    assert captured["url"].endswith("chat.postMessage")
    assert captured["body"]["channel"] == "#security"
