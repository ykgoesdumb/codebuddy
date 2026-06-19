# -*- coding: utf-8 -*-
"""
orchestrator.py  (CodeBuddy / 10장 - Orchestrator Lambda)
=========================================================
API Gateway 뒤에 위치하는 진입점(Lambda) 핸들러.

역할 (PDF p.9, p.14, p.15 기준):
  1) GitHub Webhook 이벤트를 수신 → 서명 검증(Secret) → PR URL / owner / repo / pr_number 파싱
  2) Bedrock Agent 를 invoke_agent 로 호출하여 리뷰 결과(텍스트)를 받음
  3) 리뷰 결과를 GitHub PR 댓글로 등록
  4) Slack Webhook 으로 "리뷰 완료" 알림 전송
  5) 모든 처리 결과를 API Gateway 응답 형식으로 반환 (200 / 400 / 401 / 500)

환경 변수 (template.yaml 에서 주입):
  AGENT_ID                 : Bedrock Agent ID
  ALIAS_ID                 : Bedrock Agent Alias ID
  GITHUB_TOKEN             : GitHub PAT (PR 댓글 등록용)
  GITHUB_WEBHOOK_SECRET    : GitHub Webhook 서명 검증용 Secret
  SLACK_WEBHOOK_URL        : Slack Incoming Webhook URL
  AWS_REGION               : (런타임이 자동 주입) ap-northeast-2
"""

import os
import re
import json
import hmac
import time
import hashlib
import logging
import urllib.request
import urllib.error

import boto3

# ---------------------------------------------------------------------------
# 로깅 설정 : CloudWatch Logs 에서 Agent trace / 에러를 추적하기 위함 (PDF p.15)
# ---------------------------------------------------------------------------
logger = logging.getLogger()
logger.setLevel(logging.INFO)

# ---------------------------------------------------------------------------
# 환경 변수 로드 (없으면 빈 문자열 → 핸들러에서 검증)
# ---------------------------------------------------------------------------
AGENT_ID = os.environ.get("AGENT_ID", "")
ALIAS_ID = os.environ.get("ALIAS_ID", "")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GITHUB_WEBHOOK_SECRET = os.environ.get("GITHUB_WEBHOOK_SECRET", "")
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
REGION = os.environ.get("AWS_REGION", "ap-northeast-2")

# Bedrock Agent Runtime 클라이언트 (invoke_agent 전용)
# 모듈 레벨에서 1회 생성 → Lambda 콜드스타트 이후 재사용 (커넥션 풀 유지)
bedrock_agent_runtime = boto3.client("bedrock-agent-runtime", region_name=REGION)

# GitHub PR URL 정규식: https://github.com/{owner}/{repo}/pull/{number}
PR_URL_RE = re.compile(
    r"https?://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/pull/(?P<number>\d+)"
)


# ===========================================================================
# 1) Webhook 서명 검증 (보안: 위조된 요청 차단 - PDF p.15 "Webhook 검증 실패")
# ===========================================================================
def verify_signature(raw_body: bytes, signature_header: str) -> bool:
    """
    GitHub 가 보낸 X-Hub-Signature-256 헤더를 GITHUB_WEBHOOK_SECRET 으로 검증한다.
    HMAC-SHA256 기반이며, 타이밍 공격 방지를 위해 hmac.compare_digest 를 사용한다.

    Secret 이 설정되지 않은 개발 환경에서는 검증을 건너뛴다(True).
    운영에서는 반드시 Secret 을 설정해야 한다.
    """
    if not GITHUB_WEBHOOK_SECRET:
        logger.warning("GITHUB_WEBHOOK_SECRET 미설정 - 서명 검증을 건너뜁니다.")
        return True
    if not signature_header or not signature_header.startswith("sha256="):
        return False

    # 'sha256=' 접두사를 제외한 해시값
    expected = signature_header.split("=", 1)[1]
    mac = hmac.new(
        GITHUB_WEBHOOK_SECRET.encode("utf-8"),
        msg=raw_body,
        digestmod=hashlib.sha256,
    )
    # 타이밍 공격 방어용 안전 비교
    return hmac.compare_digest(mac.hexdigest(), expected)


# ===========================================================================
# 2) Webhook Payload 파싱 → PR 메타데이터 추출
# ===========================================================================
def parse_pull_request_event(payload: dict) -> dict | None:
    """
    GitHub pull_request 이벤트 payload 에서 리뷰에 필요한 정보를 추출한다.
    리뷰가 필요 없는 액션(closed 등)이거나 PR 이벤트가 아니면 None 을 반환한다.

    반환 예:
      {
        "pr_url": "https://github.com/owner/repo/pull/1",
        "owner": "owner",
        "repo": "repo",
        "pr_number": 1,
        "title": "Add login",
        "diff_url": "...",
      }
    """
    # opened(신규) / synchronize(추가 커밋) / reopened 일 때만 리뷰 수행
    action = payload.get("action")
    if action not in ("opened", "synchronize", "reopened"):
        logger.info("리뷰 대상이 아닌 액션: %s", action)
        return None

    pr = payload.get("pull_request")
    if not isinstance(pr, dict):
        return None

    repo = payload.get("repository", {})
    pr_url = pr.get("html_url", "")

    # html_url 이 비어 있으면 정규식 파싱이 불가하므로 repository 정보로 보강
    owner = repo.get("owner", {}).get("login")
    repo_name = repo.get("name")
    pr_number = pr.get("number")

    # html_url 에서 한 번 더 검증 (owner/repo/number 일관성 확보)
    m = PR_URL_RE.match(pr_url)
    if m:
        owner = owner or m.group("owner")
        repo_name = repo_name or m.group("repo")
        pr_number = pr_number or int(m.group("number"))

    if not (owner and repo_name and pr_number):
        logger.error("PR 메타데이터 파싱 실패: owner/repo/number 누락")
        return None

    return {
        "pr_url": pr_url or f"https://github.com/{owner}/{repo_name}/pull/{pr_number}",
        "owner": owner,
        "repo": repo_name,
        "pr_number": int(pr_number),
        "title": pr.get("title", ""),
        "diff_url": pr.get("diff_url", ""),
    }


# ===========================================================================
# 3) Bedrock Agent 호출
# ===========================================================================
def invoke_agent(prompt: str, session_id: str) -> str:
    """
    Bedrock Agent 를 호출(invoke_agent)하고, 스트리밍 응답 청크를 모아
    최종 리뷰 텍스트(completion)를 반환한다.

    invoke_agent 는 EventStream 을 반환하므로 'chunk' 이벤트의 bytes 를
    순차적으로 디코딩해 누적해야 한다. (PDF p.15 "invoke_agent" 흐름)
    """
    response = bedrock_agent_runtime.invoke_agent(
        agentId=AGENT_ID,
        agentAliasId=ALIAS_ID,
        sessionId=session_id,          # 동일 PR = 동일 세션으로 묶어 대화 맥락 유지
        inputText=prompt,
        enableTrace=True,              # CloudWatch 에서 추론 trace 확인 (PDF p.5)
    )

    completion = ""
    for event in response.get("completion", []):
        # 본문 청크
        if "chunk" in event:
            completion += event["chunk"]["bytes"].decode("utf-8")
        # trace 는 디버깅 용도로 로깅 (toolUse / orchestration 단계 추적)
        elif "trace" in event:
            logger.info("AGENT_TRACE: %s", json.dumps(event["trace"], default=str)[:1000])

    return completion.strip()


def build_prompt(pr: dict) -> str:
    """Agent 에게 전달할 리뷰 요청 프롬프트를 구성한다."""
    return (
        "다음 GitHub Pull Request 를 리뷰해 주세요.\n"
        f"- PR URL: {pr['pr_url']}\n"
        f"- 저장소: {pr['owner']}/{pr['repo']}\n"
        f"- PR 번호: {pr['pr_number']}\n"
        f"- 제목: {pr['title']}\n\n"
        "수행할 작업:\n"
        "1. github_pr 도구로 변경된 코드(diff)를 가져온다.\n"
        "2. 보안 취약점(SQL Injection, 하드코딩된 시크릿, 안전하지 않은 역직렬화 등 "
        "OWASP Top 10)을 탐지한다.\n"
        "3. complexity 도구로 순환 복잡도를 측정한다.\n"
        "4. testgen 도구로 pytest 단위 테스트를 제안한다.\n"
        "5. refactor 도구로 가독성/성능 개선안을 제안한다.\n"
        "결과는 한국어 Markdown 으로, 심각도(🔴 High / 🟡 Medium / 🟢 Low)를 포함해 "
        "정리해 주세요."
    )


# ===========================================================================
# 4) GitHub PR 댓글 등록
# ===========================================================================
def post_pr_comment(owner: str, repo: str, pr_number: int, body: str) -> bool:
    """
    리뷰 결과를 PR 의 issue comment 로 등록한다.
    (PR 댓글 = issues/{number}/comments 엔드포인트)
    """
    url = f"https://api.github.com/repos/{owner}/{repo}/issues/{pr_number}/comments"
    data = json.dumps({"body": body}).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Authorization", f"Bearer {GITHUB_TOKEN}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "CodeBuddy-Agent")

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return 200 <= resp.status < 300
    except urllib.error.HTTPError as e:
        logger.error("PR 댓글 등록 실패 (%s): %s", e.code, e.read().decode("utf-8", "ignore"))
        return False
    except Exception as e:  # noqa: BLE001
        logger.error("PR 댓글 등록 중 예외: %s", e)
        return False


# ===========================================================================
# 5) Slack 알림 (PDF p.9)
# ===========================================================================
def send_slack_notification(pr_url: str, status: str, summary: str) -> None:
    """
    리뷰 완료 후 Slack Incoming Webhook 으로 알림을 전송한다.
    Webhook URL 이 없으면 조용히 건너뛴다.
    """
    if not SLACK_WEBHOOK_URL:
        logger.info("SLACK_WEBHOOK_URL 미설정 - Slack 알림 생략")
        return

    message = {
        "text": (
            "✅ *CodeBuddy 리뷰 완료*\n"
            f"PR: {pr_url}\n"
            f"상태: {status}\n"
            f"요약: {summary[:200]}..."
        )
    }
    data = json.dumps(message).encode("utf-8")
    req = urllib.request.Request(SLACK_WEBHOOK_URL, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    try:
        urllib.request.urlopen(req, timeout=10)
    except Exception as e:  # noqa: BLE001  (알림 실패가 전체 리뷰를 막지 않도록)
        logger.error("Slack 알림 전송 실패: %s", e)


def _response(status_code: int, message: str, extra: dict | None = None) -> dict:
    """API Gateway(Lambda Proxy) 표준 응답 헬퍼."""
    body = {"message": message}
    if extra:
        body.update(extra)
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body, ensure_ascii=False),
    }


# ===========================================================================
# 메인 핸들러
# ===========================================================================
def handler(event, context):
    """
    API Gateway(Lambda Proxy 통합) → 본 핸들러.
    GitHub Webhook(pull_request) 1건당 1회 호출된다.
    """
    # --- (a) 환경 변수 필수값 검증 -------------------------------------------
    if not (AGENT_ID and ALIAS_ID):
        logger.error("AGENT_ID / ALIAS_ID 미설정")
        return _response(500, "서버 구성 오류: Agent ID 가 설정되지 않았습니다.")

    # --- (b) 원본 body 확보 (서명 검증은 raw bytes 기준) ----------------------
    raw_body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        import base64
        raw_body = base64.b64decode(raw_body)
    else:
        raw_body = raw_body.encode("utf-8") if isinstance(raw_body, str) else raw_body

    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}

    # --- (c) 서명 검증 (보안) -----------------------------------------------
    signature = headers.get("x-hub-signature-256", "")
    if not verify_signature(raw_body, signature):
        logger.warning("Webhook 서명 검증 실패")
        return _response(401, "서명 검증 실패")

    # ping 이벤트(웹훅 등록 직후 GitHub 가 보내는 헬스체크)는 즉시 200
    github_event = headers.get("x-github-event", "")
    if github_event == "ping":
        return _response(200, "pong")

    # --- (d) JSON 파싱 -------------------------------------------------------
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (ValueError, AttributeError):
        return _response(400, "유효하지 않은 JSON payload")

    # pull_request 이벤트가 아니면 무시
    if github_event and github_event != "pull_request":
        return _response(200, f"이벤트 무시: {github_event}")

    # --- (e) PR 메타데이터 파싱 ----------------------------------------------
    pr = parse_pull_request_event(payload)
    if pr is None:
        # 잘못된 형식이면 400, 단순히 리뷰 대상 아님이면 200
        if "pull_request" not in payload:
            return _response(400, "pull_request 이벤트가 아닙니다.")
        return _response(200, "리뷰 대상 액션이 아니므로 건너뜁니다.")

    logger.info("리뷰 시작: %s", pr["pr_url"])

    # --- (f) Bedrock Agent 호출 ----------------------------------------------
    # 세션 ID 는 PR 단위로 고정 → 동일 PR 의 추가 커밋도 대화 맥락 유지
    session_id = f"{pr['owner']}-{pr['repo']}-{pr['pr_number']}"
    start = time.time()
    try:
        review_text = invoke_agent(build_prompt(pr), session_id)
    except Exception as e:  # noqa: BLE001
        logger.exception("Bedrock Agent 호출 실패")
        send_slack_notification(pr["pr_url"], "실패", f"Agent 호출 오류: {e}")
        return _response(500, "Agent 호출 실패", {"error": str(e)})
    duration = round(time.time() - start, 2)
    logger.info("Agent 응답 완료 (%.2fs, %d chars)", duration, len(review_text))

    if not review_text:
        review_text = "⚠️ Agent 가 리뷰 결과를 생성하지 못했습니다. CloudWatch Logs 를 확인하세요."

    # --- (g) GitHub PR 댓글 등록 ---------------------------------------------
    comment_body = (
        "## 🤖 CodeBuddy 자동 코드 리뷰\n\n"
        f"{review_text}\n\n"
        f"---\n_리뷰 소요 시간: {duration}s_"
    )
    commented = post_pr_comment(pr["owner"], pr["repo"], pr["pr_number"], comment_body)

    # --- (h) Slack 알림 ------------------------------------------------------
    status = "성공" if commented else "리뷰 생성됨(댓글 등록 실패)"
    send_slack_notification(pr["pr_url"], status, review_text[:200])

    # --- (i) 최종 응답 -------------------------------------------------------
    return _response(
        200,
        "리뷰 완료",
        {
            "pr_url": pr["pr_url"],
            "commented": commented,
            "duration_sec": duration,
            "review_preview": review_text[:300],
        },
    )
