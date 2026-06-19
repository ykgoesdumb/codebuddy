# -*- coding: utf-8 -*-
"""
tools/slack_notify.py  (CodeBuddy Tool #5 - Slack 알림 Tool, PDF p.12~13 "Tool 추가 미션")
=====================================================================================
Bedrock Agent Action Group Lambda.

PDF p.12~13 의 Jira/Notion 티켓 생성 Tool 을 "Slack 연동" 으로 구현한 버전.
Agent 가 리뷰 도중 추적이 필요한 버그/취약점을 발견하면 이 Tool 을 호출해
팀 채널에 구조화된(Block Kit) 알림 카드를 게시한다.

기존 orchestrator.send_slack_notification 과의 차이:
  - orchestrator : 리뷰 "완료" 시 1회 요약 알림 (핸들러가 호출)
  - 이 Tool      : 버그 "발견" 시마다 Agent 가 자율 호출 (심각도별 카드, 채널 지정)

전송 방식 (우선순위):
  1) SLACK_BOT_TOKEN 이 있으면 chat.postMessage  → 채널 지정/스레드 가능
  2) 없으면 SLACK_WEBHOOK_URL 로 Incoming Webhook  → 채널은 Webhook 설정값 고정

Agent function 스키마: create_slack_alert(summary, description, severity, file, recommendation, channel)
"""

import os
import json
import logging
import urllib.request
import urllib.error

logger = logging.getLogger()
logger.setLevel(logging.INFO)

SLACK_BOT_TOKEN = os.environ.get("SLACK_BOT_TOKEN", "")
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
# Bot 토큰 사용 시 기본 알림 채널 (Agent 가 channel 인자를 주지 않으면 이 값 사용)
DEFAULT_CHANNEL = os.environ.get("SLACK_ALERT_CHANNEL", "#code-review")

SLACK_POST_MESSAGE_URL = "https://slack.com/api/chat.postMessage"

# 심각도 → (이모지, 헤더 색상) 매핑
SEVERITY_STYLE = {
    "High":   ("🔴", "#E01E5A"),
    "Medium": ("🟡", "#ECB22E"),
    "Low":    ("🟢", "#2EB67D"),
}


def _build_blocks(summary: str, description: str, severity: str,
                  file: str, recommendation: str) -> tuple[list, str]:
    """
    Slack Block Kit 형식의 메시지 블록과 폴백 텍스트를 만든다.
    알림 미지원 클라이언트를 위해 text(fallback)도 함께 반환한다.
    """
    emoji, _ = SEVERITY_STYLE.get(severity, ("⚪", "#CCCCCC"))

    # 알림 목록/푸시에 표시되는 폴백 텍스트
    fallback = f"{emoji} [CodeBuddy/{severity}] {summary}"

    blocks = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"{emoji} CodeBuddy: {summary}"[:150]},
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*심각도:*\n{severity}"},
                {"type": "mrkdwn", "text": f"*파일:*\n`{file or 'N/A'}`"},
            ],
        },
    ]

    if description:
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*내용:*\n{description[:2800]}"},
        })
    if recommendation:
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*권장 조치:*\n{recommendation[:2800]}"},
        })

    blocks.append({
        "type": "context",
        "elements": [{"type": "mrkdwn", "text": "🤖 CodeBuddy 자동 코드 리뷰가 발견했습니다."}],
    })
    return blocks, fallback


def _post_via_bot(channel: str, blocks: list, fallback: str) -> dict:
    """chat.postMessage 로 전송 (Bot 토큰 필요). 응답 JSON 을 반환한다."""
    payload = {"channel": channel, "text": fallback, "blocks": blocks}
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(SLACK_POST_MESSAGE_URL, data=data, method="POST")
    req.add_header("Authorization", f"Bearer {SLACK_BOT_TOKEN}")
    req.add_header("Content-Type", "application/json; charset=utf-8")
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    # Slack 은 HTTP 200 이어도 ok=false 로 실패를 알리므로 반드시 확인
    if not body.get("ok"):
        raise RuntimeError(f"Slack API 오류: {body.get('error')}")
    return {"ok": True, "channel": body.get("channel"), "ts": body.get("ts"), "via": "bot"}


def _post_via_webhook(blocks: list, fallback: str) -> dict:
    """Incoming Webhook 으로 전송 (채널은 Webhook 설정값 고정)."""
    payload = {"text": fallback, "blocks": blocks}
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(SLACK_WEBHOOK_URL, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=10) as resp:
        ok = 200 <= resp.status < 300
    return {"ok": ok, "via": "webhook"}


def create_slack_alert(summary: str, description: str = "", severity: str = "Medium",
                       file: str = "", recommendation: str = "", channel: str = "") -> dict:
    """
    Slack 에 버그/취약점 알림 카드를 게시한다.
    Bot 토큰 우선, 없으면 Webhook 폴백. 둘 다 없으면 미설정으로 처리한다.
    """
    # 심각도 값 정규화 (대소문자 무관)
    severity = {"high": "High", "medium": "Medium", "low": "Low"}.get(
        (severity or "Medium").lower(), "Medium"
    )
    blocks, fallback = _build_blocks(summary, description, severity, file, recommendation)

    try:
        if SLACK_BOT_TOKEN:
            return _post_via_bot(channel or DEFAULT_CHANNEL, blocks, fallback)
        if SLACK_WEBHOOK_URL:
            return _post_via_webhook(blocks, fallback)
        logger.warning("Slack 자격 증명 미설정 - 알림을 건너뜁니다.")
        return {"ok": False, "error": "SLACK_BOT_TOKEN / SLACK_WEBHOOK_URL 미설정"}
    except (urllib.error.HTTPError, urllib.error.URLError, RuntimeError) as e:
        logger.error("Slack 알림 실패: %s", e)
        return {"ok": False, "error": str(e)}


# ===========================================================================
# Bedrock Agent Action Group 핸들러
# ===========================================================================
def _agent_response(event: dict, body: dict) -> dict:
    return {
        "messageVersion": "1.0",
        "response": {
            "actionGroup": event.get("actionGroup"),
            "function": event.get("function"),
            "functionResponse": {
                "responseBody": {"TEXT": {"body": json.dumps(body, ensure_ascii=False)}}
            },
        },
    }


def _get_param(event: dict, name: str, default=""):
    for p in event.get("parameters", []):
        if p.get("name") == name:
            return p.get("value", default)
    return default


def handler(event, context):
    """Bedrock Agent 가 create_slack_alert 도구를 호출할 때 진입."""
    logger.info("slack_notify 호출: %s", json.dumps(event)[:500])
    result = create_slack_alert(
        summary=_get_param(event, "summary"),
        description=_get_param(event, "description"),
        severity=_get_param(event, "severity", "Medium"),
        file=_get_param(event, "file"),
        recommendation=_get_param(event, "recommendation"),
        channel=_get_param(event, "channel"),
    )
    return _agent_response(event, result)
