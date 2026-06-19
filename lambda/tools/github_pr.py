# -*- coding: utf-8 -*-
"""
tools/github_pr.py  (CodeBuddy Tool #1 - GitHub PR Fetcher + 보안 스캐너)
=======================================================================
Bedrock Agent Action Group 으로 등록되는 Lambda.

역할:
  - GitHub API 를 통해 특정 PR 의 변경된 파일 목록과 diff(patch) 를 가져온다.
  - 가져온 코드에서 정적 패턴 기반 보안 취약점(SQL Injection, 하드코딩 시크릿,
    안전하지 않은 역직렬화 등 OWASP Top 10 - PDF p.11)을 1차 탐지한다.
  - Bedrock Agent 가 호출할 수 있도록 action group 응답 포맷으로 결과를 반환한다.

Agent function 스키마(operationId): get_pr_changes(owner, repo, pr_number)
"""

import os
import re
import json
import logging
import urllib.request
import urllib.error

logger = logging.getLogger()
logger.setLevel(logging.INFO)

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GITHUB_API = "https://api.github.com"

# 파일당 diff 가 너무 크면 토큰 한도를 넘으므로 잘라낸다.
MAX_PATCH_CHARS = 6000


# ---------------------------------------------------------------------------
# 보안 취약점 탐지 규칙 (정규식 기반 1차 필터 - 최종 판단은 Agent 의 LLM 추론)
# ---------------------------------------------------------------------------
SECURITY_RULES = [
    {
        "id": "SQLI-001",
        "severity": "High",
        "name": "SQL Injection (f-string 보간 쿼리)",
        # f"SELECT ... {var} ..." 처럼 SQL 키워드가 들어간 f-string 에 {} 보간이 있는 경우.
        # PDF p.4/p.11 의 핵심 사례: query = f"SELECT * FROM users WHERE id = {id}"
        "pattern": re.compile(
            r"""f["'][^"']*\b(SELECT|INSERT|UPDATE|DELETE|DROP)\b[^"']*\{[^"']*\}""",
            re.IGNORECASE,
        ),
        "hint": "파라미터 바인딩(예: cursor.execute(sql, (id,)))을 사용하세요.",
    },
    {
        "id": "SQLI-003",
        "severity": "High",
        "name": "SQL Injection (execute 에 % / .format 조립)",
        # cursor.execute("... %s" % var) 또는 .format() 으로 조립한 쿼리 실행
        "pattern": re.compile(
            r"""(execute|executemany)\s*\(\s*["'].*?(SELECT|INSERT|UPDATE|DELETE).*?["']\s*(%|\.format)""",
            re.IGNORECASE,
        ),
        "hint": "% / .format 대신 execute(sql, params) 의 파라미터 인자를 사용하세요.",
    },
    {
        "id": "SQLI-002",
        "severity": "High",
        "name": "SQL 문자열 직접 연결",
        "pattern": re.compile(
            r"""["'](SELECT|INSERT|UPDATE|DELETE)\b.+?["']\s*\+""",
            re.IGNORECASE,
        ),
        "hint": "문자열 '+' 연결 대신 플레이스홀더(%s, ?)를 사용하세요.",
    },
    {
        "id": "SECRET-001",
        "severity": "High",
        "name": "하드코딩된 시크릿/토큰",
        "pattern": re.compile(
            r"""(api[_-]?key|secret|password|passwd|token|aws_secret_access_key)\s*=\s*["'][^"']{8,}["']""",
            re.IGNORECASE,
        ),
        "hint": "환경 변수 또는 AWS Secrets Manager 를 사용하세요. (PDF p.11)",
    },
    {
        "id": "DESERIAL-001",
        "severity": "High",
        "name": "안전하지 않은 역직렬화",
        "pattern": re.compile(r"""\b(pickle\.loads?|yaml\.load)\s*\(""", re.IGNORECASE),
        "hint": "pickle 대신 json 을, yaml 은 safe_load 를 사용하세요. (PDF p.11)",
    },
    {
        "id": "INJECT-001",
        "severity": "High",
        "name": "OS 명령/코드 인젝션",
        "pattern": re.compile(
            r"""\b(os\.system|subprocess\.\w+\([^)]*shell\s*=\s*True|eval|exec)\s*\(""",
            re.IGNORECASE,
        ),
        "hint": "외부 입력을 shell 로 넘기지 말고 인자 리스트/검증을 사용하세요.",
    },
]


def _gh_get(url: str, accept: str = "application/vnd.github+json"):
    """GitHub API GET 요청 헬퍼."""
    req = urllib.request.Request(url, method="GET")
    req.add_header("Authorization", f"Bearer {GITHUB_TOKEN}")
    req.add_header("Accept", accept)
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "CodeBuddy-Agent")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read().decode("utf-8")


def scan_security(filename: str, patch: str) -> list[dict]:
    """
    한 파일의 diff(patch) 에서 추가된 라인(+로 시작)만을 대상으로
    보안 패턴을 매칭한다. (삭제 라인은 오탐을 유발하므로 제외)
    """
    findings = []
    for raw_line in patch.splitlines():
        # diff 에서 '+'로 시작하고 '+++'(헤더)가 아닌 = 새로 추가된 코드 라인
        if not raw_line.startswith("+") or raw_line.startswith("+++"):
            continue
        code = raw_line[1:]  # 선행 '+' 제거
        for rule in SECURITY_RULES:
            if rule["pattern"].search(code):
                findings.append(
                    {
                        "file": filename,
                        "rule_id": rule["id"],
                        "severity": rule["severity"],
                        "issue": rule["name"],
                        "code": code.strip()[:200],
                        "recommendation": rule["hint"],
                    }
                )
    return findings


def get_pr_changes(owner: str, repo: str, pr_number: int) -> dict:
    """
    PR 의 변경 파일 목록 + patch 를 가져오고, 각 파일에 보안 스캔을 수행한다.
    반환: { files: [...], security_findings: [...], stats: {...} }
    """
    url = f"{GITHUB_API}/repos/{owner}/{repo}/pulls/{pr_number}/files?per_page=100"
    files_raw = json.loads(_gh_get(url))

    files = []
    security_findings = []
    total_add, total_del = 0, 0

    for f in files_raw:
        filename = f.get("filename", "")
        patch = f.get("patch", "") or ""  # 바이너리 파일 등은 patch 가 없음
        if len(patch) > MAX_PATCH_CHARS:
            patch = patch[:MAX_PATCH_CHARS] + "\n... (생략)"

        total_add += f.get("additions", 0)
        total_del += f.get("deletions", 0)

        # 파이썬/주요 소스 파일에 대해서만 보안 스캔
        if filename.endswith((".py", ".js", ".ts", ".java", ".go", ".rb", ".php")):
            security_findings.extend(scan_security(filename, patch))

        files.append(
            {
                "filename": filename,
                "status": f.get("status"),
                "additions": f.get("additions", 0),
                "deletions": f.get("deletions", 0),
                "patch": patch,
            }
        )

    return {
        "files": files,
        "security_findings": security_findings,
        "stats": {
            "changed_files": len(files),
            "additions": total_add,
            "deletions": total_del,
            "security_issue_count": len(security_findings),
        },
    }


# ===========================================================================
# Bedrock Agent Action Group 핸들러
# ===========================================================================
def _agent_response(event: dict, body: dict) -> dict:
    """Bedrock Agent action group 가 기대하는 응답 포맷으로 래핑한다."""
    return {
        "messageVersion": "1.0",
        "response": {
            "actionGroup": event.get("actionGroup"),
            "function": event.get("function"),
            "functionResponse": {
                "responseBody": {
                    "TEXT": {"body": json.dumps(body, ensure_ascii=False)}
                }
            },
        },
    }


def _get_param(event: dict, name: str, default=None):
    """Agent 이벤트의 parameters 배열에서 이름으로 값을 추출한다."""
    for p in event.get("parameters", []):
        if p.get("name") == name:
            return p.get("value", default)
    return default


def handler(event, context):
    """
    Bedrock Agent 가 get_pr_changes 도구를 호출할 때 진입.
    parameters: owner, repo, pr_number
    """
    logger.info("github_pr 호출: %s", json.dumps(event)[:500])
    owner = _get_param(event, "owner")
    repo = _get_param(event, "repo")
    pr_number = _get_param(event, "pr_number")

    try:
        result = get_pr_changes(owner, repo, int(pr_number))
        return _agent_response(event, result)
    except (urllib.error.HTTPError, ValueError, TypeError) as e:
        logger.error("github_pr 오류: %s", e)
        return _agent_response(event, {"error": str(e), "files": []})
