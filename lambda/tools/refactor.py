# -*- coding: utf-8 -*-
"""
tools/refactor.py  (CodeBuddy Tool #4 - 리팩토링/스타일 제안)
==========================================================
Bedrock Agent Action Group Lambda.

역할:
  - 코드의 가독성/성능/스타일(PEP8) 문제를 정적으로 탐지하고,
    함수 분할/네이밍/성능 개선안을 구조화해 제안한다. (PDF p.5 - "함수 분할 권고")
  - SQL Injection 같은 보안 안티패턴에 대해서는 안전한 대체 코드 예시를 제시한다.
  - 최종 자연어 리팩토링 설명은 Agent(LLM)가 이 구조화 결과를 바탕으로 생성한다.

Agent function 스키마: suggest_refactor(code, filename)
"""

import ast
import json
import re
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# 함수 길이/인자 수 임계값 (이를 넘으면 분할/단순화 권고)
MAX_FUNC_LINES = 40
MAX_FUNC_ARGS = 5
MAX_LINE_LENGTH = 100  # PEP8 권장(79)보다 완화한 실무 기준


# ---------------------------------------------------------------------------
# AST 기반 구조적 리팩토링 신호 탐지
# ---------------------------------------------------------------------------
class _RefactorVisitor(ast.NodeVisitor):
    def __init__(self, source_lines):
        self.source_lines = source_lines
        self.suggestions = []

    def _add(self, severity, lineno, category, message, example=None):
        item = {
            "severity": severity,       # High / Medium / Low
            "line": lineno,
            "category": category,
            "message": message,
        }
        if example:
            item["suggested_code"] = example
        self.suggestions.append(item)

    def visit_FunctionDef(self, node):
        # 1) 함수 길이 → 분할 권고
        end = getattr(node, "end_lineno", node.lineno)
        length = end - node.lineno + 1
        if length > MAX_FUNC_LINES:
            self._add(
                "Medium", node.lineno, "함수 분할",
                f"함수 '{node.name}' 이 {length}줄로 너무 깁니다. "
                f"단일 책임 원칙에 따라 작은 함수로 분리하세요.",
            )

        # 2) 인자 수 과다 → 객체/데이터클래스로 묶기 권고
        n_args = len(node.args.args)
        if n_args > MAX_FUNC_ARGS:
            self._add(
                "Low", node.lineno, "시그니처 단순화",
                f"함수 '{node.name}' 의 인자가 {n_args}개입니다. "
                f"관련 인자를 dataclass/dict 로 묶는 것을 고려하세요.",
            )

        # 3) snake_case 네이밍 검사 (PDF p.5 - "snake_case 권장")
        if not re.fullmatch(r"[a-z_][a-z0-9_]*", node.name):
            self._add(
                "Low", node.lineno, "네이밍 규칙",
                f"함수명 '{node.name}' 은 snake_case 규칙을 따르지 않습니다.",
            )
        self.generic_visit(node)

    def visit_For(self, node):
        # 4) 성능: 리스트를 append 로만 채우는 for 루프 → 컴프리헨션 권고
        if (
            len(node.body) == 1
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Call)
            and isinstance(node.body[0].value.func, ast.Attribute)
            and node.body[0].value.func.attr == "append"
        ):
            self._add(
                "Low", node.lineno, "성능/가독성",
                "단순 append 루프는 리스트 컴프리헨션으로 더 빠르고 간결하게 작성할 수 있습니다.",
                example="result = [transform(x) for x in items]",
            )
        self.generic_visit(node)


# ---------------------------------------------------------------------------
# 라인 단위 스타일 / 보안 안티패턴 검사
# ---------------------------------------------------------------------------
def _line_checks(source_lines):
    suggestions = []
    for i, line in enumerate(source_lines, start=1):
        # PEP8: 라인 길이
        if len(line) > MAX_LINE_LENGTH:
            suggestions.append({
                "severity": "Low", "line": i, "category": "스타일(PEP8)",
                "message": f"라인이 {len(line)}자로 깁니다. {MAX_LINE_LENGTH}자 이내로 줄이세요.",
            })
        # 탭/스페이스 혼용 (들여쓰기 - PDF p.5)
        if "\t" in line:
            suggestions.append({
                "severity": "Low", "line": i, "category": "스타일(들여쓰기)",
                "message": "탭 대신 4칸 스페이스를 사용하세요.",
            })
        # 보안: SQL Injection 패턴 → 안전한 대체 코드 제시 (PDF p.11)
        # (1) SQL 키워드가 든 f-string 보간  (2) SQL 문자열 '+' 연결  (3) execute(f"...")
        if (
            re.search(
                r"""f["'][^"']*\b(SELECT|INSERT|UPDATE|DELETE|DROP)\b[^"']*\{[^"']*\}""",
                line, re.IGNORECASE,
            )
            or re.search(
                r"""["'](SELECT|INSERT|UPDATE|DELETE)\b.+?["']\s*\+""", line, re.IGNORECASE
            )
            or re.search(r"""execute\s*\(\s*f["']""", line)
        ):
            suggestions.append({
                "severity": "High", "line": i, "category": "보안(SQL Injection)",
                "message": "쿼리에 변수를 문자열로 직접 삽입하고 있습니다. 파라미터 바인딩으로 변경하세요.",
                "suggested_code": 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
            })
    return suggestions


def suggest_refactor(code: str, filename: str = "<input>") -> dict:
    """
    구조적/스타일/보안 리팩토링 제안을 종합해 반환한다.
    반환: { filename, total, by_severity, suggestions }
    """
    source_lines = code.splitlines()
    suggestions = list(_line_checks(source_lines))

    try:
        tree = ast.parse(code)
        visitor = _RefactorVisitor(source_lines)
        visitor.visit(tree)
        suggestions.extend(visitor.suggestions)
    except SyntaxError as e:
        suggestions.append({
            "severity": "High", "line": getattr(e, "lineno", 0),
            "category": "구문 오류", "message": f"코드 파싱 실패: {e.msg}",
        })

    # 심각도 순으로 정렬 (High → Low)
    order = {"High": 0, "Medium": 1, "Low": 2}
    suggestions.sort(key=lambda s: (order.get(s["severity"], 3), s["line"]))

    by_severity = {"High": 0, "Medium": 0, "Low": 0}
    for s in suggestions:
        by_severity[s["severity"]] = by_severity.get(s["severity"], 0) + 1

    return {
        "filename": filename,
        "total": len(suggestions),
        "by_severity": by_severity,
        "suggestions": suggestions,
    }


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


def _get_param(event: dict, name: str, default=None):
    for p in event.get("parameters", []):
        if p.get("name") == name:
            return p.get("value", default)
    return default


def handler(event, context):
    """Bedrock Agent 가 suggest_refactor 도구를 호출할 때 진입."""
    logger.info("refactor 호출")
    code = _get_param(event, "code", "")
    filename = _get_param(event, "filename", "<input>")
    result = suggest_refactor(code, filename)
    return _agent_response(event, result)
