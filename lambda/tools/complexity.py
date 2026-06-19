# -*- coding: utf-8 -*-
"""
tools/complexity.py  (CodeBuddy Tool #2 - 복잡도 측정)
=====================================================
Bedrock Agent Action Group Lambda.

역할:
  - radon 라이브러리로 코드의 순환 복잡도(Cyclomatic Complexity)와
    유지보수성 지수(Maintainability Index)를 측정한다. (PDF p.15 - radon Layer)
  - radon Layer 가 없는 환경을 대비해, 순수 파이썬 표준 라이브러리(ast)만으로도
    동작하는 폴백(fallback) 측정기를 함께 제공한다.

Agent function 스키마: measure_complexity(code, filename)
"""

import ast
import json
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# radon 은 Lambda Layer 로 제공된다(PDF p.15). 없으면 ast 폴백을 사용.
try:
    from radon.complexity import cc_visit, cc_rank
    from radon.metrics import mi_visit
    _HAS_RADON = True
except ImportError:  # pragma: no cover
    _HAS_RADON = False
    logger.warning("radon 미탑재 - ast 기반 폴백 복잡도 측정기를 사용합니다.")


# ---------------------------------------------------------------------------
# 복잡도 등급 판정 (radon 의 A~F 등급과 동일한 임계값)
# ---------------------------------------------------------------------------
def _rank(score: int) -> str:
    if score <= 5:
        return "A (단순/양호)"
    if score <= 10:
        return "B (보통)"
    if score <= 20:
        return "C (주의)"
    if score <= 30:
        return "D (복잡)"
    return "F (매우 복잡 - 리팩토링 권장)"


# ---------------------------------------------------------------------------
# ast 기반 폴백 복잡도 측정기
#   - 분기/반복/예외/불리언 연산자 개수를 세어 근사 순환 복잡도를 계산한다.
# ---------------------------------------------------------------------------
class _ComplexityVisitor(ast.NodeVisitor):
    def __init__(self):
        self.functions = []      # (name, complexity, lineno)
        self._stack = []         # 현재 함수의 복잡도 카운터

    def _enter(self, node):
        self._stack.append(1)    # 기본 경로 1
        self.generic_visit(node)
        score = self._stack.pop()
        self.functions.append((node.name, score, node.lineno))

    def visit_FunctionDef(self, node):
        self._enter(node)

    def visit_AsyncFunctionDef(self, node):
        self._enter(node)

    def _bump(self, node, amount=1):
        if self._stack:
            self._stack[-1] += amount
        self.generic_visit(node)

    # 분기/반복/예외 → +1, BoolOp 은 (피연산자 수 - 1) 만큼 가산
    def visit_If(self, node):        self._bump(node)
    def visit_For(self, node):       self._bump(node)
    def visit_AsyncFor(self, node):  self._bump(node)
    def visit_While(self, node):     self._bump(node)
    def visit_ExceptHandler(self, n):self._bump(n)
    def visit_With(self, node):      self._bump(node)
    def visit_BoolOp(self, node):    self._bump(node, max(1, len(node.values) - 1))
    def visit_IfExp(self, node):     self._bump(node)  # 삼항 표현식


def _measure_with_ast(code: str) -> list[dict]:
    tree = ast.parse(code)
    v = _ComplexityVisitor()
    v.visit(tree)
    return [
        {"name": name, "complexity": score, "lineno": ln, "rank": _rank(score)}
        for name, score, ln in v.functions
    ]


def _measure_with_radon(code: str) -> list[dict]:
    out = []
    for block in cc_visit(code):  # 함수/메서드 단위 블록
        out.append(
            {
                "name": block.name,
                "complexity": block.complexity,
                "lineno": block.lineno,
                "rank": f"{cc_rank(block.complexity)} ({_rank(block.complexity)})",
            }
        )
    return out


def measure_complexity(code: str, filename: str = "<input>") -> dict:
    """
    주어진 소스 코드의 함수별 복잡도를 측정해 요약과 함께 반환한다.
    구문 오류가 있으면 error 필드를 채워 반환한다.
    """
    try:
        functions = _measure_with_radon(code) if _HAS_RADON else _measure_with_ast(code)
    except SyntaxError as e:
        return {"filename": filename, "error": f"구문 오류로 분석 불가: {e}", "functions": []}

    # 유지보수성 지수 (radon 있을 때만)
    mi = None
    if _HAS_RADON and code.strip():
        try:
            mi = round(mi_visit(code, multi=True), 1)
        except Exception:  # noqa: BLE001
            mi = None

    scores = [f["complexity"] for f in functions]
    avg = round(sum(scores) / len(scores), 1) if scores else 0
    worst = max(functions, key=lambda f: f["complexity"], default=None)

    return {
        "filename": filename,
        "engine": "radon" if _HAS_RADON else "ast-fallback",
        "function_count": len(functions),
        "average_complexity": avg,
        "max_complexity": worst["complexity"] if worst else 0,
        "hotspot": worst["name"] if worst else None,  # 가장 복잡한 함수 = 리팩토링 1순위
        "maintainability_index": mi,
        "functions": sorted(functions, key=lambda f: f["complexity"], reverse=True),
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
    """Bedrock Agent 가 measure_complexity 도구를 호출할 때 진입."""
    logger.info("complexity 호출")
    code = _get_param(event, "code", "")
    filename = _get_param(event, "filename", "<input>")
    result = measure_complexity(code, filename)
    return _agent_response(event, result)
