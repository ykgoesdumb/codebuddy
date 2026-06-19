# -*- coding: utf-8 -*-
"""
tools/testgen.py  (CodeBuddy Tool #3 - pytest 단위 테스트 생성)
=============================================================
Bedrock Agent Action Group Lambda.

역할:
  - 분석된 소스 코드를 ast 로 파싱해 public 함수/클래스 시그니처를 추출하고,
    각 함수에 대한 pytest 형식의 단위 테스트 스켈레톤(스텁)을 생성한다.
  - 정상 케이스 + 엣지 케이스(빈 값/0/None/예외) 자리표시자를 포함시켜
    Agent 가 LLM 으로 본문을 채워 넣기 쉽도록 한다. (PDF p.5 - "pytest 생성 제안")

Agent function 스키마: generate_tests(code, module_name)
"""

import ast
import json
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def _arg_placeholder(arg_name: str) -> str:
    """인자 이름으로 그럴듯한 테스트 입력값 자리표시자를 추정한다."""
    lname = arg_name.lower()
    if any(k in lname for k in ("id", "num", "count", "age", "idx", "size")):
        return "1"
    if any(k in lname for k in ("name", "title", "text", "query", "url", "path")):
        return '"sample"'
    if any(k in lname for k in ("list", "items", "arr")):
        return "[]"
    if any(k in lname for k in ("flag", "is_", "enable")):
        return "True"
    return "None"


def _extract_functions(code: str):
    """
    모듈 최상위 + 클래스 내부의 함수 정의를 수집한다.
    private(_로 시작) 함수는 제외한다.
    반환: [(qualified_name, [args], is_method, class_name)]
    """
    tree = ast.parse(code)
    funcs = []

    def collect(node, class_name=None):
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if child.name.startswith("_"):
                    continue
                args = [
                    a.arg for a in child.args.args
                    if a.arg not in ("self", "cls")
                ]
                funcs.append((child.name, args, class_name is not None, class_name))
            elif isinstance(child, ast.ClassDef):
                collect(child, class_name=child.name)

    collect(tree)
    return funcs


def generate_tests(code: str, module_name: str = "app") -> dict:
    """
    소스 코드로부터 pytest 테스트 파일 문자열을 생성한다.
    반환: { module, test_filename, function_count, pytest_code }
    """
    try:
        funcs = _extract_functions(code)
    except SyntaxError as e:
        return {"module": module_name, "error": f"구문 오류: {e}", "pytest_code": ""}

    lines = [
        '"""',
        f"{module_name} 모듈에 대한 자동 생성 pytest 테스트.",
        "CodeBuddy 가 생성한 스켈레톤입니다 - assert 의 기대값을 채워 완성하세요.",
        '"""',
        "import pytest",
        f"import {module_name}",
        "",
        "",
    ]

    for name, args, is_method, class_name in funcs:
        call_args = ", ".join(_arg_placeholder(a) for a in args)

        # 클래스 메서드면 인스턴스를 먼저 생성
        if is_method:
            target = f"{module_name}.{class_name}().{name}"
        else:
            target = f"{module_name}.{name}"

        # 1) 정상 케이스
        lines += [
            f"def test_{name}_normal():",
            f"    \"\"\"정상 입력에 대한 {name} 동작 검증.\"\"\"",
            f"    result = {target}({call_args})",
            "    assert result is not None  # TODO: 실제 기대값으로 교체",
            "",
            "",
        ]

        # 2) 엣지 케이스 (인자가 있는 함수만 - 경계/예외 입력)
        if args:
            edge_args = ", ".join("None" for _ in args)
            lines += [
                f"def test_{name}_edge_cases():",
                f"    \"\"\"{name} 의 경계/예외 입력 처리 검증.\"\"\"",
                "    # 잘못된 입력에 대해 예외가 발생하거나 안전하게 처리되어야 한다.",
                "    with pytest.raises((TypeError, ValueError)):",
                f"        {target}({edge_args})",
                "",
                "",
            ]

    pytest_code = "\n".join(lines)
    return {
        "module": module_name,
        "test_filename": f"test_{module_name}.py",
        "function_count": len(funcs),
        "tested_functions": [f[0] for f in funcs],
        "pytest_code": pytest_code,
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
    """Bedrock Agent 가 generate_tests 도구를 호출할 때 진입."""
    logger.info("testgen 호출")
    code = _get_param(event, "code", "")
    module_name = _get_param(event, "module_name", "app")
    result = generate_tests(code, module_name)
    return _agent_response(event, result)
