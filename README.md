# CodeBuddy

AI 기반 GitHub PR 자동 리뷰 시스템 (Amazon Bedrock Agent)

PR을 열면 Bedrock Agent가 코드를 분석해 **리뷰 댓글 등록 → 테스트 코드 제안 → 리팩토링 제안 → Slack 알림**을 자동으로 수행합니다.

## 아키텍처

```
GitHub PR (Webhook)
      │  POST /review
      ▼
API Gateway ──▶ Orchestrator Lambda ──▶ Bedrock Agent ──┬─▶ get_pr_changes   (github_pr.py)
                  (orchestrator.py)        invoke_agent  ├─▶ measure_complexity(complexity.py)
                       │                                 ├─▶ generate_tests   (testgen.py)
                       │                                 └─▶ suggest_refactor (refactor.py)
                       ├─▶ GitHub PR 댓글 등록
                       └─▶ Slack 알림
```

## 주요 기능

- **보안 취약점 탐지** — SQL Injection, 하드코딩된 시크릿, 안전하지 않은 역직렬화, OS 명령 인젝션 (OWASP Top 10 기반)
- **코드 스타일 검사** — PEP8(라인 길이, 들여쓰기, snake_case 네이밍)
- **복잡도 분석** — radon 순환 복잡도(미탑재 시 ast 폴백)
- **단위 테스트 자동 생성** — pytest 정상/엣지 케이스 스켈레톤
- **리팩토링 제안** — 함수 분할, 시그니처 단순화, 성능 개선
- **협업 알림** — Slack Incoming Webhook

## 디렉토리 구조

```
codebuddy-agent/
├── README.md
├── cloudformation/
│   └── template.yaml          # Lambda(py3.12) + API Gateway + IAM(Bedrock 권한)
├── lambda/
│   ├── orchestrator.py        # Webhook 핸들러 (진입점)
│   ├── requirements.txt
│   └── tools/                 # Bedrock Agent Action Group 도구
│       ├── github_pr.py
│       ├── complexity.py
│       ├── testgen.py
│       └── refactor.py
├── docs/
│   └── api-spec.yaml          # Action Group OpenAPI 스키마
└── tests/
    └── test_e2e.py
```

## 설치 / 배포

### 1. 사전 준비
- Bedrock Agent 생성 후 `AGENT_ID`, `ALIAS_ID` 확보
- 각 Tool Lambda를 Action Group으로 등록 (`docs/api-spec.yaml` 스키마 사용)
- `radon`은 Lambda Layer로 업로드 (없으면 ast 폴백 동작)
- GitHub Personal Access Token, Slack Incoming Webhook URL 준비

### 2. CloudFormation 배포

```bash
aws cloudformation deploy \
  --template-file cloudformation/template.yaml \
  --stack-name CodeBuddyStack \
  --parameter-overrides \
      AgentId=your-agent-id \
      AliasId=your-alias-id \
      GitHubToken=github_pat_xxx \
      GitHubWebhookSecret=your-webhook-secret \
      SlackWebhookUrl=https://hooks.slack.com/services/... \
  --capabilities CAPABILITY_IAM

# 배포 후 Webhook URL 확인
aws cloudformation describe-stacks --stack-name CodeBuddyStack \
  --query "Stacks[0].Outputs"
```

### 3. GitHub Webhook 등록
- 저장소 Settings → Webhooks → Add webhook
- **Payload URL**: 위 Output의 `WebhookUrl`
- **Content type**: `application/json`
- **Secret**: 배포 시 사용한 `GitHubWebhookSecret`
- **Events**: `Pull requests`

## 사용 예시

```bash
git checkout -b feature/login
git add app.py
git commit -m "Add login functions"
git push origin feature/login
gh pr create --title "Add login" --body "Please review" --base main
```

→ PR이 열리면 자동으로 리뷰 댓글이 등록됩니다.

## 테스트

```bash
cd codebuddy-agent
PYTHONPATH=lambda:lambda/tools pytest tests/test_e2e.py -v
```

## 환경 변수

| 변수 | 설명 |
|------|------|
| `AGENT_ID` | Bedrock Agent ID |
| `ALIAS_ID` | Bedrock Agent Alias ID |
| `GITHUB_TOKEN` | PR 댓글 등록용 PAT |
| `GITHUB_WEBHOOK_SECRET` | Webhook 서명 검증용 Secret |
| `SLACK_WEBHOOK_URL` | Slack Incoming Webhook URL |

## 보안 권고

- 운영 환경에서는 토큰류를 **AWS Secrets Manager**로 관리하세요.
- Webhook은 반드시 `GITHUB_WEBHOOK_SECRET`을 설정해 서명을 검증하세요.

## 라이선스

MIT
