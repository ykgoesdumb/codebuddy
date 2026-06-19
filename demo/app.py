import pickle

# 데모용: 일부러 보안 취약점과 스타일 문제를 포함한 코드 (PDF p.4)
API_KEY = "sk-live-abc123SECRETkey456789"  # 하드코딩된 시크릿


def add(a,b):
    return a+b


def get_user(id):
    # SQL Injection 취약: 사용자 입력을 f-string 으로 직접 쿼리에 삽입
    query = f"SELECT * FROM users WHERE id = {id}"
    return execute(query)


def load_session(raw):
    # 안전하지 않은 역직렬화
    return pickle.loads(raw)
