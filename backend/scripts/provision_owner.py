"""새 워크스페이스(테넌트)와 소유자 계정을 만들고, 소유자의 아이디와 임시 비밀번호를 출력한다.

사용법 (backend 디렉터리에서):
    uv run python -m scripts.provision_owner \\
        --tenant-name "테스트 보안팀" --owner-name "홍길동" \\
        --owner-username hgd --owner-email owner@example.com

필요한 환경 변수: DATABASE_URL, SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY
소유자는 아이디·임시 비밀번호로 로그인한 뒤 OTP 앱 2차 인증을 등록하고 비밀번호를 바꾼다.
"""

import argparse
import json
import os
import re
import secrets
import string
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

import psycopg

USERNAME_PATTERN = re.compile(r"^[a-z][a-z0-9._-]{2,29}$")
TEMP_PASSWORD_LENGTH = 16
SYMBOLS = "!@#$%^&*-_=+?"

# (이메일, 임시 비밀번호) → Auth 계정 ID
AuthCreator = Callable[[str, str], str]


def temporary_password(length: int = TEMP_PASSWORD_LENGTH) -> str:
    """영문 대·소문자·숫자·특수문자를 모두 포함한 임시 비밀번호."""
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits, SYMBOLS]
    chars = [secrets.choice(pool) for pool in pools]
    everything = "".join(pools)
    chars += [secrets.choice(everything) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _allowed_url(url: str, allow_internal_http: bool) -> bool:
    """https 만 허용한다. 온프레미스 내부 게이트웨이(Docker 내부망)는 플래그로 http 허용."""
    return url.startswith("https://") or (allow_internal_http and url.startswith("http://"))


def supabase_auth_creator(
    supabase_url: str, service_role_key: str, *, allow_internal_http: bool = False
) -> AuthCreator:
    """Supabase Auth 관리 API 로 이메일 확인이 끝난 계정을 만든다."""

    def create(email: str, password: str) -> str:
        url = f"{supabase_url.rstrip('/')}/auth/v1/admin/users"
        if not _allowed_url(url, allow_internal_http):
            raise RuntimeError(
                "SUPABASE_URL 은 https 주소여야 합니다"
                "(온프레미스 내부 게이트웨이는 SUPABASE_INTERNAL_HTTP=true)"
            )
        body = json.dumps({"email": email, "password": password, "email_confirm": True}).encode()
        request = urllib.request.Request(  # noqa: S310 - 위에서 https(또는 내부망 http)만 허용
            url,
            data=body,
            method="POST",
            headers={
                "apikey": service_role_key,
                "Authorization": f"Bearer {service_role_key}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - 위에서 확인
            payload = json.loads(response.read())
        user_id = payload.get("id")
        if not isinstance(user_id, str):
            raise RuntimeError("Auth 계정 ID 를 받지 못했습니다")
        return user_id

    return create


def _returned(cursor: psycopg.Cursor[tuple[object, ...]]) -> object:
    row = cursor.fetchone()
    if row is None:
        raise RuntimeError("INSERT ... RETURNING 이 행을 돌려주지 않았습니다")
    return row[0]


@dataclass(frozen=True)
class ProvisionResult:
    tenant_id: str
    owner_user_id: str
    username: str
    temporary_password: str


def provision_owner(
    conn: psycopg.Connection,
    *,
    tenant_name: str,
    owner_name: str,
    owner_username: str,
    owner_email: str,
    create_auth_user: AuthCreator,
) -> ProvisionResult:
    username = owner_username.strip().lower()
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("아이디는 영문 소문자로 시작하는 3~30자(영문 소문자·숫자·.·_·-)입니다")
    email = owner_email.strip().lower()
    password = temporary_password()
    with conn.transaction():
        tenant_id = _returned(
            conn.execute(
                "insert into public.tenants (name) values (%s) returning id", (tenant_name.strip(),)
            )
        )
        conn.execute(
            "insert into public.risk_scoring_policies (tenant_id) values (%s)", (tenant_id,)
        )
        # Auth 계정은 DB 트랜잭션 밖의 시스템이라, 실패하면 이 트랜잭션 전체가 되돌아간다
        auth_user_id = create_auth_user(email, password)
        owner_user_id = _returned(
            conn.execute(
                "insert into public.users (tenant_id, auth_user_id, email, name, role, status, "
                "username, must_change_password) "
                "values (%s, %s, %s, %s, 'owner', 'active', %s, true) returning id",
                (tenant_id, auth_user_id, email, owner_name.strip(), username),
            )
        )
    return ProvisionResult(str(tenant_id), str(owner_user_id), username, password)


def _required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        sys.exit(f"환경 변수 {name} 이(가) 필요합니다.")
    return value


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="워크스페이스와 소유자 계정을 만든다")
    parser.add_argument("--tenant-name", required=True)
    parser.add_argument("--owner-name", required=True)
    parser.add_argument("--owner-username", required=True)
    parser.add_argument("--owner-email", required=True)
    args = parser.parse_args(argv)

    creator = supabase_auth_creator(
        _required_env("SUPABASE_URL"),
        _required_env("SUPABASE_SERVICE_ROLE_KEY"),
        allow_internal_http=os.environ.get("SUPABASE_INTERNAL_HTTP", "").lower() == "true",
    )
    with psycopg.connect(_required_env("DATABASE_URL")) as conn:
        result = provision_owner(
            conn,
            tenant_name=args.tenant_name,
            owner_name=args.owner_name,
            owner_username=args.owner_username,
            owner_email=args.owner_email,
            create_auth_user=creator,
        )
    print(f"워크스페이스 ID: {result.tenant_id}")
    print(f"소유자 아이디: {result.username}")
    print(f"임시 비밀번호: {result.temporary_password}")
    print("임시 비밀번호는 소유자 본인에게만 안전한 경로로 전달하세요. 첫 로그인 때 바꿔야 합니다.")


if __name__ == "__main__":
    main()
