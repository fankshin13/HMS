"""LLM 조치 요약: 가림 규칙, 프롬프트·응답 형식, 상용(Claude SDK)·격리(사내) 제공자.

실제 호출은 하지 않는다(모의 전송).
"""

import json

import anthropic
import httpx
import httpx2
import pytest

from modules.llm.prompt import (
    ItemContext,
    SummaryFormatError,
    build_prompt,
    format_summary,
)
from modules.llm.providers import (
    ClaudeProvider,
    IsolatedProvider,
    LlmError,
    Resolver,
    check_isolated_endpoint,
)
from modules.llm.sanitize import ACCOUNT, HOST, IP, MAIL, Masker

CTX = ItemContext(
    item_code="U-01",
    item_name="root 계정 원격접속 제한",
    risk_level="high",
    standard_criteria="원격 터미널 서비스에서 root 직접 접속을 차단",
    vulnerable_condition="root 직접 접속 허용",
    remediation_guide="/etc/ssh/sshd_config 에서 PermitRootLogin no 설정",
    os_type="linux",
    os_version="Rocky Linux 9.3",
    environment="production",
    hostname="web-prd-01",
    label="결제 웹",
    ip_address="10.20.30.40",
    reason="PermitRootLogin yes (web-prd-01)",
    evidence=(
        "hongdev:x:1001:1001:홍길동:/home/hongdev:/bin/bash\n"
        "root:x:0:0:root:/root:/bin/bash\n"
        "Accepted password for hongdev from 192.168.0.15 port 52211\n"
        "contact admin@example.com, owner=svc_batch, CORP\\kimops\n"
        "listen [fe80::1ff:fe23:4567:890a] at 12:30:45"
    ),
)


def test_masker_hides_hosts_ips_mail_and_accounts_but_keeps_system_accounts() -> None:
    masked = Masker(hostnames=["web-prd-01", "결제 웹"], ips=["10.20.30.40"]).mask(
        CTX.evidence + "\nWEB-PRD-01 10.20.30.40 결제 웹"
    )
    for secret in ("hongdev", "192.168.0.15", "admin@example.com", "svc_batch", "kimops"):
        assert secret not in masked
    for secret in ("web-prd-01", "WEB-PRD-01", "10.20.30.40", "결제 웹", "fe80::"):
        assert secret.lower() not in masked.lower()
    assert f"{ACCOUNT}:x:1001:1001" in masked
    assert f"/home/{ACCOUNT}" in masked
    assert "root:x:0:0" in masked  # 시스템 기본 계정은 남김
    assert f"owner={ACCOUNT}" in masked
    assert f"CORP\\{ACCOUNT}" in masked
    assert MAIL in masked and IP in masked and HOST in masked
    assert "12:30:45" in masked  # 시각은 IPv6 로 보지 않는다


def test_commercial_prompt_is_masked_and_omits_evidence_by_default() -> None:
    prompt = build_prompt(CTX, mask=True, send_evidence=False)
    assert prompt.masked
    assert "web-prd-01" not in prompt.user and HOST in prompt.user
    assert "<evidence>" not in prompt.user and "hongdev" not in prompt.user
    assert "Rocky Linux 9.3" in prompt.user and "운영 환경" in prompt.user
    with_evidence = build_prompt(CTX, mask=True, send_evidence=True)
    assert "<evidence>" in with_evidence.user and "hongdev" not in with_evidence.user
    # 격리(사내): 가림 없이 증적 포함
    isolated = build_prompt(CTX, mask=False, send_evidence=True)
    assert not isolated.masked and "hongdev" in isolated.user
    assert prompt.sha256("m") != with_evidence.sha256("m")
    assert len(prompt.sha256("m")) == 64


def test_format_summary_builds_text_and_rejects_bad_output() -> None:
    text = format_summary(
        json.dumps(
            {
                "summary": "root 원격 접속을 막습니다.",
                "steps": ["설정 백업", "PermitRootLogin no", " "],
                "verification": "sshd -T | grep permitrootlogin",
            },
            ensure_ascii=False,
        )
    )
    assert text == (
        "root 원격 접속을 막습니다.\n\n조치 절차\n1. 설정 백업\n2. PermitRootLogin no"
        "\n\n확인 방법\nsshd -T | grep permitrootlogin"
    )
    # 앞뒤에 다른 글이 붙어도 JSON 부분을 읽는다(격리 모델)
    assert format_summary('결과:\n{"summary": "요약", "steps": [], "verification": ""}') == "요약"
    with pytest.raises(SummaryFormatError):
        format_summary("JSON 아님")
    with pytest.raises(SummaryFormatError):
        format_summary('{"summary": ""}')
    assert len(format_summary(json.dumps({"summary": "가" * 5000}))) == 4000


def _claude(handler: httpx2.MockTransport) -> anthropic.Anthropic:
    return anthropic.Anthropic(
        api_key="test-key",
        max_retries=0,
        http_client=anthropic.DefaultHttpxClient(transport=handler),
    )


def _message(stop_reason: str, text: str) -> dict[str, object]:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-6",
        "content": [{"type": "text", "text": text}],
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 321, "output_tokens": 123},
    }


def test_claude_provider_sends_structured_request_with_fallbacks() -> None:
    seen: list[httpx2.Request] = []
    answer = json.dumps({"summary": "요약", "steps": ["a"], "verification": "b"})

    def handle(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(200, json=_message("end_turn", answer))

    provider = ClaudeProvider("claude-opus-5-6", _claude(httpx2.MockTransport(handle)))
    result = provider.generate(build_prompt(CTX, mask=True, send_evidence=False))
    assert (result.text, result.input_tokens, result.output_tokens) == (answer, 321, 123)
    body = json.loads(seen[0].content)
    assert body["model"] == "claude-opus-5-6"
    assert body["thinking"] == {"type": "adaptive"}
    assert body["output_config"]["effort"] == "low"
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert body["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in seen[0].headers["anthropic-beta"]
    assert "web-prd-01" not in seen[0].content.decode()


def test_claude_provider_reports_refusal_and_auth_errors() -> None:
    refusal = httpx2.MockTransport(lambda _r: httpx2.Response(200, json=_message("refusal", "")))
    with pytest.raises(LlmError, match="거절"):
        ClaudeProvider("claude-haiku-5-5", _claude(refusal)).generate(
            build_prompt(CTX, mask=True, send_evidence=False)
        )
    denied = httpx2.MockTransport(
        lambda _r: httpx2.Response(
            401, json={"type": "error", "error": {"type": "authentication_error", "message": "x"}}
        )
    )
    with pytest.raises(LlmError, match="API 키") as caught:
        ClaudeProvider("claude-opus-5-6", _claude(denied)).generate(
            build_prompt(CTX, mask=True, send_evidence=False)
        )
    assert "test-key" not in str(caught.value)


ALLOWED = frozenset({"llm.internal.example.com"})


def _resolver(address: str) -> Resolver:
    def resolve(_host: str, _port: int) -> list[str]:
        return [address]

    return resolve


def test_isolated_endpoint_checks() -> None:
    ok = check_isolated_endpoint(
        "https://llm.internal.example.com:8443/v1", ALLOWED, _resolver("10.0.0.5")
    )
    assert ok == "https://llm.internal.example.com:8443/v1/chat/completions"
    cases = [
        ("https://other.example.com/v1", "10.0.0.5", "허용 목록"),
        ("https://llm.internal.example.com/v1", "127.0.0.1", "루프백"),
        ("https://llm.internal.example.com/v1", "169.254.169.254", "루프백"),
        ("file://llm.internal.example.com/x", "10.0.0.5", "형식"),
        ("https://u:p@llm.internal.example.com/v1", "10.0.0.5", "형식"),
    ]
    for url, address, message in cases:
        with pytest.raises(LlmError, match=message):
            check_isolated_endpoint(url, ALLOWED, _resolver(address))


def test_isolated_provider_calls_chat_completions_without_redirects() -> None:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "model": "qwen2.5-72b",
                "choices": [{"message": {"content": '{"summary": "요약", "steps": []}'}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )

    provider = IsolatedProvider(
        "https://llm.internal.example.com/v1",
        "qwen2.5-72b",
        "in-house-key",
        ALLOWED,
        transport=httpx.MockTransport(handle),
        resolve=_resolver("10.0.0.5"),
    )
    result = provider.generate(build_prompt(CTX, mask=False, send_evidence=True))
    assert result.model == "qwen2.5-72b" and result.input_tokens == 10
    assert str(seen[0].url) == "https://llm.internal.example.com/v1/chat/completions"
    assert seen[0].headers["authorization"] == "Bearer in-house-key"

    redirect = IsolatedProvider(
        "https://llm.internal.example.com/v1",
        "m",
        None,
        ALLOWED,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(302, headers={"location": "http://169.254.169.254/"})
        ),
        resolve=_resolver("10.0.0.5"),
    )
    with pytest.raises(LlmError, match="302"):
        redirect.generate(build_prompt(CTX, mask=False, send_evidence=False))
