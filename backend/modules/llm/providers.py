"""LLM 제공자: 상용(Claude API, 공식 SDK) / 격리(사내 OpenAI 호환 엔드포인트).

키는 워커 환경 변수에서만 읽는다(COMMERCIAL_LLM_API_KEY, ISOLATED_LLM_API_KEY).
로그·DB 에 남기지 않는다. 격리 모델 주소는 소유자가 화면에서 정하지만,
워커의 허용 호스트(ISOLATED_LLM_ALLOWED_HOSTS)에 있어야만 호출한다.
루프백·링크 로컬(클라우드 메타데이터 169.254.x.x)·멀티캐스트 주소는 막고,
넘겨주기(redirect)는 따르지 않는다.
"""

import ipaddress
import os
import socket
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

import anthropic
import httpx

from modules.llm.prompt import OUTPUT_SCHEMA, Prompt

MAX_TOKENS = 4000
ISOLATED_TIMEOUT = 90.0
MAX_RESPONSE_BYTES = 256 * 1024
# 서버 측 대체 모델(거절 시 다른 모델로 이어서 응답)을 쓰는 모델. Haiku 는 지원하지 않는다.
FALLBACK_MODELS = frozenset({"claude-opus-5-6", "claude-sonnet-5-6"})
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class LlmError(RuntimeError):
    """화면에 보여 줄 수 있는 실패 사유(키·내부 주소 등 비밀은 넣지 않는다)."""


@dataclass(frozen=True)
class Generation:
    text: str
    model: str
    input_tokens: int | None
    output_tokens: int | None


class Provider(Protocol):
    model: str

    def generate(self, prompt: Prompt) -> Generation: ...


class ClaudeProvider:
    """상용: Claude Messages API. 구조화 출력(JSON 스키마)·적응형 사고·낮은 effort."""

    def __init__(self, model: str, client: anthropic.Anthropic) -> None:
        self.model = model
        self._client = client

    def generate(self, prompt: Prompt) -> Generation:
        try:
            if self.model in FALLBACK_MODELS:
                response = self._client.beta.messages.create(
                    model=self.model,
                    max_tokens=MAX_TOKENS,
                    system=prompt.system,
                    messages=[{"role": "user", "content": prompt.user}],
                    thinking={"type": "adaptive"},
                    output_config={
                        "effort": "low",
                        "format": {"type": "json_schema", "schema": OUTPUT_SCHEMA},
                    },
                    betas=[FALLBACK_BETA],
                    fallbacks="default",
                )
            else:
                response = self._client.beta.messages.create(
                    model=self.model,
                    max_tokens=MAX_TOKENS,
                    system=prompt.system,
                    messages=[{"role": "user", "content": prompt.user}],
                    thinking={"type": "adaptive"},
                    output_config={
                        "effort": "low",
                        "format": {"type": "json_schema", "schema": OUTPUT_SCHEMA},
                    },
                )
        except anthropic.AuthenticationError as exc:
            raise LlmError("상용 LLM 인증에 실패했습니다(워커의 API 키 확인)") from exc
        except anthropic.PermissionDeniedError as exc:
            raise LlmError("상용 LLM 사용 권한이 없습니다") from exc
        except anthropic.RateLimitError as exc:
            raise LlmError("상용 LLM 요청 한도를 넘었습니다. 잠시 뒤 다시 요청해 주세요") from exc
        except anthropic.BadRequestError as exc:
            raise LlmError(f"상용 LLM 요청이 거부되었습니다({exc.status_code})") from exc
        except anthropic.APIStatusError as exc:
            raise LlmError(f"상용 LLM 서버 오류({exc.status_code})") from exc
        except anthropic.APIConnectionError as exc:
            raise LlmError("상용 LLM 에 연결하지 못했습니다") from exc

        if response.stop_reason == "refusal":
            raise LlmError("모델이 이 요청에 대한 응답을 거절했습니다")
        if response.stop_reason != "end_turn":
            raise LlmError(f"모델 응답이 완료되지 않았습니다({response.stop_reason})")
        text = next((b.text for b in reversed(response.content) if b.type == "text"), "")
        if not text:
            raise LlmError("모델 응답이 비어 있습니다")
        return Generation(
            text=text,
            model=response.model,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
        )


def _blocked_address(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return (
        ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved
    )


Resolver = Callable[[str, int], list[str]]


def _resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    return [str(info[4][0]) for info in infos]


def check_isolated_endpoint(
    endpoint: str, allowed_hosts: frozenset[str], resolve: Resolver = _resolve
) -> str:
    """격리 모델 주소를 검사하고 chat/completions 주소를 돌려준다. 문제가 있으면 LlmError."""
    parts = urlsplit(endpoint)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password:
        raise LlmError("격리 모델 주소 형식이 올바르지 않습니다")
    if host not in allowed_hosts:
        raise LlmError("격리 모델 주소가 워커 허용 목록(ISOLATED_LLM_ALLOWED_HOSTS)에 없습니다")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        addresses = resolve(host, port)
    except OSError as exc:
        raise LlmError("격리 모델 주소의 이름을 찾지 못했습니다") from exc
    if not addresses or any(_blocked_address(a) for a in addresses):
        raise LlmError("격리 모델 주소가 허용되지 않는 대상(루프백·링크 로컬 등)을 가리킵니다")
    path = parts.path.rstrip("/")
    if not path.endswith("/chat/completions"):
        path = f"{path}/chat/completions"
    return f"{parts.scheme}://{parts.netloc}{path}"


class IsolatedProvider:
    """격리: 사내 OpenAI 호환 /chat/completions. JSON 은 프롬프트로 요청하고 관대하게 읽는다."""

    def __init__(
        self,
        endpoint: str,
        model: str,
        api_key: str | None,
        allowed_hosts: frozenset[str],
        transport: httpx.BaseTransport | None = None,
        resolve: Resolver = _resolve,
    ) -> None:
        self.model = model
        self._url = check_isolated_endpoint(endpoint, allowed_hosts, resolve)
        self._api_key = api_key
        self._transport = transport

    def generate(self, prompt: Prompt) -> Generation:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": prompt.system},
                {"role": "user", "content": prompt.user},
            ],
            "max_tokens": MAX_TOKENS,
            "stream": False,
        }
        try:
            with (
                httpx.Client(
                    timeout=ISOLATED_TIMEOUT, follow_redirects=False, transport=self._transport
                ) as client,
                client.stream("POST", self._url, json=body, headers=headers) as response,
            ):
                if response.status_code != 200:
                    raise LlmError(f"격리 모델 응답 오류({response.status_code})")
                raw = b""
                for chunk in response.iter_bytes():
                    raw += chunk
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise LlmError("격리 모델 응답이 너무 큽니다")
        except httpx.HTTPError as exc:
            raise LlmError("격리 모델에 연결하지 못했습니다") from exc
        try:
            data = httpx.Response(200, content=raw).json()
            text = data["choices"][0]["message"]["content"]
            usage = data.get("usage") or {}
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LlmError("격리 모델 응답 형식을 읽지 못했습니다") from exc
        if not isinstance(text, str) or not text.strip():
            raise LlmError("격리 모델 응답이 비어 있습니다")
        return Generation(
            text=text,
            model=str(data.get("model") or self.model)[:100],
            input_tokens=_int_or_none(usage.get("prompt_tokens")),
            output_tokens=_int_or_none(usage.get("completion_tokens")),
        )


def _int_or_none(value: object) -> int | None:
    return value if isinstance(value, int) and value >= 0 else None


@dataclass(frozen=True)
class LlmSettings:
    mode: str
    commercial_model: str
    isolated_endpoint: str | None
    isolated_model: str | None
    send_evidence: bool


ProviderFactory = Callable[[LlmSettings], Provider]


def provider_from_env(settings: LlmSettings) -> Provider:
    """워커 환경 변수로 제공자를 만든다. 키·허용 목록이 없으면 LlmError."""
    if settings.mode == "commercial":
        key = os.environ.get("COMMERCIAL_LLM_API_KEY", "")
        if not key:
            raise LlmError("워커에 상용 LLM 키(COMMERCIAL_LLM_API_KEY)가 설정되지 않았습니다")
        return ClaudeProvider(settings.commercial_model, anthropic.Anthropic(api_key=key))
    if settings.mode == "isolated":
        if not settings.isolated_endpoint or not settings.isolated_model:
            raise LlmError("격리 모델 주소·이름이 설정되지 않았습니다")
        allowed = frozenset(
            h.strip().lower()
            for h in os.environ.get("ISOLATED_LLM_ALLOWED_HOSTS", "").split(",")
            if h.strip()
        )
        return IsolatedProvider(
            settings.isolated_endpoint,
            settings.isolated_model,
            os.environ.get("ISOLATED_LLM_API_KEY") or None,
            allowed,
        )
    raise LlmError("LLM 연동이 꺼져 있습니다")
