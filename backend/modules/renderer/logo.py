"""보고서 이미지 정규화: 업로드된 PNG·JPEG 를 검증하고 크기를 줄인 PNG 로 바꾼다.

대상: 표지 로고, 웹 진단 화면 캡처.

DB 함수가 서명 바이트로 형식을 확인하지만, 조판 전에 실제로 디코딩해 손상·과대 이미지를 걸러낸다.
읽을 수 없는 이미지는 None 을 돌려주고(로고 없이 조판) 보고서 생성을 실패시키지 않는다.
"""

import io
import logging
import warnings

from PIL import Image, UnidentifiedImageError

logger = logging.getLogger(__name__)

MAX_PIXELS = 16_000_000  # 압축 폭탄 방지(디코딩 전 차단)
MAX_EDGE = 1200  # 표지 인쇄에 충분한 크기로 축소
SCREENSHOT_MAX_EDGE = 1600  # 본문 폭(약 16cm)에 선명하게 들어가는 크기
ALLOWED = {"PNG", "JPEG"}


def normalize_logo(data: bytes | None) -> bytes | None:
    return _normalize(data, MAX_EDGE, "RGBA", "보고서 로고")


def normalize_screenshot(data: bytes | None) -> bytes | None:
    return _normalize(data, SCREENSHOT_MAX_EDGE, "RGB", "웹 진단 화면 캡처")


def _normalize(data: bytes | None, max_edge: int, mode: str, label: str) -> bytes | None:
    if not data:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as probe:
                if probe.format not in ALLOWED:
                    raise ValueError(f"unsupported format {probe.format}")
                if probe.width * probe.height > MAX_PIXELS:
                    raise ValueError("image too large")
                probe.verify()
            with Image.open(io.BytesIO(data)) as image:
                image.load()
                converted = image.convert(mode)
        converted.thumbnail((max_edge, max_edge))
        out = io.BytesIO()
        converted.save(out, format="PNG", optimize=True)
        return out.getvalue()
    except (
        UnidentifiedImageError,
        ValueError,
        OSError,
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
    ) as exc:
        logger.warning("%s를 읽을 수 없어 생략합니다: %s", label, type(exc).__name__)
        return None


def logo_aspect(png: bytes) -> float:
    """세로/가로 비율(표지 배치용)."""
    with Image.open(io.BytesIO(png)) as image:
        return image.height / image.width if image.width else 1.0
