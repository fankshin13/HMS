/**
 * 도구 결과 XML 을 읽는 최소 리더(브라우저·테스트 공용).
 * DTD·외부 엔터티는 해석하지 않는다: DOCTYPE 은 지우고, 미리 정의된 엔터티(&amp; 등)와 숫자 참조만 바꾼다.
 * CDATA 는 먼저 자리표시로 바꿔 그 안의 '<tag>' 문자열이 요소로 읽히지 않게 한다.
 */

export class ToolReportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ToolReportError";
  }
}

export type XmlDoc = {
  /** CDATA 를 자리표시로 바꾼 본문 */
  body: string;
  cdata: string[];
};

const MARK = "\u0000";

export function prepareXml(text: string): XmlDoc {
  const cdata: string[] = [];
  let body = text.replace(/^﻿/, "");
  body = body.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, (_, inner: string) => {
    cdata.push(inner);
    return `${MARK}${cdata.length - 1}${MARK}`;
  });
  body = body.replace(/<!--[\s\S]*?-->/g, "");
  body = body.replace(/<!DOCTYPE[^[>]*(\[[\s\S]*?\])?\s*>/i, "");
  return { body, cdata };
}

function decodeEntities(text: string): string {
  return text.replace(
    /&(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/g,
    (_, entity: string) => {
      switch (entity) {
        case "amp":
          return "&";
        case "lt":
          return "<";
        case "gt":
          return ">";
        case "quot":
          return '"';
        case "apos":
          return "'";
        default: {
          const code = entity.startsWith("#x")
            ? Number.parseInt(entity.slice(2), 16)
            : Number.parseInt(entity.slice(1), 10);
          return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
        }
      }
    },
  );
}

/** 요소 본문을 글자로: 하위 태그는 지우고 CDATA 는 되살린다. */
export function textOf(doc: XmlDoc, inner: string): string {
  const parts = inner.split(MARK);
  let out = "";
  parts.forEach((part, i) => {
    if (i % 2 === 1) out += doc.cdata[Number(part)] ?? "";
    else out += decodeEntities(part.replace(/<[^>]*>/g, ""));
  });
  return out.trim();
}

export type XmlElement = { attrs: string; inner: string };

/** 이름이 정확히 tag 인 요소(중첩되지 않는 것)를 모두 찾는다. */
export function elements(source: string, tag: string): XmlElement[] {
  const re = new RegExp(
    `<${tag}(\\s[^>]*)?(?:/>|>([\\s\\S]*?)</${tag}\\s*>)`,
    "g",
  );
  const out: XmlElement[] = [];
  for (const m of source.matchAll(re))
    out.push({ attrs: m[1] ?? "", inner: m[2] ?? "" });
  return out;
}

/** 첫 번째 하위 요소의 글자(없으면 "") */
export function childText(doc: XmlDoc, inner: string, tag: string): string {
  const found = elements(inner, tag)[0];
  return found ? textOf(doc, found.inner) : "";
}

export function attr(attrs: string, name: string): string {
  const m = attrs.match(
    new RegExp(`(?:^|\\s)${name}\\s*=\\s*("([^"]*)"|'([^']*)')`),
  );
  return m ? decodeEntities(m[2] ?? m[3] ?? "").trim() : "";
}
