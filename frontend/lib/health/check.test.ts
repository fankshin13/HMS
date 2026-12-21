import { describe, expect, it } from "vitest";
import { checkHealth } from "./check";

function fetcherFrom(statuses: Record<string, number | "error">) {
  const calls: { url: string; apikey: string | null }[] = [];
  const fetcher = async (url: string, init: RequestInit) => {
    calls.push({ url, apikey: new Headers(init.headers).get("apikey") });
    const path = new URL(url).pathname;
    const status = statuses[path];
    if (status === undefined || status === "error")
      throw new Error("연결 실패");
    return new Response(null, { status });
  };
  return { fetcher, calls };
}

const OK = {
  "/auth/v1/health": 200,
  "/rest/v1/": 200,
  "/storage/v1/status": 200,
};

describe("checkHealth", () => {
  it("모두 정상이면 ok", async () => {
    const { fetcher, calls } = fetcherFrom(OK);
    const report = await checkHealth("http://gw:8000/", "anon-key", fetcher);
    expect(report).toEqual({
      status: "ok",
      services: { auth: "up", database: "up", storage: "up" },
    });
    expect(calls.map((c) => c.url).sort()).toEqual([
      "http://gw:8000/auth/v1/health",
      "http://gw:8000/rest/v1/",
      "http://gw:8000/storage/v1/status",
    ]);
    expect(calls.every((c) => c.apikey === "anon-key")).toBe(true);
  });

  it("PostgREST 가 4xx 를 돌려줘도 DB 는 닿은 것으로 본다", async () => {
    const { fetcher } = fetcherFrom({ ...OK, "/rest/v1/": 401 });
    const report = await checkHealth("http://gw:8000", "k", fetcher);
    expect(report.services.database).toBe("up");
  });

  it("DB 연결 실패(503)·연결 거부는 degraded", async () => {
    const { fetcher } = fetcherFrom({
      ...OK,
      "/rest/v1/": 503,
      "/storage/v1/status": "error",
    });
    const report = await checkHealth("http://gw:8000", "k", fetcher);
    expect(report).toEqual({
      status: "degraded",
      services: { auth: "up", database: "down", storage: "down" },
    });
  });

  it("응답에 주소·키를 담지 않는다", async () => {
    const { fetcher } = fetcherFrom({});
    const report = await checkHealth(
      "http://secret-host:8000",
      "secret-key",
      fetcher,
    );
    const text = JSON.stringify(report);
    expect(text).not.toContain("secret");
  });
});
