// 서비스 상태 확인(공개). Supabase 구성 요소에 서버에서 요청해 살아 있는지만 본다.
// 응답에는 서비스 이름과 up/down 만 담는다(주소·키·오류 원문을 내보내지 않는다).

export type ServiceState = "up" | "down";
export type HealthReport = {
  status: "ok" | "degraded";
  services: {
    auth: ServiceState;
    database: ServiceState;
    storage: ServiceState;
  };
};

type Fetcher = (input: string, init: RequestInit) => Promise<Response>;

const TIMEOUT_MS = 3000;

// database: PostgREST 는 DB 에 연결하지 못하면 503 을 돌려준다. 5xx 가 아니면 DB 에 닿은 것이다.
const PROBES = {
  auth: { path: "/auth/v1/health", up: (s: number) => s === 200 },
  database: { path: "/rest/v1/", up: (s: number) => s < 500 },
  storage: { path: "/storage/v1/status", up: (s: number) => s === 200 },
} as const;

async function probe(
  fetcher: Fetcher,
  url: string,
  apiKey: string,
  up: (status: number) => boolean,
): Promise<ServiceState> {
  try {
    const res = await fetcher(url, {
      headers: { apikey: apiKey },
      cache: "no-store",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    return up(res.status) ? "up" : "down";
  } catch {
    // 연결 거부·시간 초과는 그 서비스가 down 이라는 결과 자체다(호출한 쪽에 503 으로 드러난다).
    return "down";
  }
}

export async function checkHealth(
  baseUrl: string,
  apiKey: string,
  fetcher: Fetcher = fetch,
): Promise<HealthReport> {
  const base = baseUrl.replace(/\/+$/, "");
  const run = (name: keyof typeof PROBES) =>
    probe(fetcher, base + PROBES[name].path, apiKey, PROBES[name].up);
  const [auth, database, storage] = await Promise.all([
    run("auth"),
    run("database"),
    run("storage"),
  ]);
  const services = { auth, database, storage };
  const ok = Object.values(services).every((s) => s === "up");
  return { status: ok ? "ok" : "degraded", services };
}
