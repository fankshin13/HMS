/** 접속 IP 허용 목록(CIDR). 사내 전용 운영 시 ALLOWED_CLIENT_CIDRS 로 켠다(비우면 끔). */

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = value * 256 + n;
  }
  return value;
}

/** "10.0.0.0/8, 203.0.113.7" 같은 목록을 해석한다. 잘못된 항목은 버린다. */
export function parseCidrs(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .filter((entry) => {
      const [ip = "", bits] = entry.split("/");
      if (ip.includes(":")) return bits === undefined || /^\d{1,3}$/.test(bits);
      if (ipv4ToInt(ip) === null) return false;
      return (
        bits === undefined || (/^\d{1,2}$/.test(bits) && Number(bits) <= 32)
      );
    });
}

/** IPv4 는 CIDR, IPv6 는 주소 일치(소문자 비교)로 판단한다. "::ffff:1.2.3.4" 는 IPv4 로 본다. */
export function ipAllowed(ip: string | null, cidrs: string[]): boolean {
  if (cidrs.length === 0) return true;
  if (!ip) return false;
  const address = ip
    .trim()
    .toLowerCase()
    .replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/, "$1");
  const v4 = ipv4ToInt(address);
  return cidrs.some((entry) => {
    const [base = "", bitsText] = entry.toLowerCase().split("/");
    if (v4 === null || base.includes(":")) return base === address;
    const baseInt = ipv4ToInt(base);
    if (baseInt === null) return false;
    const bits = bitsText === undefined ? 32 : Number(bitsText);
    const block = 2 ** (32 - bits);
    return Math.floor(v4 / block) === Math.floor(baseInt / block);
  });
}

/** 요청의 접속 IP: Fly 앞단이 넣는 Fly-Client-IP → X-Forwarded-For 첫 값 → X-Real-IP */
export function requestIp(headers: Headers): string | null {
  return (
    headers.get("fly-client-ip") ??
    headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    headers.get("x-real-ip") ??
    null
  );
}
