import { z } from "zod";

export type Quarter = {
  start: string; // YYYY-MM-01
  end: string;
  key: string; // 2026-Q4
  label: string; // 2026년 4분기
};

function lastDay(year: number, month: number): number {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

export function quarterOf(year: number, q: number): Quarter {
  const month = (q - 1) * 3 + 1;
  const endMonth = month + 2;
  const pad = (n: number) => String(n).padStart(2, "0");
  return {
    start: `${year}-${pad(month)}-01`,
    end: `${year}-${pad(endMonth)}-${pad(lastDay(year, endMonth))}`,
    key: `${year}-Q${q}`,
    label: `${year}년 ${q}분기`,
  };
}

/** 오늘(YYYY-MM-DD, 한국 시간)이 속한 분기부터 과거로 count 개 */
export function recentQuarters(today: string, count = 8): Quarter[] {
  const [y = 1970, m = 1] = today.split("-").map(Number);
  let year = y;
  let q = Math.floor((m - 1) / 3) + 1;
  const out: Quarter[] = [];
  for (let i = 0; i < count; i++) {
    out.push(quarterOf(year, q));
    q -= 1;
    if (q === 0) {
      q = 4;
      year -= 1;
    }
  }
  return out;
}

export function quarterFromStart(start: string): Quarter | null {
  const match = /^(\d{4})-(01|04|07|10)-01$/.exec(start);
  if (!match) return null;
  return quarterOf(Number(match[1]), (Number(match[2]) - 1) / 3 + 1);
}

export const requestSchema = z.object({
  periodStart: z
    .string()
    .regex(/^\d{4}-(01|04|07|10)-01$/, "분기를 골라 주세요."),
});

export const quarterlyFormatSchema = z.enum(["docx", "pdf"]);
export type QuarterlyFormat = z.infer<typeof quarterlyFormatSchema>;

export function quarterlyFileName(
  key: string,
  format: QuarterlyFormat,
): string {
  return `조치결과보고서_${key}.${format}`;
}
