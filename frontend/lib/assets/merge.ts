import { z } from "zod";

export const mergeRequestSchema = z
  .object({
    sourceId: z.string().uuid(),
    targetId: z.string().uuid(),
  })
  .refine((v) => v.sourceId !== v.targetId, {
    message: "서로 다른 두 자산을 골라 주세요.",
  });
export type MergeRequest = z.infer<typeof mergeRequestSchema>;

export const mergeResultSchema = z.object({
  applied: z.boolean(),
  source_hostname: z.string(),
  target_hostname: z.string(),
  results_moved: z.number().int(),
  logs_moved: z.number().int(),
  tasks_moved: z.number().int(),
  tasks_merged: z.number().int(),
});
export type MergeResult = z.infer<typeof mergeResultSchema>;

export type MergeAsset = {
  id: string;
  hostname: string;
  osType: string;
  ip: string | null;
  label: string | null;
  lastAssessedAt: string | null;
  registered: boolean;
};

/** 같은 종류·같은 IP 인 자산 묶음(합치기 후보). 2건 이상인 묶음만. */
export function sameIpGroups(assets: MergeAsset[]): MergeAsset[][] {
  const groups = new Map<string, MergeAsset[]>();
  for (const a of assets) {
    if (!a.ip) continue;
    const key = `${a.osType}|${a.ip}`;
    groups.set(key, [...(groups.get(key) ?? []), a]);
  }
  return [...groups.values()]
    .filter((g) => g.length > 1)
    .map((g) =>
      // 대장에 등록된 자산·최근 진단된 자산을 앞에(남길 자산 후보)
      [...g].sort(
        (x, y) =>
          Number(y.registered) - Number(x.registered) ||
          (y.lastAssessedAt ?? "").localeCompare(x.lastAssessedAt ?? "") ||
          x.hostname.localeCompare(y.hostname),
      ),
    );
}

export function mergeErrorMessage(code: string | undefined): string {
  switch (code) {
    case "42501":
      return "자산 합치기는 워크스페이스 소유자만 할 수 있습니다.";
    case "22023":
      return "같은 종류의 서로 다른 두 자산만 합칠 수 있습니다.";
    case "55000":
      return "두 자산이 같은 진단 차수에 함께 들어 있어 합칠 수 없습니다. 실제로 다른 자산인지 확인해 주세요.";
    case "P0002":
      return "자산을 찾을 수 없습니다. 목록을 새로 고쳐 주세요.";
    default:
      return "처리하지 못했습니다. 다시 시도해 주세요.";
  }
}
