"use client";

import { LoaderCircle } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { z } from "zod";
import { buttonStyles } from "@/components/common/button-styles";

const errorSchema = z.object({ error: z.object({ message: z.string() }) });

/** 분기 보고서 생성(다시 생성) 버튼 */
export function GenerateQuarterly({
  periodStart,
  label,
  regenerate,
}: {
  periodStart: string;
  label: string;
  regenerate: boolean;
}) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  return (
    <div className="flex flex-col items-start gap-1">
      <button
        type="button"
        className={regenerate ? buttonStyles.secondary : buttonStyles.primary}
        disabled={pending}
        aria-label={`${label} 조치 결과 보고서 ${regenerate ? "다시 만들기" : "만들기"}`}
        onClick={async () => {
          setPending(true);
          setError("");
          try {
            const response = await fetch("/api/remediation/quarterly", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ periodStart }),
            });
            if (!response.ok) {
              const body = errorSchema.safeParse(
                await response.json().catch(() => null),
              );
              setError(
                body.success ? body.data.error.message : "요청하지 못했습니다.",
              );
              return;
            }
            router.refresh();
          } catch {
            setError("네트워크 오류로 요청하지 못했습니다.");
          } finally {
            setPending(false);
          }
        }}
      >
        {pending && (
          <LoaderCircle
            aria-hidden="true"
            className="size-4 motion-safe:animate-spin"
          />
        )}
        {regenerate ? "다시 만들기" : "보고서 만들기"}
      </button>
      {error && (
        <p role="alert" className="text-caption text-status-danger">
          {error}
        </p>
      )}
    </div>
  );
}

/** 조판 중인 보고서가 있으면 3초마다 화면을 새로 고친다 */
export function QuarterlyPoller({ active }: { active: boolean }) {
  const router = useRouter();
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => router.refresh(), 3000);
    return () => window.clearInterval(timer);
  }, [active, router]);
  return null;
}
