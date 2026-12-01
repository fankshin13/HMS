"use client";

import { LoaderCircle } from "lucide-react";
import { useActionState, useState } from "react";
import {
  type ReportSettingsState,
  saveReportSettings,
  updateReportLogo,
} from "@/app/(shell)/settings/report/actions";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import {
  CLASSIFICATION_PRESETS,
  MAX_LOGO_BYTES,
  previewLines,
} from "@/lib/report-settings/model";

const initial: ReportSettingsState = { status: "idle", message: "" };

function Status({ state }: { state: ReportSettingsState }) {
  return (
    <p
      role="status"
      aria-live="polite"
      className={`text-body ${state.status === "error" ? "text-status-danger" : "text-status-safe"}`}
    >
      {state.message}
    </p>
  );
}

function Spinner({ show }: { show: boolean }) {
  return show ? (
    <LoaderCircle
      aria-hidden="true"
      className="size-4 motion-safe:animate-spin"
    />
  ) : null;
}

/** 회사명·보안등급. 입력하는 동안 머리글·바닥글 미리보기를 보여 준다. */
export function ReportSettingsForm({
  workspaceName,
  values,
}: {
  workspaceName: string;
  values: { companyName: string; classification: string };
}) {
  const [state, action, pending] = useActionState(saveReportSettings, initial);
  const [draft, setDraft] = useState(values);
  const preview = previewLines(
    draft.companyName,
    draft.classification,
    workspaceName,
  );
  return (
    <form action={action} className="flex flex-col gap-4">
      <h2 className="text-h3">회사명·보안등급</h2>
      <label className="flex flex-col gap-1">
        <span className={labelStyles}>회사명</span>
        <input
          name="companyName"
          maxLength={100}
          value={draft.companyName}
          placeholder={workspaceName}
          onChange={(e) => setDraft({ ...draft, companyName: e.target.value })}
          className={inputStyles}
        />
        <span className="text-caption text-muted-foreground">
          비워 두면 워크스페이스 이름({workspaceName})을 씁니다.
        </span>
      </label>
      <label className="flex flex-col gap-1">
        <span className={labelStyles}>보안등급 문구</span>
        <input
          name="classification"
          maxLength={30}
          list="classification-presets"
          value={draft.classification}
          onChange={(e) =>
            setDraft({ ...draft, classification: e.target.value })
          }
          className={inputStyles}
        />
        <datalist id="classification-presets">
          {CLASSIFICATION_PRESETS.map((p) => (
            <option key={p} value={p} />
          ))}
        </datalist>
        <span className="text-caption text-muted-foreground">
          표지 오른쪽 위와 바닥글에 들어갑니다. 비워 두면 넣지 않습니다.
        </span>
      </label>
      <div className="rounded-md border border-border bg-card p-3 text-body">
        <p className="font-medium">미리보기</p>
        <dl className="mt-1 grid grid-cols-[5rem_1fr] gap-x-3 gap-y-1 text-muted-foreground">
          <dt>표지</dt>
          <dd>회사: {preview.company}</dd>
          <dt>머리글</dt>
          <dd>{preview.header}</dd>
          <dt>바닥글</dt>
          <dd>{preview.footer}</dd>
        </dl>
      </div>
      <div className="flex flex-col items-start gap-2">
        <button
          type="submit"
          className={buttonStyles.primary}
          disabled={pending}
        >
          <Spinner show={pending} />
          저장
        </button>
        <Status state={state} />
      </div>
    </form>
  );
}

/** 표지 로고 올리기·지우기 */
export function ReportLogoForm({ logoUrl }: { logoUrl: string | null }) {
  const [state, action, pending] = useActionState(updateReportLogo, initial);
  return (
    <form action={action} className="flex flex-col gap-4">
      <h2 className="text-h3">표지 로고</h2>
      {logoUrl ? (
        <div className="flex items-center gap-4 rounded-md border border-border bg-card p-3">
          {/* eslint-disable-next-line @next/next/no-img-element -- 서버가 만든 data URL 미리보기 */}
          <img
            src={logoUrl}
            alt="현재 표지 로고"
            className="max-h-16 max-w-48 object-contain"
          />
          <button
            type="submit"
            name="intent"
            value="remove"
            className={buttonStyles.secondary}
            disabled={pending}
          >
            로고 지우기
          </button>
        </div>
      ) : (
        <p className="text-body text-muted-foreground">
          등록된 로고가 없습니다. 로고 없이 회사명만 표지에 들어갑니다.
        </p>
      )}
      <label className="flex flex-col gap-1">
        <span className={labelStyles}>
          {logoUrl ? "새 로고로 바꾸기" : "로고 올리기"}
        </span>
        <input
          type="file"
          name="logo"
          accept="image/png,image/jpeg"
          className="text-body"
        />
        <span className="text-caption text-muted-foreground">
          PNG·JPEG, {MAX_LOGO_BYTES / 1024}KB 이하. 표지 위쪽에 가로 6cm·세로
          3cm 안으로 맞춰 넣습니다. 배경이 투명한 PNG를 권장합니다.
        </span>
      </label>
      <div className="flex flex-col items-start gap-2">
        <button
          type="submit"
          name="intent"
          value="upload"
          className={buttonStyles.primary}
          disabled={pending}
        >
          <Spinner show={pending} />
          로고 저장
        </button>
        <Status state={state} />
      </div>
    </form>
  );
}
