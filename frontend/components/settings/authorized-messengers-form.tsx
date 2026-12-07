"use client";

import { LoaderCircle, Trash2 } from "lucide-react";
import { useActionState } from "react";
import {
  type MessengerState,
  addAuthorizedMessenger,
  removeAuthorizedMessenger,
} from "@/app/(shell)/settings/messengers/actions";
import { buttonStyles } from "@/components/common/button-styles";
import { inputStyles, labelStyles } from "@/components/common/form-styles";
import { MAX_MESSENGERS } from "@/lib/authorized-messengers/model";

const initial: MessengerState = { status: "idle", message: "" };

export type AuthorizedMessenger = {
  id: string;
  name: string;
  createdAt: string;
};

function Status({ state }: { state: MessengerState }) {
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

function RemoveButton({ item }: { item: AuthorizedMessenger }) {
  const [state, action, pending] = useActionState(
    removeAuthorizedMessenger,
    initial,
  );
  return (
    <form action={action} className="flex items-center gap-2">
      <input type="hidden" name="id" value={item.id} />
      <button
        type="submit"
        className={buttonStyles.secondary}
        disabled={pending}
        aria-label={`${item.name} 삭제`}
      >
        {pending ? (
          <LoaderCircle
            aria-hidden="true"
            className="size-4 motion-safe:animate-spin"
          />
        ) : (
          <Trash2 aria-hidden="true" className="size-4" />
        )}
        삭제
      </button>
      {state.status === "error" ? <Status state={state} /> : null}
    </form>
  );
}

/** 인가 메신저 목록과 추가 양식 */
export function AuthorizedMessengersForm({
  items,
}: {
  items: AuthorizedMessenger[];
}) {
  const [state, action, pending] = useActionState(
    addAuthorizedMessenger,
    initial,
  );
  const full = items.length >= MAX_MESSENGERS;
  return (
    <div className="flex flex-col gap-6">
      <form action={action} className="flex flex-col gap-2">
        <label className="flex flex-col gap-1">
          <span className={labelStyles}>메신저 이름</span>
          <div className="flex flex-wrap gap-2">
            <input
              name="name"
              required
              maxLength={60}
              placeholder="예: Teams"
              className={`${inputStyles} min-w-0 flex-1`}
            />
            <button
              type="submit"
              className={buttonStyles.primary}
              disabled={pending || full}
            >
              {pending ? (
                <LoaderCircle
                  aria-hidden="true"
                  className="size-4 motion-safe:animate-spin"
                />
              ) : null}
              추가
            </button>
          </div>
          <span className="text-caption text-muted-foreground">
            설치 프로그램 이름에 이 이름이 들어 있으면 인가 메신저로 봅니다.
            대소문자·공백·기호는 무시합니다(예: Teams → MSTeams,
            Microsoft_Teams). 영문·숫자·한글 기준 3자 이상, 최대{" "}
            {MAX_MESSENGERS}개.
          </span>
        </label>
        <Status state={state} />
      </form>

      <section className="flex flex-col gap-2">
        <h2 className="text-h3">등록된 인가 메신저 ({items.length})</h2>
        {items.length === 0 ? (
          <p className="text-body text-muted-foreground">
            등록된 메신저가 없습니다. 업무용 메신저는 모두 &lsquo;기관 인가 여부
            담당자 확인&rsquo;으로 표시됩니다.
          </p>
        ) : (
          <ul className="divide-y divide-border rounded-md border border-border bg-card">
            {items.map((item) => (
              <li
                key={item.id}
                className="flex flex-wrap items-center justify-between gap-2 p-3"
              >
                <div className="flex flex-col">
                  <span className="font-medium">{item.name}</span>
                  <span className="text-caption text-muted-foreground">
                    등록 {item.createdAt}
                  </span>
                </div>
                <RemoveButton item={item} />
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
