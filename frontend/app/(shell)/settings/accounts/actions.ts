"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { USERNAME_PATTERN } from "@/lib/auth/password-policy";
import { temporaryPassword } from "@/lib/auth/password-secrets";
import { createAdminClient } from "@/lib/supabase/admin";
import { createClient, getAuthUserId } from "@/lib/supabase/server";

export type AccountActionState =
  | { status: "idle" }
  | { status: "error"; message: string }
  | { status: "done"; message: string }
  | {
      status: "password";
      message: string;
      username: string;
      temporaryPassword: string;
    };

// DB 함수가 사용자에게 보여줄 문구로 올리는 오류 코드
const USER_FACING = new Set(["22023", "23505", "23514", "42501", "P0002"]);
const FAILED: AccountActionState = {
  status: "error",
  message: "처리하지 못했습니다. 잠시 후 다시 시도해 주세요.",
};
const BAN_FOREVER = "876000h"; // 약 100년: 정지 해제 전까지 Auth 로그인·토큰 갱신 차단

function dbFailure(
  where: string,
  error: { code: string; message: string },
): AccountActionState {
  if (USER_FACING.has(error.code))
    return { status: "error", message: error.message };
  console.error(where, error.code);
  return FAILED;
}

/** 요청자(2차 인증을 마친 세션)의 Auth ID. 소유자 여부는 각 DB 함수가 p_actor 로 다시 확인한다. */
async function actor(): Promise<string | null> {
  return getAuthUserId(await createClient());
}

const DENIED: AccountActionState = {
  status: "error",
  message: "로그인이 만료되었습니다. 다시 로그인해 주세요.",
};

const roleSchema = z.enum(["owner", "operator", "viewer"]);
const createSchema = z.object({
  username: z
    .string()
    .trim()
    .toLowerCase()
    .regex(
      USERNAME_PATTERN,
      "아이디는 영문 소문자로 시작하는 3~30자(영문 소문자·숫자·.·_·-)로 입력해 주세요.",
    ),
  name: z.string().trim().min(1, "이름을 입력해 주세요.").max(100),
  email: z
    .string()
    .trim()
    .toLowerCase()
    .email("이메일 주소 형식을 확인해 주세요.")
    .max(255),
  role: roleSchema,
});

/** 계정 생성: DB 행 → Auth 계정(임시 비밀번호, 이메일 확인 완료) → 연결. 임시 비밀번호는 이번 응답에만 보인다. */
export async function createAccount(
  _prev: AccountActionState,
  formData: FormData,
): Promise<AccountActionState> {
  const parsed = createSchema.safeParse(Object.fromEntries(formData));
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const me = await actor();
  if (!me) return DENIED;
  const v = parsed.data;
  const admin = createAdminClient();

  const { data: userId, error } = await admin.rpc("account_create", {
    p_actor: me,
    p_username: v.username,
    p_name: v.name,
    p_email: v.email,
    p_role: v.role,
  });
  if (error) return dbFailure("계정 생성 실패", error);

  const password = temporaryPassword();
  const { data: created, error: authError } = await admin.auth.admin.createUser(
    {
      email: v.email,
      password,
      email_confirm: true,
    },
  );
  if (authError || !created.user) {
    const { error: discardError } = await admin.rpc("account_discard", {
      p_actor: me,
      p_user_id: userId,
    });
    if (discardError) console.error("미완료 계정 정리 실패", discardError.code);
    if (authError?.code === "email_exists")
      return {
        status: "error",
        message:
          "이 이메일로 이미 로그인 계정이 있습니다. 다른 이메일을 쓰거나 관리자에게 문의해 주세요.",
      };
    console.error("Auth 계정 생성 실패", authError?.code ?? authError?.status);
    return FAILED;
  }

  const { error: linkError } = await admin.rpc("account_link", {
    p_actor: me,
    p_user_id: userId,
    p_auth_user_id: created.user.id,
  });
  if (linkError) {
    await admin.auth.admin.deleteUser(created.user.id);
    await admin.rpc("account_discard", { p_actor: me, p_user_id: userId });
    return dbFailure("계정 연결 실패", linkError);
  }
  revalidatePath("/settings/accounts");
  return {
    status: "password",
    message: "계정을 만들었습니다.",
    username: v.username,
    temporaryPassword: password,
  };
}

const updateSchema = createSchema.omit({ username: true }).extend({
  userId: z.string().uuid(),
  previousEmail: z.string().trim().toLowerCase().max(255),
});

/** 이름·이메일·권한 변경. 이메일이 바뀌면 로그인 계정 이메일도 함께 바꾼다. */
export async function updateAccount(
  _prev: AccountActionState,
  formData: FormData,
): Promise<AccountActionState> {
  const parsed = updateSchema.safeParse(Object.fromEntries(formData));
  if (!parsed.success)
    return {
      status: "error",
      message: parsed.error.issues[0]?.message ?? "입력값을 확인해 주세요.",
    };
  const me = await actor();
  if (!me) return DENIED;
  const v = parsed.data;
  const admin = createAdminClient();

  const { data: authUserId, error } = await admin.rpc("account_update", {
    p_actor: me,
    p_user_id: v.userId,
    p_name: v.name,
    p_email: v.email,
    p_role: v.role,
  });
  if (error) return dbFailure("계정 수정 실패", error);

  if (v.email !== v.previousEmail && authUserId) {
    const { error: authError } = await admin.auth.admin.updateUserById(
      authUserId,
      { email: v.email, email_confirm: true },
    );
    if (authError) {
      console.error(
        "로그인 이메일 변경 실패",
        authError.code ?? authError.status,
      );
      revalidatePath("/settings/accounts");
      return {
        status: "error",
        message:
          authError.code === "email_exists"
            ? "이름·권한은 저장했지만, 이 이메일은 다른 로그인 계정이 쓰고 있어 로그인 이메일은 바꾸지 못했습니다. 이메일을 원래대로 되돌려 주세요."
            : "이름·권한은 저장했지만 로그인 이메일은 바꾸지 못했습니다. 이메일을 원래대로 되돌린 뒤 다시 시도해 주세요.",
      };
    }
  }
  revalidatePath("/settings/accounts");
  return { status: "done", message: "저장했습니다." };
}

const targetSchema = z.object({ userId: z.string().uuid() });

function target(formData: FormData) {
  return targetSchema.safeParse({ userId: formData.get("userId") });
}

/** 비밀번호 초기화: 새 임시 비밀번호를 발급하고 다음 로그인 때 변경하게 한다. 잠금도 함께 풀린다. */
export async function resetAccountPassword(
  _prev: AccountActionState,
  formData: FormData,
): Promise<AccountActionState> {
  const parsed = target(formData);
  if (!parsed.success) return FAILED;
  const me = await actor();
  if (!me) return DENIED;
  const admin = createAdminClient();
  const { data: authUserId, error } = await admin.rpc(
    "account_reset_password",
    {
      p_actor: me,
      p_user_id: parsed.data.userId,
    },
  );
  if (error) return dbFailure("비밀번호 초기화 실패", error);
  const password = temporaryPassword();
  const { error: authError } = await admin.auth.admin.updateUserById(
    authUserId,
    { password },
  );
  if (authError) {
    console.error(
      "임시 비밀번호 설정 실패",
      authError.code ?? authError.status,
    );
    return FAILED;
  }
  revalidatePath("/settings/accounts");
  return {
    status: "password",
    message: "임시 비밀번호를 발급했습니다.",
    username: String(formData.get("username") ?? ""),
    temporaryPassword: password,
  };
}

export async function unlockAccount(
  _prev: AccountActionState,
  formData: FormData,
): Promise<AccountActionState> {
  const parsed = target(formData);
  if (!parsed.success) return FAILED;
  const me = await actor();
  if (!me) return DENIED;
  const { error } = await createAdminClient().rpc("account_unlock", {
    p_actor: me,
    p_user_id: parsed.data.userId,
  });
  if (error) return dbFailure("잠금 해제 실패", error);
  revalidatePath("/settings/accounts");
  return { status: "done", message: "잠금을 해제했습니다." };
}

/** 정지·재개. 정지하면 Auth 로그인과 세션 갱신도 막는다. */
export async function setAccountActive(
  _prev: AccountActionState,
  formData: FormData,
): Promise<AccountActionState> {
  const parsed = target(formData);
  if (!parsed.success) return FAILED;
  const active = formData.get("active") === "true";
  const me = await actor();
  if (!me) return DENIED;
  const admin = createAdminClient();
  const { data: authUserId, error } = await admin.rpc("account_set_active", {
    p_actor: me,
    p_user_id: parsed.data.userId,
    p_active: active,
  });
  if (error) return dbFailure("계정 정지·재개 실패", error);
  const { error: authError } = await admin.auth.admin.updateUserById(
    authUserId,
    { ban_duration: active ? "none" : BAN_FOREVER },
  );
  if (authError) {
    console.error("로그인 차단 설정 실패", authError.code ?? authError.status);
    revalidatePath("/settings/accounts");
    return {
      status: "error",
      message: active
        ? "계정은 재개했지만 로그인 차단을 풀지 못했습니다. 잠시 후 다시 시도해 주세요."
        : "계정은 정지했지만(업무 화면 접근 차단) 로그인 차단은 설정하지 못했습니다. 잠시 후 다시 시도해 주세요.",
    };
  }
  revalidatePath("/settings/accounts");
  return {
    status: "done",
    message: active ? "계정을 재개했습니다." : "계정을 정지했습니다.",
  };
}

/** 2차 인증 초기화: 등록된 OTP 를 모두 지워 다음 로그인 때 다시 등록하게 한다. */
export async function resetAccountMfa(
  _prev: AccountActionState,
  formData: FormData,
): Promise<AccountActionState> {
  const parsed = target(formData);
  if (!parsed.success) return FAILED;
  const me = await actor();
  if (!me) return DENIED;
  const admin = createAdminClient();
  const { data: authUserId, error } = await admin.rpc("account_reset_mfa", {
    p_actor: me,
    p_user_id: parsed.data.userId,
  });
  if (error) return dbFailure("2차 인증 초기화 실패", error);
  const { data: factors, error: listError } =
    await admin.auth.admin.mfa.listFactors({ userId: authUserId });
  if (listError) {
    console.error(
      "2차 인증 목록 조회 실패",
      listError.code ?? listError.status,
    );
    return FAILED;
  }
  for (const factor of factors.factors) {
    const { error: deleteError } = await admin.auth.admin.mfa.deleteFactor({
      id: factor.id,
      userId: authUserId,
    });
    if (deleteError) {
      console.error(
        "2차 인증 삭제 실패",
        deleteError.code ?? deleteError.status,
      );
      return FAILED;
    }
  }
  revalidatePath("/settings/accounts");
  return {
    status: "done",
    message:
      "2차 인증을 초기화했습니다. 다음 로그인 때 OTP 앱을 다시 등록합니다.",
  };
}
