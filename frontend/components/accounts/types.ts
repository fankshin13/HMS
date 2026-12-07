export type AccountRow = {
  id: string;
  username: string;
  name: string;
  email: string;
  role: "owner" | "operator" | "viewer";
  status: "active" | "invited" | "suspended";
  locked: boolean;
  lockReason: "failed_attempts" | "inactive" | null;
  failedLoginCount: number;
  mustChangePassword: boolean;
  passwordChangedAt: string | null;
  mfaEnabled: boolean;
  lastLoginAt: string | null;
  isSelf: boolean;
};
