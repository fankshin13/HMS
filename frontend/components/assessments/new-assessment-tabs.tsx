import Link from "next/link";

const TABS = [
  {
    key: "script",
    href: "/assessments/new",
    label: "스크립트 결과 업로드",
  },
  {
    key: "web",
    href: "/assessments/new/web",
    label: "웹 취약점 점검(화면 입력)",
  },
] as const;

/** 신규 진단 방식 고르기: 스크립트 결과 파일 업로드 / 웹 취약점 화면 입력 */
export function NewAssessmentTabs({ active }: { active: "script" | "web" }) {
  return (
    <nav
      aria-label="진단 방식"
      className="mb-4 flex flex-wrap gap-2 border-b border-border"
    >
      {TABS.map((tab) => {
        const current = tab.key === active;
        return (
          <Link
            key={tab.key}
            href={tab.href}
            aria-current={current ? "page" : undefined}
            className={`-mb-px inline-flex min-h-11 items-center border-b-2 px-3 text-body ${
              current
                ? "border-primary font-semibold"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            {tab.label}
          </Link>
        );
      })}
    </nav>
  );
}
