import type { ReactNode } from "react";

export function AuthCard({
  icon,
  title,
  children,
}: {
  icon: ReactNode;
  title: string;
  children: ReactNode;
}) {
  return (
    <section className="flex w-full max-w-sm flex-col items-center gap-4 rounded-md border border-border bg-card p-6 text-center">
      {icon}
      <h1 className="text-h2">{title}</h1>
      {children}
    </section>
  );
}
