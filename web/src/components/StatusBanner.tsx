import type { ReactNode } from "react";

export type BannerTone = "info" | "success" | "error" | "warning";

export interface StatusBannerProps {
  tone: BannerTone;
  title: string;
  children?: ReactNode;
}

export function StatusBanner({ tone, title, children }: StatusBannerProps): JSX.Element {
  return (
    <div
      className={`banner banner--${tone}`}
      role={tone === "error" ? "alert" : "status"}
      aria-live={tone === "error" ? "assertive" : "polite"}
    >
      <strong className="banner__title">{title}</strong>
      {children ? <div className="banner__body">{children}</div> : null}
    </div>
  );
}
