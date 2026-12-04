import { useEffect, useState, type ButtonHTMLAttributes, type ReactNode } from "react";

interface TacticalButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "default" | "primary" | "danger" | "amber" | "teal";
  pixelTrail?: boolean;
  children: ReactNode;
}

export function TacticalButton({
  variant = "default",
  pixelTrail = false,
  className = "",
  onClick,
  children,
  ...rest
}: TacticalButtonProps) {
  const [pulsing, setPulsing] = useState(false);

  useEffect(() => {
    if (!pulsing) return;
    const id = window.setTimeout(() => setPulsing(false), 320);
    return () => window.clearTimeout(id);
  }, [pulsing]);

  const variantClass =
    variant === "primary"
      ? "tl-btn-primary"
      : variant === "danger"
        ? "tl-btn-danger"
        : variant === "amber"
          ? "tl-btn-amber"
          : variant === "teal"
            ? "tl-btn-teal"
            : "";

  return (
    <button
      type="button"
      {...rest}
      data-pulse={pulsing ? "true" : undefined}
      className={`tl-btn ${variantClass} ${className}`.trim()}
      onClick={(e) => {
        setPulsing(true);
        onClick?.(e);
      }}
    >
      <span>{children}</span>
      {pixelTrail ? (
        <span className="tl-pixel-trail" aria-hidden="true">
          <span />
          <span />
          <span />
          <span />
        </span>
      ) : null}
    </button>
  );
}
