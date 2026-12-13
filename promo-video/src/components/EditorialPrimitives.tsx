import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { CLAMP, theme } from "../theme";

/**
 * Editorial masked-line text reveal.
 * Cleanly glides typography up from behind an invisible baseline clip — zero cartoon bounce, zero lone fade.
 */
export const MaskLine: React.FC<{
  readonly children: React.ReactNode;
  readonly delay?: number;
  readonly style?: React.CSSProperties;
}> = ({ children, delay = 0, style }) => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const p = spring({
    frame: frame - delay,
    fps,
    config: theme.spring.crisp,
  });

  const y = interpolate(p, [0, 1], [105, 0], {
    easing: theme.ease.out,
    ...CLAMP,
  });
  const opacity = interpolate(p, [0, 0.4], [0, 1], {
    easing: theme.ease.out,
    ...CLAMP,
  });

  return (
    <div style={{ overflow: "hidden", paddingBottom: "0.08em", marginBottom: "-0.08em" }}>
      <div
        style={{
          transform: `translate3d(0, ${y}%, 0)`,
          opacity,
          ...style,
        }}
      >
        {children}
      </div>
    </div>
  );
};

/**
 * Subtle multi-property motion entrance for UI surfaces and ledger rows.
 */
export const Reveal: React.FC<{
  readonly delay?: number;
  readonly y?: number;
  readonly x?: number;
  readonly scaleFrom?: number;
  readonly style?: React.CSSProperties;
  readonly children: React.ReactNode;
}> = ({ delay = 0, y = 20, x = 0, scaleFrom = 0.985, style, children }) => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const p = spring({
    frame: frame - delay,
    fps,
    config: theme.spring.morph,
  });

  const ty = interpolate(p, [0, 1], [y, 0], { easing: theme.ease.out, ...CLAMP });
  const tx = interpolate(p, [0, 1], [x, 0], { easing: theme.ease.out, ...CLAMP });
  const sc = interpolate(p, [0, 1], [scaleFrom, 1], { easing: theme.ease.out, ...CLAMP });
  const op = interpolate(p, [0, 0.55], [0, 1], { easing: theme.ease.out, ...CLAMP });

  return (
    <div
      style={{
        opacity: op,
        transform: `translate3d(${tx}px, ${ty}px, 0) scale(${sc})`,
        ...style,
      }}
    >
      {children}
    </div>
  );
};

/**
 * Tabular-nums animated metric counter.
 */
export const TabularCounter: React.FC<{
  readonly target: number;
  readonly from?: number;
  readonly delay?: number;
  readonly decimals?: number;
  readonly suffix?: string;
  readonly formatComma?: boolean;
  readonly style?: React.CSSProperties;
}> = ({
  target,
  from = 0,
  delay = 0,
  decimals = 0,
  suffix = "",
  formatComma = false,
  style,
}) => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const p = spring({
    frame: frame - delay,
    fps,
    config: theme.spring.counter,
  });

  const val = interpolate(p, [0, 1], [from, target], {
    easing: theme.ease.out,
    ...CLAMP,
  });
  const text = formatComma
    ? Math.round(val).toLocaleString("en-US")
    : val.toFixed(decimals);

  return (
    <span style={{ fontVariantNumeric: "tabular-nums", ...style }}>
      {text}
      {suffix}
    </span>
  );
};

/**
 * Minimalist geometric AegisWarp shield mark — exact vector path from ui/MainWindow.xaml.
 * Drawn as crisp hairline stroke (zero neon glow, zero radial gimmick rays).
 */
export const MinimalShield: React.FC<{
  readonly size?: number;
  readonly color?: string;
  readonly delay?: number;
  readonly strokeWidth?: number;
}> = ({
  size = 44,
  color = theme.colors.inkLight,
  delay = 0,
  strokeWidth = 1.25,
}) => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const draw = interpolate(frame, [delay, delay + Math.round(0.55 * fps)], [0, 1], {
    easing: theme.ease.out,
    ...CLAMP,
  });
  const perimeter = 46;

  return (
    <svg width={size} height={size * 1.06} viewBox="0 0 16 17" fill="none">
      <path
        d="M 8,1 L 14,3.4 L 14,8.2 C 14,11.6 11.4,14.2 8,15.5 C 4.6,14.2 2,11.6 2,8.2 L 2,3.4 Z"
        stroke={color}
        strokeWidth={strokeWidth}
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeDasharray={perimeter}
        strokeDashoffset={perimeter * (1 - draw)}
      />
    </svg>
  );
};
