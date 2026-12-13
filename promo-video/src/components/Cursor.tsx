import React from "react";
import { interpolate, useCurrentFrame } from "remotion";
import { CLAMP, theme } from "../theme";

export type CursorKey = readonly [frame: number, x: number, y: number];

/**
 * Clean, crisp human-eased pointer cursor with subtle organic arc & click compression ripple.
 * Modeled after the motion-broll tactile cursor craft.
 */
export const StudioCursor: React.FC<{
  readonly keys: readonly CursorKey[];
  readonly clicks?: readonly number[];
  readonly enterFrame?: number;
  readonly exitFrame?: number;
}> = ({ keys, clicks = [], enterFrame = 0, exitFrame = 9999 }) => {
  const frame = useCurrentFrame();

  if (keys.length === 0) return null;

  let x = keys[0][1];
  let y = keys[0][2];

  for (let i = 0; i < keys.length - 1; i++) {
    const [f0, x0, y0] = keys[i];
    const [f1, x1, y1] = keys[i + 1];
    if (frame >= f0 && frame <= f1) {
      const t = interpolate(frame, [f0, f1], [0, 1], {
        easing: theme.ease.cursor,
        ...CLAMP,
      });
      // Slight natural human bow arc during long pointer sweeps
      const dist = Math.hypot(x1 - x0, y1 - y0);
      const arc = dist > 80 ? Math.sin(t * Math.PI) * Math.min(26, dist * 0.08) : 0;
      x = x0 + (x1 - x0) * t;
      y = y0 + (y1 - y0) * t + arc;
      break;
    } else if (frame > f1) {
      x = x1;
      y = y1;
    }
  }

  // Tactile click compression + subtle ring ripple
  let pressScale = 1;
  let ringProgress = -1;
  for (const cf of clicks) {
    if (frame >= cf - 2 && frame <= cf + 6) {
      pressScale = interpolate(frame, [cf - 2, cf + 1, cf + 6], [1, 0.84, 1], {
        easing: theme.ease.out,
        ...CLAMP,
      });
    }
    if (frame >= cf && frame <= cf + 14) {
      ringProgress = interpolate(frame, [cf, cf + 14], [0, 1], {
        easing: theme.ease.out,
        ...CLAMP,
      });
    }
  }

  const opacity =
    interpolate(frame, [enterFrame, enterFrame + 8], [0, 1], {
      easing: theme.ease.out,
      ...CLAMP,
    }) *
    interpolate(frame, [exitFrame - 8, exitFrame], [1, 0], {
      easing: theme.ease.in,
      ...CLAMP,
    });

  return (
    <div
      style={{
        position: "absolute",
        left: 0,
        top: 0,
        transform: `translate3d(${x}px, ${y}px, 0)`,
        opacity,
        pointerEvents: "none",
        zIndex: 50,
      }}
    >
      {/* Subtle monochrome click ring */}
      {ringProgress >= 0 ? (
        <div
          style={{
            position: "absolute",
            left: -18,
            top: -18,
            width: 36,
            height: 36,
            borderRadius: "50%",
            border: "1.5px solid rgba(237, 239, 243, 0.7)",
            transform: `scale(${0.4 + ringProgress * 1.45})`,
            opacity: (1 - ringProgress) * 0.75,
          }}
        />
      ) : null}

      {/* Classic precision desktop pointer SVG */}
      <svg
        width={30}
        height={34}
        viewBox="0 0 24 28"
        fill="none"
        style={{
          transform: `scale(${pressScale})`,
          transformOrigin: "2px 2px",
          filter: "drop-shadow(0 4px 10px rgba(0, 0, 0, 0.38))",
        }}
      >
        <path
          d="M 2 2 L 2 22 L 7.4 16.8 L 11.2 25 L 14.3 23.6 L 10.6 15.5 L 18.2 15.5 Z"
          fill="#111317"
          stroke="#FFFFFF"
          strokeWidth="1.75"
          strokeLinejoin="round"
        />
      </svg>
    </div>
  );
};
