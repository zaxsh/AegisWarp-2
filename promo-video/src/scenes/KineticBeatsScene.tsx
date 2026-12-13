import React from "react";
import { AbsoluteFill, interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { MaskLine } from "../components/EditorialPrimitives";
import { StudioSurface } from "../components/Layers";
import { CLAMP, theme } from "../theme";

/**
 * Act IV — Rapid Kinetic Polarity Beats (135 frames = 4.50s)
 * Hard precision light/dark editorial cuts — zero cards, zero icons, pure typographic authority.
 *   f0..f28:   Graphite — "No accounts."
 *   f29..f57:  Stone    — "No telemetry."
 *   f58..f86:  Graphite — "No disk logs."
 *   f87..f134: Stone    — "No proxy hacks." / "Just Layer-3 engineering."
 */
export const KineticBeatsScene: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  if (frame < 29) {
    return (
      <SingleBeat
        tone="graphite"
        text="No accounts."
        localFrame={frame}
        fps={fps}
      />
    );
  }

  if (frame < 58) {
    return (
      <SingleBeat
        tone="stone"
        text="No telemetry."
        localFrame={frame - 29}
        fps={fps}
      />
    );
  }

  if (frame < 87) {
    return (
      <SingleBeat
        tone="graphite"
        text="No disk logs."
        localFrame={frame - 58}
        fps={fps}
      />
    );
  }

  // Final beat (f87..f135): calm two-line editorial resolve on Stone
  return (
    <AbsoluteFill>
      <StudioSurface tone="stone" />
      <AbsoluteFill
        style={{
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          gap: 16,
          padding: "0 140px",
        }}
      >
        <MaskLine delay={87}>
          <div
            style={{
              fontFamily: theme.fonts.sans,
              fontSize: 94,
              fontWeight: 500,
              letterSpacing: "-0.038em",
              lineHeight: 1.06,
              color: theme.colors.inkDark,
            }}
          >
            No proxy hacks.
          </div>
        </MaskLine>
        <MaskLine delay={96}>
          <div
            style={{
              fontFamily: theme.fonts.sans,
              fontSize: 94,
              fontWeight: 500,
              letterSpacing: "-0.038em",
              lineHeight: 1.06,
              color: theme.colors.inkDarkMuted,
            }}
          >
            Just Layer-3 engineering.
          </div>
        </MaskLine>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};

const SingleBeat: React.FC<{
  readonly tone: "stone" | "graphite";
  readonly text: string;
  readonly localFrame: number;
  readonly fps: number;
}> = ({ tone, text, localFrame, fps }) => {
  const p = spring({
    frame: localFrame,
    fps,
    config: theme.spring.crisp,
  });
  const scale = interpolate(p, [0, 1], [0.95, 1], {
    easing: theme.ease.out,
    ...CLAMP,
  });
  const y = interpolate(p, [0, 1], [24, 0], {
    easing: theme.ease.out,
    ...CLAMP,
  });

  return (
    <AbsoluteFill>
      <StudioSurface tone={tone} />
      <AbsoluteFill
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          padding: "0 120px",
        }}
      >
        <div
          style={{
            fontFamily: theme.fonts.sans,
            fontSize: 132,
            fontWeight: 500,
            letterSpacing: "-0.042em",
            lineHeight: 1.0,
            color:
              tone === "graphite"
                ? theme.colors.inkLight
                : theme.colors.inkDark,
            transform: `translate3d(0, ${y}px, 0) scale(${scale})`,
          }}
        >
          {text}
        </div>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};
