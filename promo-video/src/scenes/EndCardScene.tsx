import React from "react";
import { AbsoluteFill, interpolate, useCurrentFrame, useVideoConfig } from "remotion";
import { MaskLine, MinimalShield } from "../components/EditorialPrimitives";
import { StudioSurface } from "../components/Layers";
import { CLAMP, theme } from "../theme";

/**
 * Act VI — Quiet Iconic End Card (135 frames = 4.50s)
 * Bookends cleanly on Warm Gallery Stone — pure restraint, generous stillness hold, zero badge spam.
 */
export const EndCardScene: React.FC = () => {
  const frame = useCurrentFrame();
  const { durationInFrames } = useVideoConfig();

  // Subtle closing breath out on final 10 frames
  const outOpacity = interpolate(
    frame,
    [durationInFrames - 10, durationInFrames - 1],
    [1, 0],
    { easing: theme.ease.in, ...CLAMP },
  );

  return (
    <AbsoluteFill>
      <StudioSurface tone="stone" />

      <AbsoluteFill
        style={{
          opacity: outOpacity,
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          gap: 28,
        }}
      >
        <MinimalShield
          size={62}
          color={theme.colors.inkDark}
          delay={2}
          strokeWidth={1.3}
        />

        <MaskLine delay={12}>
          <div
            style={{
              fontFamily: theme.fonts.sans,
              fontSize: 118,
              fontWeight: 600,
              letterSpacing: "-0.042em",
              lineHeight: 1.0,
              color: theme.colors.inkDark,
            }}
          >
            AegisWarp-2
          </div>
        </MaskLine>

        <MaskLine delay={24}>
          <div
            style={{
              fontFamily: theme.fonts.sans,
              fontSize: 32,
              fontWeight: 400,
              letterSpacing: "-0.015em",
              color: theme.colors.inkDarkMuted,
              marginTop: 4,
            }}
          >
            Free. Local-first. Windows 10 &amp; 11.
          </div>
        </MaskLine>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};
