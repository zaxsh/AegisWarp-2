import React from "react";
import { AbsoluteFill, interpolate, useCurrentFrame, useVideoConfig } from "remotion";
import { CLAMP, theme } from "../theme";

/**
 * Tactile Studio Surface — warm gallery stone or deep matte graphite with
 * ultra-subtle studio key lighting (never a flat hex fill, never neon blobs or cyber grids).
 */
export const StudioSurface: React.FC<{
  readonly tone: "stone" | "graphite";
}> = ({ tone }) => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  const drift = interpolate(frame, [0, 10 * fps], [0, 48], {
    easing: theme.ease.inOut,
    ...CLAMP,
  });

  if (tone === "stone") {
    return (
      <AbsoluteFill style={{ backgroundColor: theme.colors.stone, overflow: "hidden" }}>
        {/* Soft studio overhead key light */}
        <div
          style={{
            position: "absolute",
            width: 1800,
            height: 1200,
            top: -520,
            left: 60 + drift,
            borderRadius: "50%",
            background:
              "radial-gradient(ellipse at center, rgba(255, 255, 255, 0.75) 0%, rgba(255, 255, 255, 0) 68%)",
          }}
        />
        {/* Gentle bottom table falloff */}
        <div
          style={{
            position: "absolute",
            inset: 0,
            background:
              "linear-gradient(180deg, rgba(255,255,255,0.18) 0%, transparent 35%, rgba(17,19,23,0.045) 100%)",
          }}
        />
      </AbsoluteFill>
    );
  }

  return (
    <AbsoluteFill style={{ backgroundColor: theme.colors.graphite, overflow: "hidden" }}>
      {/* Soft architectural top-left matte rim light (neutral titanium, zero neon) */}
      <div
        style={{
          position: "absolute",
          width: 1500,
          height: 1100,
          top: -540,
          left: -180 + drift,
          borderRadius: "50%",
          background:
            "radial-gradient(ellipse at center, rgba(237, 239, 243, 0.055) 0%, transparent 65%)",
        }}
      />
      <div
        style={{
          position: "absolute",
          inset: 0,
          background:
            "linear-gradient(180deg, rgba(255,255,255,0.02) 0%, transparent 40%, rgba(0,0,0,0.22) 100%)",
        }}
      />
    </AbsoluteFill>
  );
};

const FILM_GRAIN_SVG = `url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='240' height='240'%3E%3Cfilter id='g'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.82' numOctaves='2'/%3E%3C/filter%3E%3Crect width='240' height='240' filter='url(%23g)' opacity='0.45'/%3E%3C/svg%3E")`;

/**
 * Subtle organic cinema grain & optical edge falloff — unifies every cut.
 */
export const CinemaFinish: React.FC = () => {
  const frame = useCurrentFrame();
  return (
    <AbsoluteFill style={{ pointerEvents: "none" }}>
      {/* Subtle 35mm grain */}
      <AbsoluteFill
        style={{
          backgroundImage: FILM_GRAIN_SVG,
          backgroundSize: "240px 240px",
          backgroundPosition: `${(frame * 13) % 240}px ${(frame * 19) % 240}px`,
          opacity: 0.028,
          mixBlendMode: "overlay",
        }}
      />
      {/* Whisper-light optical edge falloff (keeps Gallery Stone pristine, never muddy) */}
      <AbsoluteFill
        style={{
          background:
            "radial-gradient(ellipse at center, transparent 70%, rgba(17, 19, 23, 0.05) 100%)",
        }}
      />
    </AbsoluteFill>
  );
};
