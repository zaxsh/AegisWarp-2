import React from "react";
import { AbsoluteFill, interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { MaskLine, Reveal } from "../components/EditorialPrimitives";
import { CLAMP, theme } from "../theme";

const NATIVE_ROWS = [
  { label: "Banking", value: "Native ISP IP" },
  { label: "Online gaming", value: "14 ms direct" },
  { label: "Streaming", value: "Unthrottled" },
  { label: "Local LAN", value: "Direct subnet" },
];

const ESCALATION_STEPS = [
  { label: "ISP SNI reset", time: 26, state: "error" as const },
  { label: "Local DPI bypass", time: 50, state: "active" as const },
  { label: "Anycast tunnel", time: 72, state: "active" as const },
  { label: "Route healed", time: 94, state: "ok" as const },
];

/**
 * Act III — Stark 50/50 Editorial Split Proof (165 frames = 5.50s)
 * Left (Stone): ~0 ms Native Residential Speed.
 * Right (Matte Graphite): Automatic Self-Healing Escalation + Local SQLite Cache.
 */
export const SplitHybridScene: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Right graphite half wipes cleanly in from right on opening 14 frames
  const splitSpring = spring({
    frame,
    fps,
    config: theme.spring.morph,
  });
  const rightX = interpolate(splitSpring, [0, 1], [120, 0], {
    easing: theme.ease.out,
    ...CLAMP,
  });

  // Active escalation index on the right half
  const activeStep =
    frame < 50 ? 0 : frame < 72 ? 1 : frame < 94 ? 2 : 3;

  return (
    <AbsoluteFill style={{ display: "flex", flexDirection: "row" }}>
      {/* LEFT HALF: Warm Stone — Trusted Traffic */}
      <div
        style={{
          width: 960,
          height: 1080,
          backgroundColor: theme.colors.stone,
          padding: "110px 104px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
        }}
      >
        <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
          <Reveal delay={4} y={14}>
            <div
              style={{
                fontFamily: theme.fonts.sans,
                fontSize: 25,
                fontWeight: 500,
                color: theme.colors.inkDarkMuted,
              }}
            >
              Trusted traffic
            </div>
          </Reveal>

          <MaskLine delay={8}>
            <div
              style={{
                fontFamily: theme.fonts.sans,
                fontSize: 136,
                fontWeight: 600,
                letterSpacing: "-0.045em",
                lineHeight: 0.98,
                fontVariantNumeric: "tabular-nums",
                color: theme.colors.inkDark,
              }}
            >
              ~0 ms
            </div>
          </MaskLine>

          <MaskLine delay={16}>
            <div
              style={{
                fontFamily: theme.fonts.sans,
                fontSize: 34,
                fontWeight: 400,
                letterSpacing: "-0.02em",
                color: theme.colors.inkDarkMuted,
                marginTop: 8,
              }}
            >
              Stays on your native ISP IP.
            </div>
          </MaskLine>
        </div>

        {/* Hairline Swiss Table (zero rounded SaaS cards) */}
        <div style={{ display: "flex", flexDirection: "column" }}>
          {NATIVE_ROWS.map((row, idx) => (
            <Reveal key={row.label} delay={28 + idx * 6} y={16}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  padding: "24px 0",
                  borderTop: `1px solid ${theme.colors.stoneRule}`,
                  borderBottom:
                    idx === NATIVE_ROWS.length - 1
                      ? `1px solid ${theme.colors.stoneRule}`
                      : "none",
                }}
              >
                <span
                  style={{
                    fontFamily: theme.fonts.sans,
                    fontSize: 26,
                    fontWeight: 500,
                    color: theme.colors.inkDark,
                  }}
                >
                  {row.label}
                </span>
                <span
                  style={{
                    fontFamily: theme.fonts.mono,
                    fontSize: 21,
                    color: theme.colors.signalGreenDark,
                  }}
                >
                  {row.value}
                </span>
              </div>
            </Reveal>
          ))}
        </div>
      </div>

      {/* RIGHT HALF: Matte Graphite — Blocked Domains Self-Healing */}
      <div
        style={{
          width: 960,
          height: 1080,
          backgroundColor: theme.colors.graphite,
          padding: "110px 104px",
          transform: `translate3d(${rightX}px, 0, 0)`,
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
        }}
      >
        <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
          <Reveal delay={14} y={14}>
            <div
              style={{
                fontFamily: theme.fonts.sans,
                fontSize: 25,
                fontWeight: 500,
                color: theme.colors.inkLightSecondary,
              }}
            >
              Blocked domains
            </div>
          </Reveal>

          <MaskLine delay={20}>
            <div
              style={{
                fontFamily: theme.fonts.sans,
                fontSize: 96,
                fontWeight: 500,
                letterSpacing: "-0.04em",
                lineHeight: 1.02,
                color: theme.colors.inkLight,
              }}
            >
              Heals itself.
            </div>
          </MaskLine>

          <MaskLine delay={28}>
            <div
              style={{
                fontFamily: theme.fonts.sans,
                fontSize: 30,
                fontWeight: 400,
                letterSpacing: "-0.015em",
                color: theme.colors.inkLightSecondary,
                marginTop: 8,
              }}
            >
              Winning routes cached locally in SQLite.
            </div>
          </MaskLine>
        </div>

        {/* Live Escalation Sequence Ledger */}
        <div style={{ display: "flex", flexDirection: "column" }}>
          {ESCALATION_STEPS.map((step, idx) => {
            const reached = frame >= step.time;
            const isCurrent = idx === activeStep && reached;
            const dotColor = !reached
              ? theme.colors.graphiteBorderStrong
              : step.state === "error"
                ? theme.colors.signalRedSoft
                : step.state === "ok"
                  ? theme.colors.signalGreen
                  : theme.colors.inkLight;

            const rowP = spring({
              frame: frame - step.time,
              fps,
              config: theme.spring.crisp,
            });
            const rowOpacity = reached
              ? interpolate(rowP, [0, 1], [0.25, isCurrent || step.state === "ok" ? 1 : 0.52], {
                  easing: theme.ease.out,
                  ...CLAMP,
                })
              : 0.22;

            return (
              <div
                key={step.label}
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  padding: "24px 0",
                  borderTop: `1px solid ${theme.colors.graphiteRule}`,
                  borderBottom:
                    idx === ESCALATION_STEPS.length - 1
                      ? `1px solid ${theme.colors.graphiteRule}`
                      : "none",
                  opacity: rowOpacity,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 18 }}>
                  <div
                    style={{
                      width: 10,
                      height: 10,
                      borderRadius: "50%",
                      backgroundColor: dotColor,
                    }}
                  />
                  <span
                    style={{
                      fontFamily: theme.fonts.sans,
                      fontSize: 26,
                      fontWeight: isCurrent ? 600 : 400,
                      color:
                        step.state === "ok" && reached
                          ? theme.colors.signalGreen
                          : theme.colors.inkLight,
                    }}
                  >
                    {step.label}
                  </span>
                </div>

                <span
                  style={{
                    fontFamily: theme.fonts.mono,
                    fontSize: 18,
                    color:
                      step.state === "ok" && reached
                        ? theme.colors.signalGreen
                        : theme.colors.inkLightMuted,
                  }}
                >
                  {step.state === "error" && reached
                    ? "Detected"
                    : step.state === "ok" && reached
                      ? "Cached"
                      : reached
                        ? "Escalated"
                        : "Standby"}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </AbsoluteFill>
  );
};
