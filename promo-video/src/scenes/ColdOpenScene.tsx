import React from "react";
import { AbsoluteFill, interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { MaskLine, MinimalShield, Reveal } from "../components/EditorialPrimitives";
import { StudioSurface } from "../components/Layers";
import { CLAMP, theme } from "../theme";

const BREAKAGES = [
  { host: "banking.example", status: "Foreign IP rejected", alert: true },
  { host: "matchmaking.exe", status: "89 ms (+68 ms)", alert: false },
  { host: "blocked-site.org", status: "ERR_CONNECTION_RESET", alert: true },
];

/**
 * Act I — Cold Open (135 frames = 4.50s)
 * 0..42:   Stark gallery typography on warm Stone.
 * 42..86:  Hard cut to real-world breakage rows + punchline.
 * 86..135: Physical matte-graphite panel expands from center, transitioning cleanly into AegisWarp-2's world.
 */
export const ColdOpenScene: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Physical morph panel opens at frame 86 to swallow the light stone canvas
  const morphP = spring({
    frame: frame - 86,
    fps,
    config: theme.spring.morph,
  });

  const panelW = interpolate(morphP, [0, 1], [460, 1920], {
    easing: theme.ease.inOut,
    ...CLAMP,
  });
  const panelH = interpolate(morphP, [0, 1], [110, 1080], {
    easing: theme.ease.inOut,
    ...CLAMP,
  });
  const panelR = interpolate(morphP, [0, 0.85, 1], [22, 12, 0], {
    easing: theme.ease.out,
    ...CLAMP,
  });
  const panelOpacity = interpolate(frame, [84, 88], [0, 1], {
    easing: theme.ease.out,
    ...CLAMP,
  });

  return (
    <AbsoluteFill>
      <StudioSurface tone="stone" />

      {/* Beat 1 (f0..f41): Pure editorial headline */}
      {frame < 42 ? (
        <AbsoluteFill
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: "0 140px",
          }}
        >
          <MaskLine delay={3}>
            <div
              style={{
                fontFamily: theme.fonts.sans,
                fontSize: 102,
                fontWeight: 500,
                letterSpacing: "-0.038em",
                lineHeight: 1.06,
                color: theme.colors.inkDark,
                textAlign: "center",
              }}
            >
              Your VPN fixes one thing.
            </div>
          </MaskLine>
        </AbsoluteFill>
      ) : null}

      {/* Beat 2 (f42..f96): Real breakage list + punchline */}
      {frame >= 42 && frame < 102 ? (
        <AbsoluteFill
          style={{
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
            gap: 48,
            padding: "0 160px",
          }}
        >
          <div
            style={{
              width: 780,
              backgroundColor: theme.colors.stoneCard,
              borderRadius: 16,
              border: `1px solid ${theme.colors.stoneRule}`,
              boxShadow: "0 24px 60px rgba(17, 19, 23, 0.08)",
              overflow: "hidden",
            }}
          >
            {BREAKAGES.map((row, idx) => (
              <Reveal key={row.host} delay={43 + idx * 4} y={14} scaleFrom={0.99}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    padding: "24px 32px",
                    borderBottom:
                      idx < BREAKAGES.length - 1
                        ? `1px solid ${theme.colors.stoneSubtle}`
                        : "none",
                  }}
                >
                  <span
                    style={{
                      fontFamily: theme.fonts.mono,
                      fontSize: 22,
                      color: theme.colors.inkDark,
                    }}
                  >
                    {row.host}
                  </span>
                  <span
                    style={{
                      fontFamily: theme.fonts.mono,
                      fontSize: 19,
                      fontWeight: 500,
                      color: row.alert
                        ? theme.colors.signalRed
                        : theme.colors.inkDarkMuted,
                    }}
                  >
                    {row.status}
                  </span>
                </div>
              </Reveal>
            ))}
          </div>

          <MaskLine delay={55}>
            <div
              style={{
                fontFamily: theme.fonts.sans,
                fontSize: 78,
                fontWeight: 500,
                letterSpacing: "-0.036em",
                color: theme.colors.inkDark,
              }}
            >
              And breaks everything else.
            </div>
          </MaskLine>
        </AbsoluteFill>
      ) : null}

      {/* Beat 3 (f84..f135): Physical Matte Graphite Morph into AegisWarp-2 */}
      {frame >= 84 ? (
        <AbsoluteFill
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
          }}
        >
          <div
            style={{
              width: panelW,
              height: panelH,
              borderRadius: panelR,
              backgroundColor: theme.colors.graphite,
              opacity: panelOpacity,
              boxShadow: "0 40px 110px rgba(17, 19, 23, 0.28)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              overflow: "hidden",
            }}
          >
            {frame >= 95 ? (
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 24,
                }}
              >
                <MinimalShield
                  size={56}
                  color={theme.colors.inkLight}
                  delay={96}
                  strokeWidth={1.3}
                />
                <MaskLine delay={99}>
                  <div
                    style={{
                      fontFamily: theme.fonts.sans,
                      fontSize: 76,
                      fontWeight: 500,
                      letterSpacing: "-0.036em",
                      color: theme.colors.inkLight,
                    }}
                  >
                    AegisWarp-2
                  </div>
                </MaskLine>
              </div>
            ) : null}
          </div>
        </AbsoluteFill>
      ) : null}
    </AbsoluteFill>
  );
};
