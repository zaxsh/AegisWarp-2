import React from "react";
import { AbsoluteFill, interpolate, useCurrentFrame } from "remotion";
import { MaskLine, Reveal } from "../components/EditorialPrimitives";
import { StudioSurface } from "../components/Layers";
import { CLAMP, theme } from "../theme";

type BinaryRow = {
  readonly file: string;
  readonly tech: string;
  readonly role: string;
};

const ROWS: readonly BinaryRow[] = [
  {
    file: "aegis_wfp.dll",
    tech: "C++20 / Windows SDK",
    role: "Fail-closed kernel WFP kill switch with strict 16→1 weight hierarchy.",
  },
  {
    file: "aegiswarp-core.exe",
    tech: "Go 1.26 / Zero CGO",
    role: "gVisor TUN, WireGuard, encrypted DoH/DoT/DoQ + ECH, and <1 ms Radix NetShield.",
  },
  {
    file: "AegisWarp.exe",
    tech: ".NET 8 WPF",
    role: "Single-file desktop client speaking strictly over SDDL Named Pipe IPC.",
  },
  {
    file: "wintun.dll",
    tech: "WHQL-signed driver",
    role: "Transparent Layer-3 virtual adapter compatible with Secure Boot and HVCI.",
  },
];

/**
 * Act V — Swiss Technical Specification Ledger (120 frames = 4.00s)
 * Pure hairline horizontal rows on Matte Graphite — zero rounded SaaS cards, zero glowing borders.
 */
export const LedgerArchitectureScene: React.FC = () => {
  const frame = useCurrentFrame();

  // Subtle vertical hairline indicator steps quietly down the 4 rows
  const activeIdx =
    frame < 38 ? -1 : Math.min(3, Math.floor((frame - 38) / 17));

  return (
    <AbsoluteFill>
      <StudioSurface tone="graphite" />

      <AbsoluteFill
        style={{
          padding: "104px 128px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
        }}
      >
        {/* Clean Sentence-Case Editorial Heading */}
        <div
          style={{
            display: "flex",
            alignItems: "baseline",
            justifyContent: "space-between",
          }}
        >
          <MaskLine delay={2}>
            <div
              style={{
                fontFamily: theme.fonts.sans,
                fontSize: 64,
                fontWeight: 500,
                letterSpacing: "-0.036em",
                color: theme.colors.inkLight,
              }}
            >
              Four binaries. Built to audit.
            </div>
          </MaskLine>

          <Reveal delay={10} y={12}>
            <span
              style={{
                fontFamily: theme.fonts.mono,
                fontSize: 17,
                color: theme.colors.inkLightMuted,
              }}
            >
              Windows 10 / 11 (x64)
            </span>
          </Reveal>
        </div>

        {/* Hairline Architectural Specification Table */}
        <div style={{ display: "flex", flexDirection: "column" }}>
          {ROWS.map((row, idx) => {
            const isHighlighted = idx === activeIdx;
            const accentOpacity = isHighlighted
              ? interpolate(frame - (38 + idx * 17), [0, 8], [0, 1], {
                  easing: theme.ease.out,
                  ...CLAMP,
                })
              : 0;

            return (
              <Reveal key={row.file} delay={12 + idx * 6} y={16}>
                <div
                  style={{
                    position: "relative",
                    display: "grid",
                    gridTemplateColumns: "330px 290px 1fr",
                    alignItems: "baseline",
                    gap: 40,
                    padding: "40px 0 40px 26px",
                    borderTop: `1px solid ${theme.colors.graphiteRule}`,
                    borderBottom:
                      idx === ROWS.length - 1
                        ? `1px solid ${theme.colors.graphiteRule}`
                        : "none",
                  }}
                >
                  {/* Subtle 2px vertical hairline bar on active row */}
                  <div
                    style={{
                      position: "absolute",
                      left: 0,
                      top: 28,
                      bottom: 28,
                      width: 2.5,
                      backgroundColor: theme.colors.signalGreen,
                      opacity: accentOpacity,
                    }}
                  />

                  <span
                    style={{
                      fontFamily: theme.fonts.mono,
                      fontSize: 25,
                      fontWeight: 500,
                      color: theme.colors.inkLight,
                    }}
                  >
                    {row.file}
                  </span>

                  <span
                    style={{
                      fontFamily: theme.fonts.sans,
                      fontSize: 21,
                      fontWeight: 400,
                      color: theme.colors.inkLightMuted,
                    }}
                  >
                    {row.tech}
                  </span>

                  <span
                    style={{
                      fontFamily: theme.fonts.sans,
                      fontSize: 23,
                      fontWeight: 400,
                      lineHeight: 1.4,
                      color: isHighlighted
                        ? theme.colors.inkLight
                        : theme.colors.inkLightSecondary,
                    }}
                  >
                    {row.role}
                  </span>
                </div>
              </Reveal>
            );
          })}
        </div>

        {/* Quiet Bottom Technical Note */}
        <Reveal delay={40} y={10}>
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              fontFamily: theme.fonts.sans,
              fontSize: 19,
              color: theme.colors.inkLightMuted,
            }}
          >
            <span>No WinINET proxy hacks. No NRPT registry edits. No blanket HTTPS MITM.</span>
            <span style={{ fontFamily: theme.fonts.mono, color: theme.colors.inkLightSecondary }}>
              aegiswarp-core --doctor
            </span>
          </div>
        </Reveal>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};
