import React from "react";
import { AbsoluteFill, interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { StudioCursor } from "../components/Cursor";
import { TabularCounter } from "../components/EditorialPrimitives";
import { ShieldSvg } from "../components/Icons";
import { StudioSurface } from "../components/Layers";
import { CLAMP, theme } from "../theme";

type ModeData = {
  readonly short: string;
  readonly headline: string;
  readonly description: string;
  readonly protocol: string;
  readonly endpoint: string;
  readonly ipLabel: string;
  readonly ipValue: string;
  readonly killSwitch: string;
  readonly killSwitchArmed: boolean;
};

const MODES: readonly ModeData[] = [
  {
    short: "Smart Hybrid",
    headline: "Connected · Smart Hybrid",
    description:
      "Keeps banking, gaming, and streaming on your native ISP IP while automatically healing blocked domains.",
    protocol: "Smart Hybrid / DoQ",
    endpoint: "162.159.193.1:2408",
    ipLabel: "Residential IP",
    ipValue: "Native ISP (~0 ms)",
    killSwitch: "Standby",
    killSwitchArmed: false,
  },
  {
    short: "Zero-VPN-IP",
    headline: "Connected · Zero-VPN-IP",
    description:
      "Keeps your residential ISP IP for every site; uses encrypted DNS, NetShield, and local DPI bypass only.",
    protocol: "DPI-Bypass / DoH+ECH",
    endpoint: "Local Wintun L3",
    ipLabel: "Residential IP",
    ipValue: "100% Native ISP",
    killSwitch: "Standby",
    killSwitchArmed: false,
  },
  {
    short: "Full Anycast",
    headline: "Protected · Full Anycast",
    description:
      "Routes all traffic through WireGuard/WARP with strict WFP kill-switch and IPv6/DNS leak protection.",
    protocol: "WireGuard / WARP",
    endpoint: "162.159.192.7:2408",
    ipLabel: "Anycast Egress",
    ipValue: "Cloudflare Edge",
    killSwitch: "Armed (WFP)",
    killSwitchArmed: true,
  },
];

const RX_WAVE = [
  0.1, 0.22, 0.29, 0.26, 0.42, 0.56, 0.51, 0.65, 0.72, 0.63,
  0.79, 0.85, 0.76, 0.88, 0.91, 0.83, 0.78, 0.89, 0.94, 0.86,
  0.82, 0.9, 0.94, 0.88, 0.85, 0.92, 0.87, 0.93, 0.9, 0.95,
];

const TX_WAVE = [
  0.05, 0.09, 0.13, 0.11, 0.16, 0.21, 0.18, 0.24, 0.27, 0.23,
  0.3, 0.28, 0.26, 0.33, 0.31, 0.27, 0.29, 0.35, 0.32, 0.3,
  0.28, 0.34, 0.37, 0.31, 0.29, 0.33, 0.3, 0.34, 0.32, 0.36,
];

const buildSpark = (w: number, h: number, progress: number, samples: readonly number[]) => {
  const count = samples.length;
  const visible = Math.max(2, Math.floor(progress * (count - 1)) + 1);
  const stepX = w / (count - 1);
  const pts: Array<[number, number]> = [];
  for (let i = 0; i < visible; i++) {
    pts.push([i * stepX, h - 4 - samples[i] * (h - 14)]);
  }
  const line = pts
    .map((p, i) => `${i === 0 ? "M" : "L"} ${p[0].toFixed(1)} ${p[1].toFixed(1)}`)
    .join(" ");
  const last = pts[pts.length - 1];
  const area = `${line} L ${last[0].toFixed(1)} ${h} L ${pts[0][0].toFixed(1)} ${h} Z`;
  return { line, area, head: last };
};

/**
 * Act II — Macro Product Film (210 frames = 7.00s)
 * The authentic AegisWarp-2 .NET 8 WPF Desktop Client floating on a warm Gallery Stone studio desk.
 * Driven by a real cursor with macro camera choreography & liquid spring segmented indicator.
 *
 * Local timeline:
 *   f0..f68:   Macro zoom (1.56x) on Connect Strip -> cursor clicks Connect at f36 -> Live!
 *   f68..f152: Camera pans down (1.36x) to Mode Switcher + Sparkline -> clicks Zero-VPN-IP (f92) & Full Anycast (f126)
 *   f152..f210: Camera pulls back (1.08x) to show the entire Matte Graphite desktop app in calm full view.
 */
export const MacroAppScene: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const isConnected = frame >= 36;
  const modeIdx = frame < 92 ? 0 : frame < 126 ? 1 : 2;
  const activeMode = MODES[modeIdx];

  // Tactile Connect button compression on click at f36
  const connectPress = interpolate(frame, [34, 36, 41], [1, 0.95, 1], {
    easing: theme.ease.out,
    ...CLAMP,
  });

  // Liquid stretched indicator for the 3-mode segmented bar (motion-broll FAST leading / SLOW trailing)
  const step1Fast = spring({ frame: frame - 92, fps, config: theme.spring.pillFast });
  const step1Slow = spring({ frame: frame - 92, fps, config: theme.spring.pillSlow });
  const step2Fast = spring({ frame: frame - 126, fps, config: theme.spring.pillFast });
  const step2Slow = spring({ frame: frame - 126, fps, config: theme.spring.pillSlow });

  const segLeft = step1Slow + step2Slow; // trailing edge catches up cleanly
  const segRight = 1 + step1Fast + step2Fast; // leading edge stretches forward first

  // Smooth multi-stage camera choreography in world coordinates
  // Window is 1120x700 centered at (960, 540), so window top-left is (400, 190).
  const camP1 = spring({ frame: frame - 64, fps, config: theme.spring.camera });
  const camP2 = spring({ frame: frame - 150, fps, config: theme.spring.camera });

  const camScale =
    1.56 +
    interpolate(camP1, [0, 1], [0, -0.22], { easing: theme.ease.inOut, ...CLAMP }) +
    interpolate(camP2, [0, 1], [0, -0.26], { easing: theme.ease.inOut, ...CLAMP });

  // World offset shifts the focus point of the window into screen center
  const camShiftY =
    152 +
    interpolate(camP1, [0, 1], [0, -118], { easing: theme.ease.inOut, ...CLAMP }) +
    interpolate(camP2, [0, 1], [0, -34], { easing: theme.ease.inOut, ...CLAMP });

  const camShiftX =
    -24 +
    interpolate(camP1, [0, 1], [0, 24], { easing: theme.ease.inOut, ...CLAMP });

  // Window gentle entry lift
  const winEnter = spring({ frame, fps, config: theme.spring.morph });
  const winLift = interpolate(winEnter, [0, 1], [24, 0], {
    easing: theme.ease.out,
    ...CLAMP,
  });

  // Live Sparkline draws after Connect at f36
  const sparkProgress = isConnected
    ? interpolate(frame, [38, 165], [0.06, 1], { easing: theme.ease.out, ...CLAMP })
    : 0;
  const liveRx = RX_WAVE.map((v, i) =>
    Math.min(0.98, Math.max(0.06, v + Math.sin(frame / 10 + i * 0.6) * 0.015)),
  );
  const rx = isConnected ? buildSpark(1012, 134, sparkProgress, liveRx) : null;
  const tx = isConnected ? buildSpark(1012, 134, sparkProgress, TX_WAVE) : null;

  const navTabs = ["Overview", "Domains", "Split Tunnel", "Diagnostics", "Settings"];

  // Cursor positions in window-local coordinates (window is 1120x700)
  // Connect button center ≈ (996, 118); Zero-VPN-IP ≈ (560, 206); Full Anycast ≈ (910, 206)
  const cursorKeys: readonly [number, number, number][] = [
    [10, 820, 240],
    [32, 996, 118],
    [46, 996, 118],
    [88, 560, 206],
    [104, 560, 206],
    [123, 912, 206],
    [140, 912, 206],
    [164, 1080, 340],
  ];

  return (
    <AbsoluteFill>
      <StudioSurface tone="stone" />

      {/* Camera Rig */}
      <AbsoluteFill
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          transform: `scale(${camScale}) translate3d(${camShiftX}px, ${camShiftY + winLift}px, 0)`,
          transformOrigin: "center center",
        }}
      >
        {/* Authentic AegisWarp-2 .NET 8 WPF Window (1120 x 700) */}
        <div
          style={{
            position: "relative",
            width: 1120,
            borderRadius: 12,
            backgroundColor: theme.colors.graphite,
            border: `1px solid ${theme.colors.graphiteBorderStrong}`,
            boxShadow:
              "0 48px 120px rgba(17, 19, 23, 0.34), 0 12px 32px rgba(17, 19, 23, 0.22)",
            overflow: "hidden",
          }}
        >
          {/* Custom Titlebar + Inline Tabs (MainWindow.xaml) */}
          <div
            style={{
              height: 54,
              backgroundColor: theme.colors.graphiteBar,
              borderBottom: `1px solid ${theme.colors.graphiteRule}`,
              padding: "0 22px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 26 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <ShieldSvg size={18} color={theme.colors.inkLight} />
                <span
                  style={{
                    fontFamily: theme.fonts.sans,
                    fontSize: 15.5,
                    fontWeight: 600,
                    color: theme.colors.inkLight,
                  }}
                >
                  AegisWarp
                </span>
                <div
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: "50%",
                    backgroundColor: isConnected
                      ? theme.colors.signalGreen
                      : "#64748B",
                  }}
                />
              </div>

              <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
                {navTabs.map((tab, i) => (
                  <div
                    key={tab}
                    style={{
                      padding: "6px 13px",
                      borderRadius: 6,
                      backgroundColor:
                        i === 0 ? theme.colors.graphiteElevated : "transparent",
                      fontFamily: theme.fonts.sans,
                      fontSize: 13.5,
                      fontWeight: 500,
                      color:
                        i === 0
                          ? theme.colors.inkLight
                          : theme.colors.inkLightSecondary,
                    }}
                  >
                    {tab}
                  </div>
                ))}
              </div>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: 18 }}>
              <div style={{ width: 11, height: 1.4, backgroundColor: theme.colors.inkLightSecondary }} />
              <div style={{ width: 10, height: 10, border: `1.2px solid ${theme.colors.inkLightSecondary}` }} />
              <svg width={10} height={10} viewBox="0 0 10 10">
                <path d="M1 1 L9 9 M9 1 L1 9" stroke={theme.colors.inkLightSecondary} strokeWidth={1.25} />
              </svg>
            </div>
          </div>

          {/* Dashboard Body */}
          <div
            style={{
              padding: "30px 36px 34px",
              display: "flex",
              flexDirection: "column",
              gap: 24,
            }}
          >
            {/* Primary Connection Strip */}
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
              }}
            >
              <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                  <div
                    style={{
                      width: 11,
                      height: 11,
                      borderRadius: "50%",
                      backgroundColor: isConnected
                        ? theme.colors.signalGreen
                        : "#64748B",
                    }}
                  />
                  <span
                    style={{
                      fontFamily: theme.fonts.sans,
                      fontSize: 28,
                      fontWeight: 600,
                      letterSpacing: "-0.02em",
                      color: theme.colors.inkLight,
                    }}
                  >
                    {isConnected ? activeMode.headline : "Disconnected"}
                  </span>
                </div>
                <span
                  style={{
                    fontFamily: theme.fonts.mono,
                    fontSize: 13.5,
                    color: theme.colors.inkLightSecondary,
                    paddingLeft: 23,
                  }}
                >
                  {isConnected
                    ? "Wintun L3 · 10.64.0.1/24 · Named Pipe IPC"
                    : "Standby · Ready to attach Wintun L3 adapter"}
                </span>
              </div>

              {/* Authentic ConnectActionButton (white when disconnected, matte graphite when connected) */}
              <div
                style={{
                  minWidth: 164,
                  height: 42,
                  borderRadius: 7,
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  backgroundColor: isConnected
                    ? theme.colors.graphiteElevated
                    : theme.colors.inkLight,
                  border: `1px solid ${
                    isConnected ? theme.colors.graphiteBorderStrong : "transparent"
                  }`,
                  fontFamily: theme.fonts.sans,
                  fontSize: 15,
                  fontWeight: 600,
                  color: isConnected
                    ? theme.colors.inkLight
                    : theme.colors.graphite,
                  transform: `scale(${connectPress})`,
                }}
              >
                {isConnected ? "Disconnect" : "Connect"}
              </div>
            </div>

            {/* 3-Mode Segmented Control with Liquid Stretched Indicator */}
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div
                style={{
                  position: "relative",
                  display: "grid",
                  gridTemplateColumns: "1fr 1fr 1fr",
                  padding: 4,
                  borderRadius: 9,
                  backgroundColor: theme.colors.graphiteBar,
                  border: `1px solid ${theme.colors.graphiteRule}`,
                }}
              >
                {/* Liquid stretched pill: left rides slow spring, right rides fast spring */}
                <div
                  style={{
                    position: "absolute",
                    top: 4,
                    bottom: 4,
                    left: `calc(4px + ${(segLeft / 3) * 100}% - ${(segLeft / 3) * 8}px)`,
                    width: `calc(${((segRight - segLeft) / 3) * 100}% - ${
                      ((segRight - segLeft) / 3) * 8
                    }px)`,
                    borderRadius: 6,
                    backgroundColor: theme.colors.graphiteElevated,
                    border: `1px solid ${theme.colors.graphiteBorderStrong}`,
                  }}
                />
                {MODES.map((m, idx) => (
                  <div
                    key={m.short}
                    style={{
                      position: "relative",
                      zIndex: 1,
                      padding: "11px 0",
                      textAlign: "center",
                      fontFamily: theme.fonts.sans,
                      fontSize: 15,
                      fontWeight: idx === modeIdx ? 600 : 500,
                      color:
                        idx === modeIdx
                          ? theme.colors.inkLight
                          : theme.colors.inkLightSecondary,
                    }}
                  >
                    {m.short}
                  </div>
                ))}
              </div>
              <span
                style={{
                  fontFamily: theme.fonts.sans,
                  fontSize: 14,
                  color: theme.colors.inkLightSecondary,
                }}
              >
                {activeMode.description}
              </span>
            </div>

            <div style={{ height: 1, backgroundColor: theme.colors.graphiteRule }} />

            {/* Live Throughput Sparkline (SparklineControl.cs faithful geometry) */}
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <div style={{ display: "flex", alignItems: "baseline", gap: 10 }}>
                  <span style={{ fontFamily: theme.fonts.sans, fontSize: 15.5, fontWeight: 600, color: theme.colors.inkLight }}>
                    Throughput
                  </span>
                  <span style={{ fontFamily: theme.fonts.mono, fontSize: 13, color: theme.colors.inkLightMuted }}>
                    120s window
                  </span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 24 }}>
                  <div style={{ display: "flex", alignItems: "baseline", gap: 8 }}>
                    <span style={{ fontFamily: theme.fonts.sans, fontSize: 13.5, color: theme.colors.inkLightMuted }}>Down</span>
                    {isConnected ? (
                      <TabularCounter
                        target={486.4}
                        delay={38}
                        decimals={1}
                        suffix=" Mbps"
                        style={{ fontFamily: theme.fonts.mono, fontSize: 15.5, fontWeight: 600, color: theme.colors.inkLight }}
                      />
                    ) : (
                      <span style={{ fontFamily: theme.fonts.mono, fontSize: 15.5, color: theme.colors.inkLightMuted }}>0 B/s</span>
                    )}
                  </div>
                  <div style={{ display: "flex", alignItems: "baseline", gap: 8 }}>
                    <span style={{ fontFamily: theme.fonts.sans, fontSize: 13.5, color: theme.colors.inkLightMuted }}>Up</span>
                    {isConnected ? (
                      <TabularCounter
                        target={118.2}
                        delay={42}
                        decimals={1}
                        suffix=" Mbps"
                        style={{ fontFamily: theme.fonts.mono, fontSize: 15.5, fontWeight: 600, color: theme.colors.inkLightSecondary }}
                      />
                    ) : (
                      <span style={{ fontFamily: theme.fonts.mono, fontSize: 15.5, color: theme.colors.inkLightMuted }}>0 B/s</span>
                    )}
                  </div>
                </div>
              </div>

              <div
                style={{
                  padding: "12px 16px 8px",
                  borderRadius: 7,
                  backgroundColor: theme.colors.graphiteBar,
                  border: `1px solid ${theme.colors.graphiteRule}`,
                }}
              >
                <svg width="100%" height={134} viewBox="0 0 1012 134" fill="none">
                  <defs>
                    <linearGradient id="cleanRxGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor={theme.colors.signalRx} stopOpacity="0.22" />
                      <stop offset="100%" stopColor={theme.colors.signalRx} stopOpacity="0" />
                    </linearGradient>
                  </defs>
                  <line x1={0} y1={67} x2={1012} y2={67} stroke="rgba(237,239,243,0.09)" strokeWidth={1} />
                  <line x1={0} y1={132} x2={1012} y2={132} stroke="rgba(237,239,243,0.09)" strokeWidth={1} />
                  {rx && tx ? (
                    <>
                      <path d={rx.area} fill="url(#cleanRxGrad)" />
                      <path d={tx.line} stroke="rgba(142,149,162,0.65)" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" />
                      <path d={rx.line} stroke={theme.colors.signalRx} strokeWidth={2.2} strokeLinecap="round" strokeLinejoin="round" />
                      <circle cx={rx.head[0]} cy={rx.head[1]} r={4} fill={theme.colors.signalRx} />
                    </>
                  ) : (
                    <line x1={0} y1={132} x2={1012} y2={132} stroke="#8E95A2" strokeWidth={1.5} />
                  )}
                </svg>
              </div>
            </div>

            <div style={{ height: 1, backgroundColor: theme.colors.graphiteRule }} />

            {/* Telemetry Row 1 */}
            <div style={{ display: "grid", gridTemplateColumns: "1.25fr 1.35fr 1.2fr 0.65fr 1fr", gap: 14 }}>
              {[
                { k: "Protocol", v: isConnected ? activeMode.protocol : "Idle", mono: false, green: false },
                { k: "Endpoint", v: isConnected ? activeMode.endpoint : "--", mono: true, green: false },
                { k: activeMode.ipLabel, v: isConnected ? activeMode.ipValue : "--", mono: true, green: false },
                { k: "MTU", v: isConnected ? "1280" : "--", mono: true, green: false },
                {
                  k: "Kill switch",
                  v: isConnected ? activeMode.killSwitch : "Standby",
                  mono: false,
                  green: isConnected && activeMode.killSwitchArmed,
                },
              ].map((c) => (
                <div key={c.k} style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  <span style={{ fontFamily: theme.fonts.sans, fontSize: 12.5, color: theme.colors.inkLightMuted }}>{c.k}</span>
                  <span
                    style={{
                      fontFamily: c.mono ? theme.fonts.mono : theme.fonts.sans,
                      fontSize: 14.5,
                      fontWeight: 500,
                      color: c.green ? theme.colors.signalGreen : theme.colors.inkLight,
                    }}
                  >
                    {c.v}
                  </span>
                </div>
              ))}
            </div>

            {/* Telemetry Row 2 */}
            <div style={{ display: "grid", gridTemplateColumns: "repeat(6, 1fr)", gap: 12 }}>
              <Stat label="Ping">{isConnected ? <TabularCounter target={14} delay={40} suffix=" ms" /> : "--"}</Stat>
              <Stat label="Jitter">{isConnected ? <TabularCounter target={1.2} delay={44} decimals={1} suffix=" ms" /> : "--"}</Stat>
              <Stat label="Packet loss">{isConnected ? "0.0%" : "--"}</Stat>
              <Stat label="Malware blocked">{isConnected ? <TabularCounter target={47} delay={48} formatComma /> : "0"}</Stat>
              <Stat label="Trackers blocked">{isConnected ? <TabularCounter target={1842} delay={52} formatComma /> : "0"}</Stat>
              <Stat label="Ads blocked">{isConnected ? <TabularCounter target={4291} delay={56} formatComma /> : "0"}</Stat>
            </div>
          </div>

          {/* Real Human Cursor driving clicks inside the window */}
          <StudioCursor
            keys={cursorKeys}
            clicks={[36, 92, 126]}
            enterFrame={8}
            exitFrame={164}
          />
        </div>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};

const Stat: React.FC<{ readonly label: string; readonly children: React.ReactNode }> = ({
  label,
  children,
}) => (
  <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
    <span style={{ fontFamily: theme.fonts.sans, fontSize: 12.5, color: theme.colors.inkLightMuted }}>
      {label}
    </span>
    <span
      style={{
        fontFamily: theme.fonts.mono,
        fontSize: 16.5,
        fontWeight: 600,
        fontVariantNumeric: "tabular-nums",
        color: theme.colors.inkLight,
      }}
    >
      {children}
    </span>
  </div>
);
