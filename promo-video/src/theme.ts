// Restrained Swiss-Editorial + Matte Graphite design system for AegisWarp-2.
// Grounded in AegisWarp-2's genuine Matte Graphite palette (#111317) paired with
// warm architectural Gallery Stone (#EFECE6) — zero neon blobs, zero cyber grids.
import { Easing } from "remotion";

export const theme = {
  colors: {
    // Editorial Light Canvas (Gallery Stone)
    stone: "#EFECE6",
    stoneCard: "#FAF9F6",
    stoneSubtle: "#E4E0D8",
    stoneRule: "#D5D0C6",

    // Authentic AegisWarp-2 Matte Graphite (from ui/App.xaml)
    graphite: "#111317",
    graphiteBar: "#14171D",
    graphiteSubtle: "#171A21",
    graphiteElevated: "#1D212A",
    graphiteRule: "#232731",
    graphiteBorderStrong: "#343A47",

    // Ink
    inkDark: "#111317",
    inkDarkMuted: "#5E626B",
    inkLight: "#EDEFF3",
    inkLightSecondary: "#949BA8",
    inkLightMuted: "#68707E",

    // Calibrated Functional Signals (used sparingly, never as glowing neon)
    signalGreen: "#22C55E", // App.xaml StatusGood
    signalRx: "#34D399", // SparklineControl.cs ActiveRxPen
    signalGreenDark: "#15803D", // High-contrast green on light stone
    signalRed: "#DC2626", // Crisp error/reset mark on light stone
    signalRedSoft: "#F87171", // Crisp error mark on matte graphite
  },
  fonts: {
    sans: '"Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
    mono: '"Geist Mono", "Cascadia Mono", Consolas, monospace',
  },
  // Calibrated non-linear easings (linear is never used)
  ease: {
    out: Easing.bezier(0.16, 1, 0.3, 1), // Swift architectural settle
    inOut: Easing.bezier(0.76, 0, 0.24, 1), // Smooth camera glide
    in: Easing.bezier(0.7, 0, 0.84, 0), // Crisp exit
    cursor: Easing.bezier(0.4, 0, 0.2, 1), // Natural human pointer curve
  },
  spring: {
    // Tactile, nearly critically damped springs (zero cartoonish bounce)
    crisp: { damping: 24, stiffness: 210, mass: 0.7 },
    morph: { damping: 26, stiffness: 155, mass: 0.9 },
    // Liquid pill pair (motion-broll technique: leading edge fast, trailing edge slow)
    pillFast: { damping: 22, stiffness: 250, mass: 0.65 },
    pillSlow: { damping: 20, stiffness: 110, mass: 0.95 },
    camera: { damping: 28, stiffness: 85, mass: 1.15 },
    counter: { damping: 30, stiffness: 75, mass: 1.0 },
  },
} as const;

export const CLAMP = {
  extrapolateLeft: "clamp" as const,
  extrapolateRight: "clamp" as const,
};
