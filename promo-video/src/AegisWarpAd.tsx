import React from "react";
import { AbsoluteFill, Series, useVideoConfig } from "remotion";
import { CinemaFinish } from "./components/Layers";
import { SoundTrack } from "./components/SoundTrack";
import { FontGate } from "./fonts";
import { ColdOpenScene } from "./scenes/ColdOpenScene";
import { EndCardScene } from "./scenes/EndCardScene";
import { KineticBeatsScene } from "./scenes/KineticBeatsScene";
import { LedgerArchitectureScene } from "./scenes/LedgerArchitectureScene";
import { MacroAppScene } from "./scenes/MacroAppScene";
import { SplitHybridScene } from "./scenes/SplitHybridScene";
import { theme } from "./theme";

/**
 * AegisWarp-2 Editorial Product Commercial (900 frames = 30.0s @ 30fps, 1920x1080).
 * Hard editorial cuts + physical match-cut morph, alternating warm Gallery Stone (#EFECE6)
 * and AegisWarp-2's genuine Matte Graphite (#111317).
 */
export const AegisWarpAd: React.FC = () => {
  const { fps } = useVideoConfig();

  return (
    <FontGate>
      <AbsoluteFill style={{ backgroundColor: theme.colors.stone }}>
        <Series>
          <Series.Sequence name="01 Cold Open & Morph" durationInFrames={Math.round(4.5 * fps)}>
            <ColdOpenScene />
          </Series.Sequence>
          <Series.Sequence name="02 Macro Product Demo" durationInFrames={Math.round(7.0 * fps)}>
            <MacroAppScene />
          </Series.Sequence>
          <Series.Sequence name="03 Split Hybrid Proof" durationInFrames={Math.round(5.5 * fps)}>
            <SplitHybridScene />
          </Series.Sequence>
          <Series.Sequence name="04 Kinetic Beats" durationInFrames={Math.round(4.5 * fps)}>
            <KineticBeatsScene />
          </Series.Sequence>
          <Series.Sequence name="05 Four Binaries Ledger" durationInFrames={Math.round(4.0 * fps)}>
            <LedgerArchitectureScene />
          </Series.Sequence>
          <Series.Sequence name="06 End Card" durationInFrames={Math.round(4.5 * fps)}>
            <EndCardScene />
          </Series.Sequence>
        </Series>

        {/* Subtle unified 35mm cinema grain & optical edge falloff */}
        <CinemaFinish />

        {/* Tactile desktop Foley & studio air */}
        <SoundTrack />
      </AbsoluteFill>
    </FontGate>
  );
};
