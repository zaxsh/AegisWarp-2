import React from "react";
import { AbsoluteFill, Composition, Folder } from "remotion";
import { AegisWarpAd } from "./AegisWarpAd";
import { CinemaFinish } from "./components/Layers";
import { FontGate } from "./fonts";
import { ColdOpenScene } from "./scenes/ColdOpenScene";
import { EndCardScene } from "./scenes/EndCardScene";
import { KineticBeatsScene } from "./scenes/KineticBeatsScene";
import { LedgerArchitectureScene } from "./scenes/LedgerArchitectureScene";
import { MacroAppScene } from "./scenes/MacroAppScene";
import { SplitHybridScene } from "./scenes/SplitHybridScene";
import { theme } from "./theme";

const ScenePreview: React.FC<{ readonly children: React.ReactNode }> = ({ children }) => (
  <FontGate>
    <AbsoluteFill style={{ backgroundColor: theme.colors.stone }}>
      {children}
      <CinemaFinish />
    </AbsoluteFill>
  </FontGate>
);

const ColdOpenPreview = () => (
  <ScenePreview>
    <ColdOpenScene />
  </ScenePreview>
);
const MacroAppPreview = () => (
  <ScenePreview>
    <MacroAppScene />
  </ScenePreview>
);
const SplitHybridPreview = () => (
  <ScenePreview>
    <SplitHybridScene />
  </ScenePreview>
);
const KineticBeatsPreview = () => (
  <ScenePreview>
    <KineticBeatsScene />
  </ScenePreview>
);
const LedgerPreview = () => (
  <ScenePreview>
    <LedgerArchitectureScene />
  </ScenePreview>
);
const EndCardPreview = () => (
  <ScenePreview>
    <EndCardScene />
  </ScenePreview>
);

export const RemotionRoot: React.FC = () => {
  return (
    <>
      <Composition
        id="AegisWarp2Ad"
        component={AegisWarpAd}
        durationInFrames={900}
        fps={30}
        width={1920}
        height={1080}
      />
      <Folder name="Scenes">
        <Composition
          id="Act01-ColdOpen"
          component={ColdOpenPreview}
          durationInFrames={135}
          fps={30}
          width={1920}
          height={1080}
        />
        <Composition
          id="Act02-MacroApp"
          component={MacroAppPreview}
          durationInFrames={210}
          fps={30}
          width={1920}
          height={1080}
        />
        <Composition
          id="Act03-SplitHybrid"
          component={SplitHybridPreview}
          durationInFrames={165}
          fps={30}
          width={1920}
          height={1080}
        />
        <Composition
          id="Act04-KineticBeats"
          component={KineticBeatsPreview}
          durationInFrames={135}
          fps={30}
          width={1920}
          height={1080}
        />
        <Composition
          id="Act05-Ledger"
          component={LedgerPreview}
          durationInFrames={120}
          fps={30}
          width={1920}
          height={1080}
        />
        <Composition
          id="Act06-EndCard"
          component={EndCardPreview}
          durationInFrames={135}
          fps={30}
          width={1920}
          height={1080}
        />
      </Folder>
    </>
  );
};
