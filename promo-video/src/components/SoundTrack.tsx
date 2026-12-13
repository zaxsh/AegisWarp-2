import React from "react";
import { Audio } from "@remotion/media";
import { interpolate, staticFile, Track, useCurrentFrame, useVideoConfig } from "remotion";
import { CLAMP, theme } from "../theme";

/**
 * Restrained Apple-style Tactile Foley & Studio Air Bed (CC0 1.0 real recorded audio).
 * Zero sci-fi glitches, zero Michael-Bay trailer booms — crisp desktop clicks, subtle matte
 * cut weights, gentle switches, and continuous studio room-tone presence.
 */
const StudioAirBed: React.FC = () => {
  const frame = useCurrentFrame();
  const { durationInFrames } = useVideoConfig();

  const fadeIn = interpolate(frame, [0, 18], [0, 1], {
    easing: theme.ease.out,
    ...CLAMP,
  });
  const fadeOut = interpolate(
    frame,
    [durationInFrames - 24, durationInFrames - 1],
    [1, 0],
    { easing: theme.ease.in, ...CLAMP },
  );

  return (
    <Audio
      name="Studio Room Tone"
      src={staticFile("sfx/room-tone.ogg")}
      loop
      volume={0.32 * fadeIn * fadeOut}
    />
  );
};

export const SoundTrack: React.FC = () => {
  return (
    <>
      <Track name="Studio Air">
        <StudioAirBed />
      </Track>

      <Track name="Editorial Cuts & Weight">
        <Audio
          name="Cold Open Arrival"
          src={staticFile("sfx/thump.ogg")}
          from={2}
          durationInFrames={20}
          volume={0.34}
        />
        <Audio
          name="Graphite Morph Lock"
          src={staticFile("sfx/impact-soft.ogg")}
          from={94}
          durationInFrames={16}
          volume={0.44}
        />
        <Audio
          name="Split Screen Cut"
          src={staticFile("sfx/impact-soft.ogg")}
          from={345}
          durationInFrames={16}
          volume={0.42}
        />
        <Audio
          name="Beat 1 - No accounts"
          src={staticFile("sfx/thump.ogg")}
          from={510}
          durationInFrames={18}
          volume={0.44}
        />
        <Audio
          name="Beat 2 - No telemetry"
          src={staticFile("sfx/impact-soft.ogg")}
          from={539}
          durationInFrames={16}
          volume={0.44}
        />
        <Audio
          name="Beat 3 - No disk logs"
          src={staticFile("sfx/thump.ogg")}
          from={568}
          durationInFrames={18}
          volume={0.44}
        />
        <Audio
          name="Beat 4 - Layer-3 Resolve"
          src={staticFile("sfx/impact-soft.ogg")}
          from={597}
          durationInFrames={16}
          volume={0.42}
        />
        <Audio
          name="End Card Gallery Cut"
          src={staticFile("sfx/impact-soft.ogg")}
          from={765}
          durationInFrames={16}
          volume={0.42}
        />
      </Track>

      <Track name="Tactile UI Foley">
        <Audio
          name="Breakage List Cut"
          src={staticFile("sfx/tick.ogg")}
          from={42}
          durationInFrames={10}
          volume={0.28}
        />
        <Audio
          name="Morph Air"
          src={staticFile("sfx/whoosh-fast.ogg")}
          from={84}
          durationInFrames={14}
          volume={0.22}
        />
        <Audio
          name="Click Connect Button"
          src={staticFile("sfx/click.ogg")}
          from={170}
          durationInFrames={10}
          volume={0.5}
        />
        <Audio
          name="Connected Subtle Chime"
          src={staticFile("sfx/shimmer.ogg")}
          from={182}
          durationInFrames={18}
          volume={0.22}
        />
        <Audio
          name="Camera Glide Down"
          src={staticFile("sfx/whoosh.ogg")}
          from={200}
          durationInFrames={18}
          volume={0.18}
        />
        <Audio
          name="Switch Zero-VPN-IP"
          src={staticFile("sfx/toggle.ogg")}
          from={226}
          durationInFrames={12}
          volume={0.46}
        />
        <Audio
          name="Switch Full Anycast"
          src={staticFile("sfx/toggle.ogg")}
          from={260}
          durationInFrames={12}
          volume={0.48}
        />
        <Audio
          name="Camera Pull Back"
          src={staticFile("sfx/whoosh-fast.ogg")}
          from={285}
          durationInFrames={14}
          volume={0.18}
        />
        <Audio
          name="DPI Reset Detected"
          src={staticFile("sfx/tick.ogg")}
          from={371}
          durationInFrames={10}
          volume={0.28}
        />
        <Audio
          name="Escalation Step 1"
          src={staticFile("sfx/select.ogg")}
          from={395}
          durationInFrames={10}
          volume={0.28}
        />
        <Audio
          name="Escalation Step 2"
          src={staticFile("sfx/select.ogg")}
          from={417}
          durationInFrames={10}
          volume={0.28}
        />
        <Audio
          name="Route Healed Confirm"
          src={staticFile("sfx/confirm.ogg")}
          from={439}
          durationInFrames={18}
          volume={0.34}
        />
        <Audio
          name="Ledger Row 1"
          src={staticFile("sfx/tick.ogg")}
          from={657}
          durationInFrames={5}
          volume={0.2}
        />
        <Audio
          name="Ledger Row 2"
          src={staticFile("sfx/select.ogg")}
          from={663}
          durationInFrames={5}
          volume={0.2}
        />
        <Audio
          name="Ledger Row 3"
          src={staticFile("sfx/tick.ogg")}
          from={669}
          durationInFrames={5}
          volume={0.2}
        />
        <Audio
          name="Ledger Row 4"
          src={staticFile("sfx/select.ogg")}
          from={675}
          durationInFrames={8}
          volume={0.2}
        />
        <Audio
          name="End Card Wordmark Resolve"
          src={staticFile("sfx/shimmer.ogg")}
          from={776}
          durationInFrames={24}
          volume={0.24}
        />
      </Track>
    </>
  );
};
