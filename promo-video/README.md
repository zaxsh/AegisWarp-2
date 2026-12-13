# AegisWarp-2 Promo Video (Remotion)

Source project for the 30-second AegisWarp-2 editorial product commercial (**`AegisWarp2Ad`**, `1920x1080`, `30 fps`, `900 frames`), alternating warm Gallery Stone (`#EFECE6`) and AegisWarp-2's Matte Graphite (`#111317`).

## Compositions

Defined in [src/Root.tsx](src/Root.tsx):

- **`AegisWarp2Ad`** (900 frames / 30.0s) — Full commercial with 35mm cinema finish (`CinemaFinish`) and tactile CC0 Foley soundtrack (`SoundTrack`).
- **`Scenes/Act01-ColdOpen`** (135 frames / 4.5s) — Breakage hook & Matte Graphite match-cut morph.
- **`Scenes/Act02-MacroApp`** (210 frames / 7.0s) — Macro desktop UI demo (Connect, Smart Hybrid / Zero-VPN-IP / Full Anycast mode switching, live sparkline).
- **`Scenes/Act03-SplitHybrid`** (165 frames / 5.5s) — 50/50 split proof: ~0 ms native residential ISP IP vs. automatic self-healing escalation.
- **`Scenes/Act04-KineticBeats`** (135 frames / 4.5s) — Rapid polarity beats (No accounts / No telemetry / No disk logs / No proxy hacks).
- **`Scenes/Act05-Ledger`** (120 frames / 4.0s) — Four-binary architecture specification ledger (`aegis_wfp.dll`, `aegiswarp-core.exe`, `AegisWarp.exe`, `wintun.dll`).
- **`Scenes/Act06-EndCard`** (135 frames / 4.5s) — Closing brand lockup.

## Commands

Requires Node.js `^20.19.0 || ^22.13.0 || >=24`.

```powershell
# Install dependencies
npm install

# Launch interactive Remotion Studio preview
npm run dev

# Lint and TypeScript type-check
npm run lint

# Render full 1080p MP4 to out/AegisWarp-2-Ad.mp4
npx remotion render AegisWarp2Ad out/AegisWarp-2-Ad.mp4

# Build static Remotion bundle
npm run build
```

## Asset Credits & Licenses

All bundled fonts (`Geist`, `Geist Mono` — SIL OFL 1.1) and audio SFX (CC0 1.0 Public Domain) are documented in [CREDITS.txt](CREDITS.txt) and [public/fonts/OFL-Geist.txt](public/fonts/OFL-Geist.txt).
