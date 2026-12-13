import React, { useEffect, useState } from "react";
import { loadFont } from "@remotion/fonts";
import { staticFile, useDelayRender } from "remotion";

let fontsPromise: Promise<void> | null = null;

const ensureFontsLoaded = (): Promise<void> => {
  if (!fontsPromise) {
    fontsPromise = Promise.all([
      loadFont({
        family: "Geist",
        url: staticFile("fonts/Geist-Variable.woff2"),
        format: "woff2",
        weight: "100 900",
        style: "normal",
        display: "block",
      }),
      loadFont({
        family: "Geist Mono",
        url: staticFile("fonts/GeistMono-Medium.woff2"),
        format: "woff2",
        weight: "400 700",
        style: "normal",
        display: "block",
      }),
    ]).then(() => undefined);
  }
  return fontsPromise;
};

export const FontGate: React.FC<{ readonly children: React.ReactNode }> = ({
  children,
}) => {
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender("Loading Geist & Geist Mono fonts"));

  useEffect(() => {
    ensureFontsLoaded()
      .then(() => continueRender(handle))
      .catch((err) => cancelRender(err));
  }, [handle, continueRender, cancelRender]);

  return <>{children}</>;
};
