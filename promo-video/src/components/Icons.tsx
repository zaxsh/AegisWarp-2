import React from "react";
import { theme } from "../theme";

type IconProps = {
  readonly size?: number;
  readonly color?: string;
};

/**
 * Exact AegisWarp shield outline from ui/MainWindow.xaml.
 */
export const ShieldSvg: React.FC<IconProps> = ({
  size = 18,
  color = theme.colors.inkLight,
}) => (
  <svg width={size} height={size} viewBox="0 0 16 17" fill="none">
    <path
      d="M 8,1 L 14,3.4 L 14,8.2 C 14,11.6 11.4,14.2 8,15.5 C 4.6,14.2 2,11.6 2,8.2 L 2,3.4 Z"
      stroke={color}
      strokeWidth={1.35}
      strokeLinejoin="round"
    />
  </svg>
);
