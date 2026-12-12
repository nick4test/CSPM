import React from "react";

/**
 * Flat geometric attack-node mark used as the signature brand glyph.
 */
export const BrandMark: React.FC<{ size?: number }> = ({ size = 20 }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth={1.75}
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <circle cx="5" cy="12" r="2.25" />
    <circle cx="19" cy="6.5" r="2.25" />
    <circle cx="19" cy="17.5" r="2.25" />
    <path d="M7.2 11.2 16.8 7.3" />
    <path d="M7.2 12.8 16.8 16.7" />
  </svg>
);
