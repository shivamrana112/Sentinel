// Colour values for SVG drawing code (attributes cannot use Tailwind classes).
// These mirror the tokens in src/index.css; change both together.

export const LIGHT = {
  paper: '#eef2f0',
  surface: '#f7f9f8',
  hairline: '#d9e1de',
  headline: '#0e2a2a',
  muted: '#5e716e',
  subtle: '#8a9a97',
  primary: '#0f4c4a',
  teal: '#2e9c8f',
  danger: '#c8373d',
  amber: '#d9902f',
} as const;

export const CANVAS = {
  bg: '#0e302f',
  bg2: '#123b39',
  node: '#123b39',
  nodeRing: 'rgba(255,255,255,0.55)',
  nodeRingStrong: 'rgba(255,255,255,0.85)',
  text: '#e6efed',
  muted: '#9db5b1',
  edge: 'rgba(230,239,237,0.16)',
  edgeArrow: 'rgba(230,239,237,0.35)',
  edgeFocus: 'rgba(230,239,237,0.7)',
  path: '#3fa597',
  pathBright: '#6cd0bf',
  attack: '#e5484d',
  jewel: '#e8a83a',
  info: '#7fb0f0',
  disabled: 'rgba(157,181,177,0.55)',
  segmentFill: 'rgba(255,255,255,0.025)',
  segmentLine: 'rgba(255,255,255,0.08)',
  chip: 'rgba(14,48,47,0.92)',
  isolated: '#0b2625',
  white: '#ffffff',
  rootFill: 'rgba(63,165,151,0.35)',
  frontierFill: 'rgba(127,176,240,0.2)',
  jewelFill: 'rgba(232,168,58,0.18)',
  attackFill: 'rgba(229,72,77,0.25)',
  okFill: 'rgba(108,208,191,0.16)',
} as const;

// Light-surface heat cell for likelihoods (danger tint, 0..1).
export const heatFill = (p: number) => `rgba(200,55,61,${0.06 + p * 0.74})`;

// Reached-node fill: teal whose strength follows the engine's likelihood.
export const reachFill = (p: number) => `rgba(63,165,151,${0.18 + 0.5 * p})`;
