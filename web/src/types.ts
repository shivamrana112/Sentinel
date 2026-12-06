// Shapes returned by the C++ engine (see engine/src/*.cpp). Only the fields the
// UI reads are typed; everything comes straight from the engine's JSON.

export type Status = 'normal' | 'compromised' | 'isolated';

export interface DeviceBrief {
  id: string;
  name: string;
  type: string;
  segment: string;
  ip: string;
  criticality: number;
  status: Status;
}

export interface Device extends DeviceBrief {
  hostname: string;
  os: string;
  owner: string;
  role: string;
  exposure: number;
  hardened: boolean;
  x: number;
  y: number;
  maxCvss: number;
  kev: boolean;
  openVulns: number;
  risk: number;
  userAdded: boolean;
}

export interface Connection {
  id: number;
  from: string;
  to: string;
  protocol: string;
  technique: string;
  via: string;
  baseP: number;
  p: number;
  cost: number;
  enabled: boolean;
  userDisabled: boolean;
  inspected: boolean;
  enablingVulns: string[];
}

export interface Segment {
  key: string;
  name: string;
  description: string;
  x: number;
  y: number;
  w: number;
  h: number;
  trust: number;
}

export interface ProtocolInfo {
  protocol: string;
  baseP: number;
  technique: string;
  meaning: string;
}

export interface Topology {
  segments: Segment[];
  devices: Device[];
  connections: Connection[];
  protocols: ProtocolInfo[];
  scenario: string;
  vertexCount: number;
  edgeCount: number;
}

export interface RiskInfo {
  score: number;
  action: 'Act' | 'Attend' | 'Track';
  factors: Record<RiskFactor, number>;
  weights: Record<RiskFactor, number>;
  contributions: Record<RiskFactor, number>;
}
export type RiskFactor = 'severity' | 'criticality' | 'reach' | 'kev' | 'exposure' | 'downstream';

export interface DeviceVuln {
  record: number;
  id: string;
  name: string;
  cvss: number;
  band: string;
  kev: boolean;
  service: string;
  technique: string;
  summary: string;
  synthetic: boolean;
  patched: boolean;
}

export interface DeviceDetail extends DeviceBrief {
  hostname: string;
  os: string;
  owner: string;
  role: string;
  exposure: number;
  hardened: boolean;
  vulnerabilities: DeviceVuln[];
  outgoing: Connection[];
  incoming: Connection[];
  risk: RiskInfo;
  hashLookup: { table: string; bucket: number; chainPosition: number; capacity: number };
}

export interface AttackPath {
  nodes: DeviceBrief[];
  hops: Connection[];
  hopCount: number;
  cost: number;
  probability: number;
  maxCvss: number;
  techniqueChain: string;
  source: string;
  target: string;
  alternativePaths?: number;
  censusTruncated?: boolean;
  bfsHops?: number;
  label?: string;
  algorithm?: string;
  why?: string;
  severityTotal?: number;
}

export interface Metrics {
  reachable: number;
  criticalExposed: number;
  vulnerableReachable: number;
  segmentsAffected: number;
  pathsToCrownJewels: number;
  cheapestCost: number | null;
  cheapestProbability: number;
  exposureIndex: number;
}

export interface HeapStep {
  op: 'insert' | 'extract-min';
  id: string;
  key: number;
  moves: [number, number][];
  array: { id: string; key: number }[];
}

export interface QueueItem extends DeviceBrief {
  rank: number;
  risk: RiskInfo;
  cost: number;
  probability: number;
  hops: number;
}

export interface BlastLayerItem extends DeviceBrief {
  probability: number;
}

export interface Blast {
  active: boolean;
  metrics: Metrics;
  layers: BlastLayerItem[][];
  segments?: Record<string, number>;
  crownJewels?: (DeviceBrief & { reachable: boolean; hops: number; cost: number | null; probability: number })[];
}

export interface Investigation {
  scenario: string;
  disclaimer: string;
  lookup: { key: string; bucket: number; comparisons: number; capacity: number; loadFactor: number; found: boolean }[];
  sources: DeviceBrief[];
  bfs: { order: string[]; layers: string[][]; parent: Record<string, string>; edgesExamined: number };
  dfs: { order: string[]; backEdges: [string, string][]; treeEdges: number; edgesExamined: number; cycleExample: string[] };
  dijkstra: { relaxations: number; decreaseKeys: number; heapComparisons: number; settledOrder: string[]; dist: Record<string, number> };
  paths: AttackPath[];
  queue: QueueItem[];
  heap: { trace: HeapStep[]; comparisons: number; swaps: number; remaining: number };
  vulnQueue: { record: number; vuln: string; name: string; device: string; cvss: number; kev: boolean; priority: number }[];
  vulnHeap: { built: number; heapifyComparisons: number; swaps: number };
  avl: { rotations: { kind: string; pivot: string; during: string }[]; rotationCount: number; height: number; size: number; top: { id: string; score: number; name: string }[] };
  classification: { compromised: string[]; reachable: string[]; vulnerable: string[]; criticalExposed: string[] };
  metrics: Metrics;
  blast: Blast;
  narrative: string[];
}

export interface Overview {
  scenario: string;
  devices: number;
  connections: number;
  segments: number;
  crownJewels: number;
  internetFacing: number;
  byType: Record<string, number>;
  vulnerabilities: { open: number; critical: number; high: number; medium: number; low: number; kev: number; patched: number; requiringInvestigation: number };
  compromised: DeviceBrief[];
  metrics: Metrics;
  externalExposure: number;
  health: number;
  healthFormula: string;
  segmentSummary: { key: string; name: string; devices: number; reachable: number; avgRisk: number }[];
  topRisks: (DeviceBrief & { score: number })[];
  riskDistribution: { Act: number; Attend: number; Track: number };
  investigationActive: boolean;
  interventions: number;
  recentEvents: { seq: number; kind: string; title: string; t: number }[];
  eventCount: number;
}

export interface Scenario {
  id: string;
  title: string;
  summary: string;
  start: string;
  question: string;
  expected: string;
  steps: string[];
}

export interface TimelineEvent {
  seq: number;
  t: number;
  kind: string;
  title: string;
  detail: string;
  data: Record<string, unknown> | null;
}

export interface VulnRow {
  record: number;
  id: string;
  name: string;
  product: string;
  summary: string;
  cvss: number;
  band: string;
  kev: boolean;
  epss: number;
  service: string;
  technique: string;
  synthetic: boolean;
  patched: boolean;
  device: DeviceBrief;
  exposure: number;
  reach: number;
  reachable: boolean;
  priority: number;
  contributions: Record<string, number>;
}

export interface SimulatorState {
  current: Metrics;
  baseline: Metrics | null;
  crownJewels: (DeviceBrief & { costNow: number | null; probabilityNow: number; costBaseline: number | null; probabilityBaseline: number })[];
  interventions: { kind: string; label: string }[];
  compromised: string[];
}

export interface ChokePoints {
  active: boolean;
  baseReached?: number;
  baseCrown?: number;
  nodes: (DeviceBrief & { crownCut: number; reachCut: number; action: string })[];
  edges: (Connection & { crownCut: number; reachCut: number; action: string })[];
  patches: { record: number; vuln: string; name: string; device: string; exposureBefore: number; exposureAfter: number; action: string }[];
  expectedExposure?: number;
  method?: string;
}
