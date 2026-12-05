// Core domain types for the WIDPS dashboard.

export type ThreatLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type ApStatus = 'Normal' | 'Suspicious' | 'Malicious';

export type Severity = 'Low' | 'Medium' | 'High' | 'Critical';

export type AttackStatus = 'Active' | 'Investigating' | 'Mitigated' | 'Ignored';

export interface SystemStatus {
  monitoringActive: boolean;
  interfaceName: string;
  currentChannel: number;
  nearbyApCount: number;
  connectedStationCount: number;
  packetsPerSecond: number;
  aiModelStatus: string;
  cpuUsagePct: number;
  memoryUsagePct: number;
  piTemperatureC: number;
  detectionEngineStatus: string;
  /** 'live' | 'simulated' | 'starting'; undefined until the sensor has answered. */
  captureMode?: string;
  /** Frames since start: dropped > 0 means the processor or ML process could not keep up. */
  pipeline?: { captured: number; enqueued: number; dropped: number; processed: number; queueDepth: number; mlDropped: number; mlRestarts: number };
}

export interface AccessPoint {
  id: string;
  ssid: string;
  bssid: string;
  channel: number;
  rssi: number;
  vendor: string;
  encryption: string;
  beaconIntervalMs: number;
  clientCount: number;
  status: ApStatus;
  category?: string;
  randomizedMac?: boolean;
  isQuarantined?: boolean;
  firstSeen: string;
  lastSeen: string;
  rssiHistory?: number[];
}

export interface TrafficPoint {
  t: string; // HH:MM:SS
  beacon: number;
  probeRequest: number;
  auth: number;
  assoc: number;
  disassoc: number;
  deauth: number;
  packetRate: number;
}

export interface ChannelUtilization {
  channel: number;
  utilizationPct: number;
}

export interface SignalBucket {
  range: string; // e.g. "-30 to -40"
  count: number;
}

export interface AiPrediction {
  label: string;
  confidencePct: number;
  threatScore: number; // 0-100
  inferenceTimeMs: number;
  modelName: string;
  modelVersion: string;
  featureCount: number;
  probabilities: { label: string; pct: number }[];
}

export interface ThreatEvent {
  id: string;
  attackName: string;
  severity: Severity;
  targetMac: string;
  attackerMac: string;
  ssid: string;
  channel: number;
  detectedAt: string;
  aiConfidencePct: number;
  status: AttackStatus;
}

export interface LogEntry {
  id: string;
  time: string;
  attack: string;
  severity: Severity;
  prediction: string;
  confidencePct: number;
  actionTaken: string;
  status: AttackStatus;
}

export interface AlertItem {
  id: string;
  /** Database id from /api/v1 (absent for alerts that only arrived over SSE without one). */
  alertId?: number;
  severity: Severity;
  title: string;
  detail: string;
  time: string;
  read: boolean;
  detector?: string;
  bssid?: string | null;
  acknowledged?: boolean;
  verdict?: 'true_positive' | 'false_positive' | 'benign' | null;
}

export interface LiveFeedItem {
  id: string;
  time: string;
  message: string;
  tone: 'info' | 'warning' | 'danger' | 'success';
}

export interface AttackDistribution {
  name: string;
  value: number;
  color: string;
}

export interface ThreatsOverTimePoint {
  t: string;
  count: number;
}

export interface TopChannelStat {
  channel: number;
  attackCount: number;
}

export interface FrameTypeRadarPoint {
  frameType: string;
  value: number;
  fullMark: number;
}

export type NodeKind = 'ap' | 'client' | 'suspicious' | 'attacker';

export interface TopologyNode {
  id: string;
  label: string;
  kind: NodeKind;
  mac: string;
  x: number;
  y: number;
}

export interface TopologyLink {
  source: string;
  target: string;
  suspicious?: boolean;
}
