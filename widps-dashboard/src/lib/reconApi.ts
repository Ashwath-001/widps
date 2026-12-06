export type ReconState = 'passive' | 'observing' | 'verified_threat' | 'cleared';

export interface ApReconSnapshot {
  bssid: string;
  ssid: string;
  vendor: string;
  channel: number;
  rssi: number;
  state: ReconState;
  note: string;
  tsfUptimeSecs: number | null;
  tsfResets: number;
  beaconIntervalTu: number | null;
  countryCode: string | null;
  pmfStatus: string;
  hasWps: boolean;
  randomizedMac: boolean;
  lanArpMatch: boolean;
  beaconsObserved: number;
  probeResponses: number;
  distinctProbeSsids: number;
  deauthsSent: number;
  deauthReasons: number[];
  authFrames: number;
  eapolM1: number;
  eapolM3: number;
  csaInjections: number;
  navAbuseFrames: number;
  killChainStages: string[];
  activitySummary: string;
  pinnedUntilMs: number;
  lastSeenSecsAgo: number;
}

export interface ReconListResponse {
  items: ApReconSnapshot[];
  total: number;
  observingCount: number;
  verifiedCount: number;
}

async function parseError(res: Response, fallback: string): Promise<string> {
  const body = await res.json().catch(() => null);
  return body?.error?.message || body?.error || fallback;
}

export async function fetchReconDossiers(): Promise<ReconListResponse> {
  const res = await fetch('/api/v1/recon', { signal: AbortSignal.timeout(4000) });
  if (!res.ok) throw new Error(await parseError(res, `HTTP ${res.status}`));
  return (await res.json()) as ReconListResponse;
}

export async function isolateToObservationBay(
  bssid: string,
  ssid?: string,
  reason?: string,
): Promise<{ status: string; clearedAlerts: number; dossier: ApReconSnapshot }> {
  const res = await fetch('/api/v1/recon/isolate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ bssid, ssid: ssid || undefined, reason: reason || undefined }),
  });
  if (!res.ok) throw new Error(await parseError(res, `Isolate failed (HTTP ${res.status})`));
  return res.json();
}

export async function pinChannelRecon(
  bssid: string,
  channel?: number,
): Promise<{ status: string; bssid: string; channel: number; untilMs: number }> {
  const res = await fetch('/api/v1/recon/pin', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ bssid, channel: channel && channel > 0 ? channel : undefined }),
  });
  if (!res.ok) throw new Error(await parseError(res, `Channel pin failed (HTTP ${res.status})`));
  return res.json();
}

export async function resolveReconVerdict(
  bssid: string,
  action: 'clear' | 'promote',
  reason?: string,
): Promise<{ status: string; dossier: ApReconSnapshot }> {
  const res = await fetch('/api/v1/recon/verdict', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ bssid, action, reason: reason || undefined }),
  });
  if (!res.ok) throw new Error(await parseError(res, `Verdict failed (HTTP ${res.status})`));
  return res.json();
}

export function formatTsfUptime(secs: number | null): string {
  if (secs === null || secs === undefined) return '—';
  const days = Math.floor(secs / 86400);
  const hrs = Math.floor((secs % 86400) / 3600);
  const mins = Math.floor((secs % 3600) / 60);
  if (days > 0) return `${days}d ${hrs}h`;
  if (hrs > 0) return `${hrs}h ${mins}m`;
  if (mins > 0) return `${mins}m ${secs % 60}s`;
  return `${secs}s`;
}
