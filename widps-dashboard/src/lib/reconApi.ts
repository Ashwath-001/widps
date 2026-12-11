export type ReconState = 'passive' | 'observing' | 'probing' | 'verified_threat' | 'cleared' | 'inconclusive';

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

export type ActiveTestId = 'karma_probe' | 'probe_consistency';
export interface ActivePolicy { enabled: boolean; mode: 'dry_run' | 'enforce'; allowedSsids: string[]; minScoreToProbe: number; maxFramesPerSuspect: number; maxSlotsPerMinute: number; perSuspectCooldownS: number; maxBlindTimePct: number; probeMac: string }
export interface ActiveStatus { policy: ActivePolicy; siteAuthorized: boolean; killSwitchEngaged: boolean; killSwitchApi: boolean; killFilePresent: boolean; killFile: string; injectorAvailable: boolean; slotsUsedLastMinute: number; blindMsLastMinute: number }
export interface ProbePlan { testId: ActiveTestId; suspectBssid: string; channel: number; probeMac: string; mode: string; frames: { kind: string; count: number }[]; frameCount: number; estDwellMs: number; suspectFramesUsed: number; suspectFrameBudget: number; slotsUsedLastMinute: number; slotBudgetPerMinute: number; blindMsLastMinute: number; blindBudgetMsPerMinute: number }
export interface ActivePreview { allowed: boolean; plan: ProbePlan | null; reason?: string; detail?: string; score: number }
export type ActiveDecision = { decision: 'dry_run_logged'; plan: ProbePlan } | { decision: 'deny'; reason: string; detail: string; plan: ProbePlan | null };
export const ACTIVE_TEST_LABELS: Record<ActiveTestId, string> = { karma_probe: 'Karma probe', probe_consistency: 'Probe-response consistency' };
export const PROBE_READY_STATES: ReconState[] = ['observing', 'inconclusive'];
export const BAY_STATES: ReconState[] = ['observing', 'probing', 'inconclusive'];
async function postJson<T>(url: string, body: unknown, fallback: string): Promise<T> {
  const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!res.ok && res.status !== 409) throw new Error(await parseError(res, `${fallback} (HTTP ${res.status})`));
  return res.json();
}
export async function fetchActiveStatus(): Promise<{ status: ActiveStatus; tests: { id: ActiveTestId; frameCount: number }[] }> {
  const res = await fetch('/api/v1/recon/active', { signal: AbortSignal.timeout(4000) });
  if (!res.ok) throw new Error(await parseError(res, `HTTP ${res.status}`));
  return res.json();
}
export async function previewActiveTest(bssid: string, test: ActiveTestId): Promise<ActivePreview> {
  const res = await fetch(`/api/v1/recon/active/preview?bssid=${encodeURIComponent(bssid)}&test=${test}`, { signal: AbortSignal.timeout(4000) });
  if (!res.ok) throw new Error(await parseError(res, `Preview failed (HTTP ${res.status})`));
  return res.json();
}
export function approveActiveTest(bssid: string, test: ActiveTestId): Promise<{ result: ActiveDecision; dossier: ApReconSnapshot | null }> { return postJson('/api/v1/recon/active/approve', { bssid, test }, 'Approve failed'); }
export function denyActiveTest(bssid: string, test: ActiveTestId, reason?: string): Promise<{ status: string; dossier: ApReconSnapshot | null }> { return postJson('/api/v1/recon/active/deny', { bssid, test, reason: reason || undefined }, 'Deny failed'); }
export function setActiveKillSwitch(engaged: boolean, reason?: string): Promise<{ status: ActiveStatus }> { return postJson('/api/v1/recon/active/kill', { engaged, reason: reason || undefined }, 'Kill switch failed'); }
export function updateActivePolicy(patch: Partial<ActivePolicy>): Promise<{ policy: ActivePolicy }> { return postJson('/api/v1/recon/active/policy', patch, 'Policy update failed'); }
export function describePlan(p: ProbePlan): string {
  const frames = p.frames.map((f) => `${f.count}× ${f.kind}`).join(', ');
  return `Mode: ${p.mode === 'dry_run' ? 'dry run (nothing is transmitted)' : p.mode}. Frames: ${frames} on CH ${p.channel} from ${p.probeMac}. Suspect budget: ${p.suspectFramesUsed + p.frameCount}/${p.suspectFrameBudget} frames. Slots this minute: ${p.slotsUsedLastMinute + 1}/${p.slotBudgetPerMinute}. Blind time: ${p.blindMsLastMinute + p.estDwellMs}/${p.blindBudgetMsPerMinute} ms per minute.`;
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
