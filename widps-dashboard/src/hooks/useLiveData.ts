import { useState, useEffect, useRef } from 'react';
import type { AccessPoint, AlertItem, LiveFeedItem, SystemStatus, TrafficPoint } from '../types';
import { fetchAlerts, type AlertV1 } from '../lib/alertsApi';
import { markBackendOk } from '../lib/health';
import {
  systemStatus as initialSystemStatus,
} from '../data/mockData';

// Re-export SSE hook for components that want real-time push
export { useSSEAlerts } from './useSSE';

const VALID_SEVERITIES: AlertItem['severity'][] = ['Low', 'Medium', 'High', 'Critical'];

function normalizeSeverity(value: string): AlertItem['severity'] {
  const match = VALID_SEVERITIES.find((s) => s.toLowerCase() === value.toLowerCase());
  return match ?? 'Medium';
}

let resolvedBase: string | null = null;
let lastFailTime = 0;
const BACKOFF_MS = 10000;

// Global response cache — pages show cached data instantly on remount
const responseCache = new Map<string, { data: unknown; time: number }>();

async function fetchApi<T>(endpoint: string): Promise<T | null> {
  if (Date.now() - lastFailTime < BACKOFF_MS && !resolvedBase) {
    // Return cached data during backoff instead of null
    const cached = responseCache.get(endpoint);
    if (cached) return cached.data as T;
    return null;
  }

  if (resolvedBase) {
    try {
      const res = await fetch(`${resolvedBase}${endpoint}`);
      if (res.ok) {
        const data = await res.json();
        responseCache.set(endpoint, { data, time: Date.now() });
        markBackendOk();
        return data;
      }
      resolvedBase = null;
    } catch {
      resolvedBase = null;
      lastFailTime = Date.now();
      const cached = responseCache.get(endpoint);
      if (cached) return cached.data as T;
      return null;
    }
  }

  try {
    const res = await fetch(endpoint, { signal: AbortSignal.timeout(3000) });
    if (res.ok) {
      resolvedBase = '';
      const data = await res.json();
      responseCache.set(endpoint, { data, time: Date.now() });
      markBackendOk();
      return data;
    }
  } catch {
    /* Fall through to backoff & cache */
  }

  lastFailTime = Date.now();
  const cached = responseCache.get(endpoint);
  if (cached) return cached.data as T;
  return null;
}


export function triggerCriticalAudioAlarm(): void {
  try {
    const audio = new Audio('/alert.mp3');
    audio.volume = 0.75;
    audio.play().catch(() => playSynthBeep());
  } catch {
    playSynthBeep();
  }
}

function playSynthBeep(): void {
  try {
    const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof window.AudioContext }).webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const now = ctx.currentTime;
    [880, 1174.66].forEach((freq, i) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(freq, now + i * 0.14);
      gain.gain.setValueAtTime(0.14, now + i * 0.14);
      gain.gain.exponentialRampToValueAtTime(0.001, now + i * 0.14 + 0.12);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + i * 0.14);
      osc.stop(now + i * 0.14 + 0.13);
    });
  } catch { /* ignore audio block */ }
}

function configuredPollMs(fallbackMs: number): number {
  const saved = Number(localStorage.getItem('widps_setting_poll_ms') || '');
  return Number.isFinite(saved) && saved >= 1000 && saved <= 15000 ? saved : fallbackMs;
}

function useSequentialPoll<T>(
  fetcher: () => Promise<T | null>,
  onData: (data: T) => void,
  intervalMs: number,
) {
  const cancelledRef = useRef(false);
  const timeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const failCountRef = useRef(0);
  const fetcherRef = useRef(fetcher);
  const onDataRef = useRef(onData);
  fetcherRef.current = fetcher;
  onDataRef.current = onData;

  useEffect(() => {
    cancelledRef.current = false;
    failCountRef.current = 0;

    const poll = async () => {
      const data = await fetcherRef.current();
      if (cancelledRef.current) return;

      if (data !== null) {
        failCountRef.current = 0;
        onDataRef.current(data);
      } else {
        failCountRef.current++;
      }

      if (!cancelledRef.current) {
        const base = configuredPollMs(intervalMs);
        const backoff = Math.min(base * Math.pow(1.5, failCountRef.current), 30000);
        const nextDelay = failCountRef.current > 0 ? backoff : base;
        timeoutRef.current = setTimeout(poll, nextDelay);
      }
    };

    poll();

    return () => {
      cancelledRef.current = true;
      if (timeoutRef.current !== null) {
        clearTimeout(timeoutRef.current);
      }
    };
  }, [intervalMs]);
}

export function useScannedNetworks(pollMs = 2000): AccessPoint[] {
  const [networks, setNetworks] = useState<AccessPoint[]>([]);

  useSequentialPoll(
    () => fetchApi<AccessPoint[]>('/api/networks'),
    (apiNetworks) => {
      if (!Array.isArray(apiNetworks)) return;
      const clean = apiNetworks.filter((ap) => ap && typeof ap.bssid === 'string' && ap.bssid.length > 0);
      setNetworks(clean);
    },
    pollMs,
  );

  return networks;
}

export function toAlertItem(a: AlertV1): AlertItem {
  return {
    id: String(a.id),
    alertId: a.id,
    severity: normalizeSeverity(a.severity),
    title: a.title,
    detail: a.detail,
    time: a.time,
    read: false,
    detector: a.detector,
    bssid: a.bssid,
    acknowledged: a.acknowledged,
    verdict: a.verdict,
  };
}

/** Newest first, keyed by the database id. */
export function useLiveAlerts(pollMs = 2000): AlertItem[] {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);

  useSequentialPoll(
    () => fetchAlerts(200),
    (items) => setAlerts(items.map(toAlertItem)),
    pollMs,
  );

  return alerts;
}

export function useLiveFeed(): LiveFeedItem[] {
  const [feed, setFeed] = useState<LiveFeedItem[]>([]);
  const lastEventIdRef = useRef(0);
  const alerts = useLiveAlerts(3000);
  const networks = useScannedNetworks();
  const networksRef = useRef(networks);
  networksRef.current = networks;
  const seenIdsRef = useRef<Set<string> | null>(null);

  useEffect(() => {
    if (alerts.length === 0) return;
    const seen = seenIdsRef.current;
    seenIdsRef.current = new Set(alerts.map((a) => a.id));
    if (seen === null) return; // first load: existing alerts are not "new"
    const newAlerts = alerts.filter((a) => !seen.has(a.id));
    if (newAlerts.length > 0) {
      const ssidByMac = new Map(networksRef.current.map((ap) => [ap.bssid.toUpperCase(), ap.ssid]));
      const newItems: LiveFeedItem[] = newAlerts.map((a) => {
        const bssid = a.bssid?.toUpperCase() || a.detail?.match(/\b(?:BSSID|MAC):\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})/i)?.[1]?.toUpperCase();
        const detailSsid = a.detail?.match(/\bSSID:\s*['"]?([^|'\n"]+)/i)?.[1]?.trim();
        const resolvedSsid =
          (bssid ? ssidByMac.get(bssid) : undefined) ||
          (detailSsid && detailSsid !== '<unknown>' ? detailSsid : undefined);
        const label =
          resolvedSsid && resolvedSsid !== '<hidden>'
            ? `${resolvedSsid}${bssid ? ` · ${bssid}` : ''}`
            : bssid;
        return {
          id: `feed-${a.id}`,
          time: a.time,
          message: label ? `${a.title} (${label})` : a.title,
          tone: a.severity === 'Critical' ? 'danger' : a.severity === 'High' ? 'warning' : 'info',
        };
      });
      setFeed((prev) => [...newItems, ...prev].slice(0, 30));

      const hasCritical = newAlerts.some((a) => a.severity === 'Critical');
      if (hasCritical && localStorage.getItem('widps_setting_sound_critical') === 'true') {
        triggerCriticalAudioAlarm();
      }
      if (hasCritical && localStorage.getItem('widps_setting_desktop_notif') === 'true' && 'Notification' in window && Notification.permission === 'granted') {
        new Notification('WIDPS Critical Alert', { body: newAlerts[0].title, icon: '/favicon.svg' });
      }
    }
  }, [alerts]);

  useSequentialPoll(
    async () => {
      const events = await fetchApi<any[]>(`/api/events?last_id=${lastEventIdRef.current}`);
      return events;
    },
    (events) => {
      if (!Array.isArray(events) || events.length === 0) return;

      const newItems: LiveFeedItem[] = [];
      for (const evt of events) {
        if (evt.id > lastEventIdRef.current) {
          lastEventIdRef.current = evt.id;
        }

        let message = '';
        let tone: LiveFeedItem['tone'] = 'info';

        if (evt.type === 'alert') {
          try {
            const data = JSON.parse(evt.data);
            message = data.title || 'Alert';
            tone = data.severity === 'Critical' ? 'danger' : data.severity === 'High' ? 'warning' : 'info';
          } catch {
            message = 'New alert';
          }
        } else if (evt.type === 'ml_prediction') {
          try {
            const data = JSON.parse(evt.data);
            message = `AI: ${data.label} (${Math.round(data.confidence * 100)}% conf)`;
            tone = data.threat_score > 70 ? 'danger' : data.threat_score > 40 ? 'warning' : 'info';
          } catch {
            message = 'ML prediction';
          }
        }

        if (message) {
          newItems.push({
            id: `sse-${evt.id}`,
            time: new Date().toLocaleTimeString('en-GB'),
            message,
            tone,
          });
        }
      }

      if (newItems.length > 0) {
        setFeed((prev) => {
          const recentTitles = new Set(prev.slice(0, 10).map((p) => p.message));
          const unique = newItems.filter((item) => !recentTitles.has(item.message));
          return unique.length > 0 ? [...unique, ...prev].slice(0, 30) : prev;
        });
      }
    },
    2000,
  );

  useSequentialPoll(
    () => fetchApi<any>('/api/status'),
    (status) => {
      if (status && status.packetsPerSecond > 0) {
        const item: LiveFeedItem = {
          id: `pps-${Date.now()}`,
          time: new Date().toLocaleTimeString('en-GB'),
          message: `${status.packetsPerSecond} pkt/s on Ch ${status.currentChannel} (${status.nearbyApCount} APs)`,
          tone: 'success',
        };
        setFeed((prev) => [item, ...prev.filter((p) => !p.id.startsWith('pps-'))].slice(0, 30));
      }
    },
    8000,
  );

  return feed;
}

export function useSystemStatus(): SystemStatus {
  const [status, setStatus] = useState<SystemStatus>(initialSystemStatus);

  useSequentialPoll(
    () => fetchApi<SystemStatus>('/api/status'),
    (data) => setStatus(data),
    3000,
  );

  return status;
}

export function useTrafficHistory(): TrafficPoint[] {
  const [traffic, setTraffic] = useState<TrafficPoint[]>([]);

  useSequentialPoll(
    () => fetchApi<any[]>('/api/traffic'),
    (data) => {
      if (Array.isArray(data)) {
        const points: TrafficPoint[] = data.map((d) => ({
          t: d.timestamp || '',
          beacon: d.beacon || 0,
          probeRequest: d.probe_req || 0,
          auth: d.auth || 0,
          assoc: 0,
          disassoc: d.disassoc || 0,
          deauth: d.deauth || 0,
          packetRate: d.total_pps || 0,
        }));
        setTraffic(points);
      }
    },
    2000,
  );

  return traffic;
}
