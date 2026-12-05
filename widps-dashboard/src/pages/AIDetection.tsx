import { useState, useEffect, useCallback } from 'react';
import { BrainCircuit, Clock, ShieldCheck, Cpu, Layers, Activity, TrendingUp, Grid3X3, RefreshCw } from 'lucide-react';
import Card from '../components/common/Card';
import { useToastContext } from '../hooks/useToastContext';
import { useSession } from '../components/auth/SessionContext';

interface AiPrediction {
  label: string;
  confidence: number;
  threat_score: number;
  inference_ms: number;
  frame_count: number;
  isolation_forest?: { is_anomaly: boolean; confidence: number; anomaly_score: number };
}

interface PredictionHistoryItem {
  id: number;
  timestamp: string;
  label: string;
  confidence: number;
  threat_score: number;
  frame_count: number;
  bssid?: string | null;
  has_features?: boolean;
}

interface OnlineLearningStatus {
  total_confirmed_samples: number;
  pending_retrain: number;
  retrain_threshold: number;
  status: string;
  retraining?: boolean;
  last_result?: string | null;
}

interface ThreatProfile {
  bssid: string;
  ssid: string | null;
  score: number;
  evidence: { source: string; weight: number; description: string; timestamp: string }[];
  verdict: string;
  attack_tactic?: string;
  alert_count: number;
}

interface ConfusionMatrixData {
  matrix: number[][];
  labels: string[];
  accuracy: number;
  total_samples: number;
  f1_macro?: number;
  method?: string;
  model_dir?: string;
  test_files?: number;
  grouped_cv?: { scheme: string; accuracy_mean: number; f1_macro_mean: number };
}

async function fetchAi<T>(endpoint: string): Promise<T | null> {
  try {
    const res = await fetch(endpoint);
    if (res.ok) return res.json();
  } catch {}

  // Fallback to direct backend URL (dev without proxy)
  const candidates: string[] = []; // same-origin only: the API has no CORS
  for (const base of candidates) {
    try {
      const res = await fetch(`${base}${endpoint}`);
      if (res.ok) return res.json();
    } catch { /* next */ }
  }
  return null;
}

export default function AIDetection() {
  const [prediction, setPrediction] = useState<AiPrediction | null>(null);
  const [threats, setThreats] = useState<ThreatProfile[]>([]);
  const [history, setHistory] = useState<PredictionHistoryItem[]>([]);
  const [confusionMatrix, setConfusionMatrix] = useState<ConfusionMatrixData | null>(null);
  const [aiStatusText, setAiStatusText] = useState<string>('');
  const [onlineStatus, setOnlineStatus] = useState<OnlineLearningStatus | null>(null);
  const [markingId, setMarkingId] = useState<number | null>(null);
  const [markedIds, setMarkedIds] = useState<Record<number, boolean>>({});
  const [retrainBusy, setRetrainBusy] = useState(false);

  const toast = useToastContext();
  const { session } = useSession() ?? {};
  const isAdmin = session?.role === 'admin';

  const loadEvaluation = useCallback(async () => {
    const data =
      (await fetchAi<ConfusionMatrixData>('/api/v1/ai/evaluation')) ||
      (await fetchAi<ConfusionMatrixData>('/api/ai/accuracy'));
    if (data && data.matrix) {
      setConfusionMatrix(data);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      const [pred, thr, hist, sys, ol] = await Promise.all([
        fetchAi<AiPrediction>('/api/ai/predict'),
        fetchAi<ThreatProfile[]>('/api/threats'),
        fetchAi<PredictionHistoryItem[]>('/api/ai/history'),
        fetchAi<{ aiModelStatus?: string }>('/api/status'),
        fetchAi<OnlineLearningStatus>('/api/online-learning/status'),
      ]);
      if (!cancelled) {
        if (pred) setPrediction(pred);
        if (thr) setThreats(thr);
        if (hist) setHistory(hist);
        if (sys?.aiModelStatus) setAiStatusText(sys.aiModelStatus);
        if (ol) setOnlineStatus(ol);
      }
      if (!cancelled) setTimeout(poll, 3000);
    };
    poll();
    return () => { cancelled = true; };
  }, []);

  // Fetch cached hold-out evaluation report once on mount
  useEffect(() => {
    loadEvaluation();
  }, [loadEvaluation]);

  const markPredictionBenign = async (item: PredictionHistoryItem) => {
    setMarkingId(item.id);
    try {
      const res = await fetch(`/api/ai/predictions/${item.id}/benign`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ whitelist: true }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast.show(data?.error?.message || data?.error || 'Failed to queue benign sample', 'error');
        return;
      }
      setMarkedIds((prev) => ({ ...prev, [item.id]: true }));
      const ol = await fetchAi<OnlineLearningStatus>('/api/online-learning/status');
      if (ol) setOnlineStatus(ol);
      const wlMsg = data.whitelisted && data.bssid ? ` + whitelisted ${data.bssid}` : '';
      toast.show(`Queued Normal sample #${data.sample_id}${wlMsg} (${data.pending_retrain}/${data.retrain_threshold} pending)`, 'success');
    } catch {
      toast.show('Benign feedback request failed', 'error');
    } finally {
      setMarkingId(null);
    }
  };

  const triggerOnlineRetrain = async (force: boolean) => {
    setRetrainBusy(true);
    try {
      const res = await fetch('/api/online-learning/retrain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ force }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast.show(data?.error?.message || data?.error || 'Could not start online retrain', 'error');
        return;
      }
      toast.show('Online retraining started in background (safety-gated)...', 'info');
      const ol = await fetchAi<OnlineLearningStatus>('/api/online-learning/status');
      if (ol) setOnlineStatus(ol);
      setTimeout(() => { loadEvaluation(); }, 5000);
    } catch {
      toast.show('Retrain request failed', 'error');
    } finally {
      setRetrainBusy(false);
    }
  };

  const supervisorOnline = aiStatusText.toLowerCase().includes('running');
  const modelOnline = prediction !== null && prediction.frame_count > 0;
  const badgeLabel = modelOnline
    ? 'Model Online (Active)'
    : supervisorOnline
      ? 'Model Loaded (Standby)'
      : 'Model Offline';
  const badgeStyle = modelOnline
    ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
    : supervisorOnline
      ? 'bg-sky-500/15 text-sky-400 border-sky-500/30'
      : 'bg-yellow-500/15 text-yellow-400 border-yellow-500/30';

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-xl font-semibold">AI Detection Engine</h1>
          <p className="text-sm text-[var(--color-text-secondary)] mt-1">
            Random Forest classifier (scikit-learn, Python process) + Isolation Forest + composite threat scoring.
          </p>
        </div>
        <span className={`px-3 py-1.5 rounded-full text-xs font-semibold border ${badgeStyle}`}>
          {badgeLabel}
        </span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="p-4" delay={0.02}>
          <div className="flex items-center gap-2 mb-2">
            <BrainCircuit size={14} className="text-[var(--color-accent-blue)]" />
            <p className="text-xs text-[var(--color-text-muted)] uppercase">Current Prediction</p>
          </div>
          <p className={`text-lg font-bold ${prediction?.label === 'Normal' ? 'text-[var(--color-accent-green)]' : 'text-[var(--color-accent-danger)]'}`}>
            {prediction?.label || 'Waiting...'}
          </p>
          {prediction?.isolation_forest && (
            <p className="text-[10px] text-[var(--color-text-muted)] mt-1 data-mono">
              Isolation Forest: {prediction.isolation_forest.is_anomaly ? 'anomalous window' : 'within normal range'} (score {prediction.isolation_forest.anomaly_score.toFixed(3)})
            </p>
          )}
        </Card>
        <Card className="p-4" delay={0.04}>
          <div className="flex items-center gap-2 mb-2">
            <TrendingUp size={14} className="text-[var(--color-accent-green)]" />
            <p className="text-xs text-[var(--color-text-muted)] uppercase">Confidence</p>
          </div>
          <p className="text-lg font-bold data-mono">
            {prediction ? `${(prediction.confidence * 100).toFixed(1)}%` : '-'}
          </p>
        </Card>
        <Card className="p-4" delay={0.06}>
          <div className="flex items-center gap-2 mb-2">
            <Clock size={14} className="text-[var(--color-accent-warning)]" />
            <p className="text-xs text-[var(--color-text-muted)] uppercase">Inference Time</p>
          </div>
          <p className="text-lg font-bold data-mono">
            {prediction ? `${prediction.inference_ms.toFixed(3)} ms` : '-'}
          </p>
        </Card>
        <Card className="p-4" delay={0.08}>
          <div className="flex items-center gap-2 mb-2">
            <Activity size={14} className="text-[var(--color-accent-blue)]" />
            <p className="text-xs text-[var(--color-text-muted)] uppercase">Frames/Window</p>
          </div>
          <p className="text-lg font-bold data-mono">{prediction?.frame_count || 0}</p>
        </Card>
      </div>

      {threats.length > 0 && (
        <Card className="p-5" delay={0.10}>
          <div className="flex items-center gap-2 mb-4">
            <ShieldCheck size={16} className="text-[var(--color-accent-danger)]" />
            <h3 className="text-sm font-semibold">Active Threat Profiles ({threats.length})</h3>
          </div>
          <div className="space-y-3">
            {threats.map((t) => (
              <div key={t.bssid} className="p-4 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
                <div className="flex items-center justify-between mb-2">
                  <div>
                    <p className="text-sm font-medium">{t.ssid || '<Unknown SSID>'}</p>
                    <p className="text-xs data-mono text-[var(--color-accent-blue)]">{t.bssid}</p>
                  </div>
                  <div className="text-right">
                    <p className={`text-lg font-bold data-mono ${
                      t.score >= 85 ? 'text-[var(--color-accent-danger)]' :
                      t.score >= 60 ? 'text-[var(--color-accent-warning)]' :
                      'text-[var(--color-text-secondary)]'
                    }`}>{t.score.toFixed(0)}/100</p>
                    <p className="text-[10px] text-[var(--color-text-muted)]">
                      {t.verdict}{t.attack_tactic ? ` · ${t.attack_tactic}` : ''}
                    </p>
                  </div>
                </div>
                <div className="w-full h-2 rounded-full bg-[var(--color-border)] overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-500 ${
                      t.score >= 85 ? 'bg-[var(--color-accent-danger)]' :
                      t.score >= 60 ? 'bg-[var(--color-accent-warning)]' :
                      'bg-[var(--color-accent-blue)]'
                    }`}
                    style={{ width: `${Math.min(t.score, 100)}%` }}
                  />
                </div>
                {t.evidence.length > 0 && (
                  <div className="mt-3 space-y-1">
                    {t.evidence.slice(-3).map((e, i) => (
                      <div key={i} className="flex items-center gap-2 text-[11px] text-[var(--color-text-muted)]">
                        <span className="px-1.5 py-0.5 rounded bg-[var(--color-card)] text-[10px] font-medium">{e.source}</span>
                        <span className="truncate">{e.description}</span>
                        <span className="ml-auto shrink-0 data-mono text-[var(--color-accent-warning)]">+{e.weight.toFixed(0)}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </Card>
      )}

      <Card className="p-5" delay={0.14}>
        <div className="flex items-center gap-2 mb-3">
          <Cpu size={16} className="text-[var(--color-accent-blue)]" />
          <h3 className="text-sm font-semibold">Model Information</h3>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
          <div className="p-3 rounded bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
            <p className="font-semibold text-[var(--color-text)]">Architecture</p>
            <p className="text-[var(--color-text-muted)] mt-1">Random Forest (150 trees, depth 15) on 1-second windows: 20 window statistics + 100 TF-IDF frame-token n-grams. SHAP explains confident attack predictions.</p>
          </div>
          <div className="p-3 rounded bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
            <p className="font-semibold text-[var(--color-text)]">Classes (6)</p>
            <p className="text-[var(--color-text-muted)] mt-1">Normal, Deauth_Flood, Auth_Flood, Evil_Twin, Krack, Kr00k</p>
          </div>
          <div className="p-3 rounded bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
            <p className="font-semibold text-[var(--color-text)]">Performance</p>
            <p className="text-[var(--color-text-muted)] mt-1">
              {confusionMatrix
                ? `Accuracy ${(confusionMatrix.accuracy * 100).toFixed(1)}%${confusionMatrix.f1_macro !== undefined ? `, macro F1 ${confusionMatrix.f1_macro.toFixed(3)}` : ''} on ${confusionMatrix.total_samples} windows${confusionMatrix.test_files ? ` from ${confusionMatrix.test_files} unseen capture files` : ''}.`
                : 'No evaluation report found for the active model directory.'}
            </p>
          </div>
        </div>
      </Card>

      <Card className="p-5" delay={0.16}>
        <div className="flex items-center gap-2 mb-3">
          <Layers size={16} className="text-[var(--color-accent-green)]" />
          <h3 className="text-sm font-semibold">Detection Layers (3-tier fusion)</h3>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
          <div className="p-3 rounded bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
            <p className="font-semibold text-[var(--color-text)]">Layer 1: Rule-Based</p>
            <p className="text-[var(--color-text-muted)] mt-1">7 detectors (Deauth flood, Rogue AP, Karma, Seq anomaly, Probe flood, Beacon flood, Auth flood)</p>
          </div>
          <div className="p-3 rounded bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
            <p className="font-semibold text-[var(--color-text)]">Layer 2: ML Classification</p>
            <p className="text-[var(--color-text-muted)] mt-1">Supervised Random Forest + Isolation Forest anomaly detector on 1-second frame-token &amp; stat windows.</p>
          </div>
          <div className="p-3 rounded bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
            <p className="font-semibold text-[var(--color-text)]">Layer 3: Composite Scoring</p>
            <p className="text-[var(--color-text-muted)] mt-1">Per-BSSID evidence accumulation with time-decay. Fuses all layers into 0-100 threat score.</p>
          </div>
        </div>
      </Card>

      {/* Confusion Matrix */}
      {confusionMatrix && (
        <Card className="p-5" delay={0.17}>
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <Grid3X3 size={16} className="text-[var(--color-accent-blue)]" />
              <h3 className="text-sm font-semibold">Confusion Matrix</h3>
            </div>
            <span className="text-xs data-mono text-[var(--color-accent-green)]">
              Accuracy: {(confusionMatrix.accuracy * 100).toFixed(2)}%
              {confusionMatrix.f1_macro !== undefined && <> • macro F1 {confusionMatrix.f1_macro.toFixed(4)}</>} ({confusionMatrix.total_samples} windows)
            </span>
          </div>
          {confusionMatrix.method && (
            <p className="text-[10px] text-[var(--color-text-muted)] -mt-2 mb-3">
              {confusionMatrix.method}.
              {confusionMatrix.grouped_cv && <> {confusionMatrix.grouped_cv.scheme}: accuracy {(confusionMatrix.grouped_cv.accuracy_mean * 100).toFixed(1)}%, macro F1 {confusionMatrix.grouped_cv.f1_macro_mean.toFixed(3)}.</>}
              {confusionMatrix.model_dir && <> Model: {confusionMatrix.model_dir}.</>}
            </p>
          )}
          <div className="overflow-x-auto">
            <table className="text-[11px] border-collapse">
              <thead>
                <tr>
                  <th className="px-2 py-1.5 text-left text-[var(--color-text-muted)]">Actual ↓ / Pred →</th>
                  {confusionMatrix.labels.map((lbl) => (
                    <th key={lbl} className="px-2 py-1.5 text-center font-medium text-[var(--color-text-secondary)] whitespace-nowrap">{lbl}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {confusionMatrix.matrix.map((row, ri) => (
                  <tr key={ri}>
                    <td className="px-2 py-1.5 font-medium text-[var(--color-text-secondary)] whitespace-nowrap">{confusionMatrix.labels[ri]}</td>
                    {row.map((val, ci) => {
                      const rowSum = row.reduce((a, b) => a + b, 0);
                      const ratio = rowSum > 0 ? val / rowSum : 0;
                      const isDiag = ri === ci;
                      const bg = isDiag
                        ? `rgba(34, 197, 94, ${Math.max(0.1, ratio * 0.8)})`
                        : val > 0
                          ? `rgba(239, 68, 68, ${Math.min(0.7, ratio * 1.5)})`
                          : 'transparent';
                      return (
                        <td
                          key={ci}
                          className="px-2 py-1.5 text-center data-mono border border-[var(--color-border-soft)]"
                          style={{ backgroundColor: bg }}
                        >
                          {val}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {/* False-Positive Feedback & Online Retraining */}
      <Card className="p-5" delay={0.17}>
        <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
          <div className="flex items-center gap-2">
            <ShieldCheck size={16} className="text-[var(--color-accent-green)]" />
            <h3 className="text-sm font-semibold">False-Positive Mitigation &amp; Online Learning</h3>
          </div>
          {onlineStatus && (
            <span className="text-xs data-mono px-2 py-0.5 rounded bg-[var(--color-bg)] border border-[var(--color-border-soft)] text-[var(--color-text-secondary)]">
              {onlineStatus.retraining
                ? 'Retraining...'
                : `${onlineStatus.pending_retrain}/${onlineStatus.retrain_threshold} pending • ${onlineStatus.total_confirmed_samples} total`}
            </span>
          )}
        </div>
        <p className="text-xs text-[var(--color-text-muted)] mb-3">
          Mark any false-positive prediction in the history table below as benign to whitelist that BSSID immediately and queue its exact 120-feature window as <code className="text-[var(--color-text)]">Normal</code>. Retraining boosts confirmed samples (<code className="text-[var(--color-text)]">4.0x</code>), enforces hold-out accuracy (&ge;92%) and attack recall gates, and hot-reloads the live detector.
        </p>
        {onlineStatus && (
          <div className="space-y-3">
            <div className="w-full h-1.5 rounded bg-[var(--color-border-soft)] overflow-hidden">
              <div
                className="h-full bg-[var(--color-accent-green)] transition-all"
                style={{ width: `${Math.min(100, (onlineStatus.pending_retrain / Math.max(1, onlineStatus.retrain_threshold)) * 100)}%` }}
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-[var(--color-text-muted)] data-mono">
                Status: <span className="text-[var(--color-text)]">{onlineStatus.status}</span>
                {onlineStatus.last_result ? ` — ${onlineStatus.last_result}` : ''}
              </span>
              {isAdmin && (
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={retrainBusy || Boolean(onlineStatus.retraining) || onlineStatus.pending_retrain < onlineStatus.retrain_threshold}
                    onClick={() => triggerOnlineRetrain(false)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-medium bg-[var(--color-accent-blue)]/20 text-[var(--color-accent-blue)] border border-[var(--color-accent-blue)]/30 hover:bg-[var(--color-accent-blue)]/30 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                  >
                    <RefreshCw size={12} className={onlineStatus.retraining ? 'animate-spin' : ''} />
                    Retrain &amp; Hot-Reload
                  </button>
                  <button
                    type="button"
                    disabled={retrainBusy || Boolean(onlineStatus.retraining) || onlineStatus.pending_retrain === 0}
                    onClick={() => triggerOnlineRetrain(true)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-medium bg-[var(--color-bg)] text-[var(--color-text-secondary)] border border-[var(--color-border-soft)] hover:text-[var(--color-text)] disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                    title="Run gated retrain immediately even if pending samples are below threshold"
                  >
                    Force Retrain
                  </button>
                </div>
              )}
            </div>
          </div>
        )}
      </Card>

      {/* Prediction History */}
      {history.length > 0 && (
        <Card className="p-5" delay={0.18}>
          <div className="flex items-center gap-2 mb-3">
            <Clock size={16} className="text-[var(--color-text-secondary)]" />
            <h3 className="text-sm font-semibold">Prediction History ({history.length})</h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs min-w-[600px]">
              <thead>
                <tr className="border-b border-[var(--color-border-soft)] text-[10px] text-[var(--color-text-muted)] uppercase">
                  <th className="py-2 text-left">Time</th>
                  <th className="py-2 text-left">BSSID</th>
                  <th className="py-2 text-left">Classification</th>
                  <th className="py-2 text-right">Confidence</th>
                  <th className="py-2 text-right">Score</th>
                  <th className="py-2 text-right hidden sm:table-cell">Frames</th>
                  {isAdmin && <th className="py-2 text-right">Feedback</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-border-soft)]">
                {history.slice(0, 20).map((h, i) => (
                  <tr key={h.id ?? i}>
                    <td className="py-1.5 data-mono text-[var(--color-text-muted)]">{h.timestamp}</td>
                    <td className="py-1.5 data-mono text-[var(--color-text-secondary)]">{h.bssid || '—'}</td>
                    <td className={`py-1.5 font-medium ${h.label === 'Normal' ? 'text-[var(--color-accent-green)]' : 'text-[var(--color-accent-danger)]'}`}>
                      {h.label}
                    </td>
                    <td className="py-1.5 text-right data-mono">{(h.confidence * 100).toFixed(0)}%</td>
                    <td className="py-1.5 text-right data-mono">{h.threat_score}</td>
                    <td className="py-1.5 text-right data-mono hidden sm:table-cell">{h.frame_count}</td>
                    {isAdmin && (
                      <td className="py-1.5 text-right">
                        {h.label !== 'Normal' && h.has_features ? (
                          <button
                            type="button"
                            disabled={markingId === h.id || Boolean(markedIds[h.id])}
                            onClick={() => markPredictionBenign(h)}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-medium bg-[var(--color-accent-green)]/15 text-[var(--color-accent-green)] border border-[var(--color-accent-green)]/30 hover:bg-[var(--color-accent-green)]/25 disabled:opacity-45 disabled:cursor-not-allowed transition-colors"
                            title="Whitelist this BSSID and queue its 120-feature window as Normal"
                          >
                            <ShieldCheck size={11} />
                            {markedIds[h.id] ? 'Queued' : markingId === h.id ? 'Saving...' : 'Mark Benign'}
                          </button>
                        ) : (
                          <span className="text-[11px] text-[var(--color-text-muted)]">—</span>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
