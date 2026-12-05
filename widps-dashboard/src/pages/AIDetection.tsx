import { useState, useEffect } from 'react';
import { BrainCircuit, Clock, ShieldCheck, Cpu, Layers, Activity, TrendingUp, Grid3X3 } from 'lucide-react';
import Card from '../components/common/Card';

interface AiPrediction {
  label: string;
  confidence: number;
  threat_score: number;
  inference_ms: number;
  frame_count: number;
  isolation_forest?: { is_anomaly: boolean; confidence: number; anomaly_score: number };
}

interface PredictionHistoryItem {
  timestamp: string;
  label: string;
  confidence: number;
  threat_score: number;
  frame_count: number;
  bssid?: string | null;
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

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      const pred = await fetchAi<AiPrediction>('/api/ai/predict');
      const thr = await fetchAi<ThreatProfile[]>('/api/threats');
      const hist = await fetchAi<PredictionHistoryItem[]>('/api/ai/history');
      const sys = await fetchAi<{ aiModelStatus?: string }>('/api/status');
      if (!cancelled) {
        if (pred) setPrediction(pred);
        if (thr) setThreats(thr);
        if (hist) setHistory(hist);
        if (sys?.aiModelStatus) setAiStatusText(sys.aiModelStatus);
      }
      if (!cancelled) setTimeout(poll, 3000);
    };
    poll();
    return () => { cancelled = true; };
  }, []);

  // Fetch cached hold-out evaluation report once on mount
  useEffect(() => {
    let cancelled = false;
    const loadEval = async () => {
      const data =
        (await fetchAi<ConfusionMatrixData>('/api/v1/ai/evaluation')) ||
        (await fetchAi<ConfusionMatrixData>('/api/ai/accuracy'));
      if (!cancelled && data && data.matrix) {
        setConfusionMatrix(data);
      }
    };
    loadEval();
    return () => { cancelled = true; };
  }, []);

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

      {/* Prediction History */}
      {history.length > 0 && (
        <Card className="p-5" delay={0.18}>
          <div className="flex items-center gap-2 mb-3">
            <Clock size={16} className="text-[var(--color-text-secondary)]" />
            <h3 className="text-sm font-semibold">Prediction History ({history.length})</h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs min-w-[500px]">
              <thead>
                <tr className="border-b border-[var(--color-border-soft)] text-[10px] text-[var(--color-text-muted)] uppercase">
                  <th className="py-2 text-left">Time</th>
                  <th className="py-2 text-left">Classification</th>
                  <th className="py-2 text-right">Confidence</th>
                  <th className="py-2 text-right">Score</th>
                  <th className="py-2 text-right hidden sm:table-cell">Frames</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-border-soft)]">
                {history.slice(0, 20).map((h, i) => (
                  <tr key={i}>
                    <td className="py-1.5 data-mono text-[var(--color-text-muted)]">{h.timestamp}</td>
                    <td className={`py-1.5 font-medium ${h.label === 'Normal' ? 'text-[var(--color-accent-green)]' : 'text-[var(--color-accent-danger)]'}`}>
                      {h.label}
                    </td>
                    <td className="py-1.5 text-right data-mono">{(h.confidence * 100).toFixed(0)}%</td>
                    <td className="py-1.5 text-right data-mono">{h.threat_score}</td>
                    <td className="py-1.5 text-right data-mono hidden sm:table-cell">{h.frame_count}</td>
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
