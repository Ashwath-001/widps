import { useState, useEffect } from 'react';
import { BrainCircuit, Layers, ArrowUp, ArrowDown, Info, Eye } from 'lucide-react';
import Card from '../components/common/Card';

interface ShapFeature {
  feature: string;
  shap_value: number;
  feature_value: number;
  contribution_pct: number;
  direction: 'attack' | 'normal';
}

interface ShapRecord {
  timestamp: string;
  prediction_label: string;
  confidence: number;
  top_features: string; // JSON string
  shap_values: string;  // JSON string
}

interface ParsedShap {
  timestamp: string;
  label: string;
  confidence: number;
  features: ShapFeature[];
}

const SAMPLE_EXPLANATION: ParsedShap = {
  timestamp: 'Sample Walkthrough',
  label: 'Deauth_Flood',
  confidence: 0.94,
  features: [
    { feature: 'deauth_disassoc_ratio', shap_value: 0.412, feature_value: 0.88, contribution_pct: 42.5, direction: 'attack' },
    { feature: 'tfidf_t0s12_b1_r1_p0_rt0_d0', shap_value: 0.248, feature_value: 0.74, contribution_pct: 25.6, direction: 'attack' },
    { feature: 'broadcast_ratio', shap_value: 0.136, feature_value: 0.91, contribution_pct: 14.0, direction: 'attack' },
    { feature: 'inter_frame_time_mean', shap_value: 0.089, feature_value: 0.004, contribution_pct: 9.2, direction: 'attack' },
    { feature: 'beacon_ratio', shap_value: -0.054, feature_value: 0.06, contribution_pct: 5.6, direction: 'normal' },
  ],
};

async function fetchShap(): Promise<ParsedShap[]> {
  const tryParse = (raw: ShapRecord[]): ParsedShap[] =>
    raw.map((r) => ({
      timestamp: r.timestamp,
      label: r.prediction_label,
      confidence: r.confidence,
      features: (() => {
        try {
          return JSON.parse(r.top_features);
        } catch {
          return [];
        }
      })(),
    }));

  try {
    const res = await fetch('/api/ai/shap');
    if (res.ok) return tryParse(await res.json());
  } catch { /* offline */ }
  return [];
}

function FeatureBar({ feature }: { feature: ShapFeature }) {
  const width = Math.min(feature.contribution_pct, 100);
  const isAttack = feature.direction === 'attack';

  return (
    <div className="flex items-center gap-3 py-1.5 flex-wrap sm:flex-nowrap">
      <div className="w-full sm:w-[220px] shrink-0 sm:text-right">
        <span className="text-[11px] font-mono text-[var(--color-text-secondary)] truncate block" title={feature.feature}>
          {feature.feature}
        </span>
      </div>
      <div className="flex-1 flex items-center gap-2.5 w-full min-w-0">
        <div className="flex-1 h-6 rounded-md bg-[var(--color-bg)] border border-[var(--color-border-soft)] relative overflow-hidden">
          <div
            className={`h-full rounded-md transition-all duration-500 ${
              isAttack ? 'bg-red-500/55' : 'bg-emerald-500/55'
            }`}
            style={{ width: `${width}%` }}
          />
          <span className="absolute inset-0 flex items-center justify-between px-2.5 text-[10px] font-mono">
            <span>{feature.shap_value > 0 ? '+' : ''}{feature.shap_value.toFixed(4)}</span>
            <span className="text-[var(--color-text-muted)]">val={feature.feature_value}</span>
          </span>
        </div>
        <span className="text-[11px] w-12 text-right shrink-0 data-mono text-[var(--color-text-muted)]">
          {feature.contribution_pct.toFixed(1)}%
        </span>
        {isAttack ? (
          <ArrowUp size={13} className="text-red-400 shrink-0" />
        ) : (
          <ArrowDown size={13} className="text-emerald-400 shrink-0" />
        )}
      </div>
    </div>
  );
}

export default function ShapExplainability() {
  const [explanations, setExplanations] = useState<ParsedShap[]>([]);
  const [selected, setSelected] = useState<number>(0);
  const [showSample, setShowSample] = useState<boolean>(false);

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      const data = await fetchShap();
      if (!cancelled) setExplanations(data);
      if (!cancelled) setTimeout(poll, 5000);
    };
    poll();
    return () => {
      cancelled = true;
    };
  }, []);

  const current = explanations[selected] || (showSample ? SAMPLE_EXPLANATION : null);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold flex items-center gap-2">
            <Layers size={20} className="text-[var(--color-accent-blue)]" />
            SHAP Explainability
          </h1>
          <p className="text-sm text-[var(--color-text-secondary)] mt-1">
            Inspect why the Random Forest model classified each 1-second per-BSSID window.
          </p>
        </div>

        {explanations.length === 0 && (
          <button
            type="button"
            onClick={() => setShowSample((s) => !s)}
            className="h-9 px-3.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] text-xs font-medium flex items-center gap-1.5 hover:border-sky-400/50 transition-colors self-start sm:self-auto cursor-pointer"
          >
            <Eye size={13} className="text-sky-400" />
            {showSample ? 'Hide Sample Walkthrough' : 'Preview Sample Explanation'}
          </button>
        )}
      </div>

      {/* Pipeline Explanation Grid */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Card className="p-4 flex items-start gap-3" delay={0.02}>
          <Info size={16} className="text-[var(--color-accent-blue)] mt-0.5 shrink-0" />
          <div className="text-xs text-[var(--color-text-secondary)]">
            <p className="font-semibold text-[var(--color-text)]">1. Feature Extraction (120 Dims)</p>
            <p className="mt-1 leading-relaxed">
              Each 1s per-BSSID management window computes 20 timing/RSSI/frame-ratio stats plus 100 TF-IDF frame-token n-grams.
            </p>
          </div>
        </Card>
        <Card className="p-4 flex items-start gap-3" delay={0.04}>
          <BrainCircuit size={16} className="text-sky-400 mt-0.5 shrink-0" />
          <div className="text-xs text-[var(--color-text-secondary)]">
            <p className="font-semibold text-[var(--color-text)]">2. Exact TreeExplainer</p>
            <p className="mt-1 leading-relaxed">
              Whenever the Random Forest predicts an attack with confidence &ge; 50%, <code className="data-mono">shap_explainer.py</code> computes exact Shapley values.
            </p>
          </div>
        </Card>
        <Card className="p-4 flex items-start gap-3" delay={0.06}>
          <Layers size={16} className="text-emerald-400 mt-0.5 shrink-0" />
          <div className="text-xs text-[var(--color-text-secondary)]">
            <p className="font-semibold text-[var(--color-text)]">3. SQLite Persistence</p>
            <p className="mt-1 leading-relaxed">
              Explanations with confidence &ge; 70% are saved to <code className="data-mono">shap_explanations</code> and queried live via <code className="data-mono">/api/ai/shap</code>.
            </p>
          </div>
        </Card>
      </div>

      {explanations.length > 0 && (
        <Card className="p-4" delay={0.04}>
          <div className="flex items-center gap-3 flex-wrap">
            <p className="text-xs text-[var(--color-text-muted)]">Recent Predictions:</p>
            <div className="flex gap-2 flex-wrap">
              {explanations.slice(0, 10).map((ex, i) => (
                <button
                  key={i}
                  onClick={() => setSelected(i)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-all cursor-pointer ${
                    selected === i
                      ? 'bg-[var(--color-accent-blue)] text-white border-[var(--color-accent-blue)]'
                      : 'bg-[var(--color-card)] text-[var(--color-text-secondary)] border-[var(--color-border)] hover:border-[var(--color-accent-blue)]'
                  }`}
                >
                  {ex.label} ({(ex.confidence * 100).toFixed(0)}%)
                </button>
              ))}
            </div>
          </div>
        </Card>
      )}

      {current ? (
        <Card className="p-5 sm:p-6" delay={0.06}>
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-5 pb-4 border-b border-[var(--color-border-soft)]">
            <div>
              <h3 className="text-sm sm:text-base font-semibold flex items-center gap-2">
                <BrainCircuit size={16} className="text-[var(--color-accent-warning)]" />
                Prediction: <span className="text-[var(--color-accent-danger)]">{current.label}</span>
                {showSample && explanations.length === 0 && (
                  <span className="text-[10px] data-mono px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-400 border border-sky-400/30">
                    SAMPLE PREVIEW
                  </span>
                )}
              </h3>
              <p className="text-xs text-[var(--color-text-muted)] mt-1">
                Confidence: {(current.confidence * 100).toFixed(1)}% • Recorded: {current.timestamp}
              </p>
            </div>
            <div className="sm:text-right">
              <p className="text-[10px] uppercase tracking-wider text-[var(--color-text-muted)]">Top Features Shown</p>
              <p className="text-xl font-bold data-mono">{current.features.length}</p>
            </div>
          </div>

          <div className="space-y-1">
            <div className="hidden sm:flex items-center gap-3 py-1.5 mb-2 border-b border-[var(--color-border-soft)]">
              <div className="w-[220px] shrink-0 text-right text-[10px] font-medium text-[var(--color-text-muted)] uppercase">
                Feature Name
              </div>
              <div className="flex-1 text-[10px] font-medium text-[var(--color-text-muted)] uppercase">
                SHAP Impact &amp; Feature Value
              </div>
              <span className="text-[10px] w-12 text-right shrink-0 font-medium text-[var(--color-text-muted)] uppercase">Weight</span>
              <span className="w-3.5 shrink-0" />
            </div>
            {current.features.map((feat, i) => (
              <FeatureBar key={i} feature={feat} />
            ))}
          </div>

          <div className="mt-5 pt-4 border-t border-[var(--color-border-soft)] flex flex-wrap items-center gap-6 text-xs text-[var(--color-text-muted)]">
            <span className="flex items-center gap-2">
              <span className="w-3 h-3 rounded bg-red-500/60" /> Positive SHAP (+): pushes toward attack classification
            </span>
            <span className="flex items-center gap-2">
              <span className="w-3 h-3 rounded bg-emerald-500/60" /> Negative SHAP (-): pushes toward normal traffic
            </span>
          </div>
        </Card>
      ) : (
        <Card className="p-10 text-center" delay={0.04}>
          <BrainCircuit size={40} className="mx-auto text-[var(--color-text-muted)] mb-3 opacity-60" />
          <p className="text-sm font-medium text-[var(--color-text)]">No Live Attack SHAP Explanations Recorded Yet</p>
          <p className="text-xs text-[var(--color-text-muted)] max-w-lg mx-auto mt-1.5 leading-relaxed">
            Explanations are generated automatically in real time when the ML engine classifies an attack window with confidence &ge; 70% during live monitor-mode capture. Click <strong>Preview Sample Explanation</strong> above to inspect the waterfall format.
          </p>
        </Card>
      )}
    </div>
  );
}
