import { useState, useEffect } from 'react';
import { BrainCircuit, Layers, ArrowUp, ArrowDown, Info } from 'lucide-react';
import Card from '../components/common/Card';

interface ShapFeature {
  feature: string;
  readable?: string;
  shap_value: number;
  feature_value: number;
  contribution_pct: number;
  /** 'supports' raises the probability of the predicted label; older records used 'attack'/'normal'. */
  direction: 'supports' | 'opposes' | 'attack' | 'normal';
}

interface ExplanationV1 {
  id: number;
  time: string;
  label: string;
  confidence: number;
  prediction_id: number | null;
  bssid: string | null;
  base_value: number | null;
  explain_ms: number | null;
  model_dir: string | null;
  top_features: ShapFeature[];
}

interface ParsedShap {
  id: number;
  timestamp: string;
  label: string;
  confidence: number;
  bssid: string | null;
  baseValue: number | null;
  explainMs: number | null;
  modelDir: string | null;
  features: ShapFeature[];
}

async function fetchShap(): Promise<ParsedShap[] | null> {
  try {
    const res = await fetch('/api/v1/ai/explanations?limit=50');
    if (!res.ok) return null;
    const body = await res.json();
    const items: ExplanationV1[] = Array.isArray(body?.items) ? body.items : [];
    return items.map((r) => ({
      id: r.id,
      timestamp: r.time,
      label: r.label,
      confidence: r.confidence,
      bssid: r.bssid,
      baseValue: r.base_value,
      explainMs: r.explain_ms,
      modelDir: r.model_dir,
      features: Array.isArray(r.top_features) ? r.top_features : [],
    }));
  } catch {
    return null;
  }
}

function FeatureBar({ feature }: { feature: ShapFeature }) {
  const maxWidth = 80;
  const width = Math.min(feature.contribution_pct, 100) * (maxWidth / 100);
  const isAttack = feature.direction === 'supports' || feature.direction === 'attack';

  return (
    <div className="flex items-center gap-2 py-1.5 flex-wrap sm:flex-nowrap">
      <div className="w-full sm:w-[260px] shrink-0 sm:text-right">
        <span className="text-[11px] text-[var(--color-text-secondary)] block break-words" title={feature.feature}>
          {feature.readable || feature.feature}
        </span>
        <span className="text-[10px] font-mono text-[var(--color-text-muted)] block truncate">
          {feature.feature} = {feature.feature_value}
        </span>
      </div>
      <div className="flex-1 flex items-center gap-2 w-full min-w-0">
        <div className="flex-1 h-5 rounded bg-[var(--color-bg)] border border-[var(--color-border-soft)] relative overflow-hidden">
          <div
            className={`h-full rounded transition-all duration-500 ${
              isAttack ? 'bg-red-500/60' : 'bg-green-500/60'
            }`}
            style={{ width: `${width}%` }}
          />
          <span className="absolute inset-0 flex items-center px-2 text-[10px] font-mono">
            {feature.shap_value > 0 ? '+' : ''}{feature.shap_value.toFixed(4)}
          </span>
        </div>
        <span className="text-[10px] w-12 text-right shrink-0 data-mono text-[var(--color-text-muted)]">
          {feature.contribution_pct.toFixed(1)}%
        </span>
        {isAttack ? (
          <ArrowUp size={12} className="text-red-400 shrink-0" />
        ) : (
          <ArrowDown size={12} className="text-green-400 shrink-0" />
        )}
      </div>
    </div>
  );
}

export default function ShapExplainability() {
  const [explanations, setExplanations] = useState<ParsedShap[]>([]);
  const [selected, setSelected] = useState<number>(0);

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      const data = await fetchShap();
      if (!cancelled && data) setExplanations(data);
      if (!cancelled) setTimeout(poll, 5000);
    };
    poll();
    return () => { cancelled = true; };
  }, []);

  const current = explanations[selected] || null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold flex items-center gap-2">
          <Layers size={20} className="text-[var(--color-accent-blue)]" />
          SHAP Explainability
        </h1>
        <p className="text-sm text-[var(--color-text-secondary)] mt-1">
          Understand <em>why</em> the AI classified each prediction. SHAP values show feature contributions.
        </p>
      </div>

      {/* Info banner */}
      <Card className="p-4 flex items-start gap-3" delay={0.02}>
        <Info size={16} className="text-[var(--color-accent-blue)] mt-0.5 shrink-0" />
        <div className="text-xs text-[var(--color-text-secondary)]">
          <p className="font-medium text-[var(--color-text)]">What are SHAP values?</p>
          <p className="mt-1">
            SHAP (SHapley Additive exPlanations) gives each feature a value showing how much it raised (red, positive)
            or lowered (green, negative) the probability of the predicted label for that 1-second window. The base value
            plus all contributions equals the predicted probability.
          </p>
        </div>
      </Card>

      {explanations.length > 0 ? (
        <>
          {/* Prediction selector */}
          <Card className="p-4" delay={0.04}>
            <div className="flex items-center gap-3 flex-wrap">
              <p className="text-xs text-[var(--color-text-muted)]">Recent Predictions:</p>
              <div className="flex gap-2 flex-wrap">
                {explanations.slice(0, 10).map((ex, i) => (
                  <button
                    key={ex.id}
                    onClick={() => setSelected(i)}
                    className={`px-3 py-1.5 rounded text-xs font-medium border transition-all ${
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

          {/* Selected explanation */}
          {current && (
            <Card className="p-5" delay={0.06}>
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h3 className="text-sm font-semibold flex items-center gap-2">
                    <BrainCircuit size={14} className="text-[var(--color-accent-warning)]" />
                    Prediction: <span className="text-[var(--color-accent-danger)]">{current.label}</span>
                  </h3>
                  <p className="text-xs text-[var(--color-text-muted)] mt-0.5">
                    Confidence: {(current.confidence * 100).toFixed(1)}% • Time: {current.timestamp}
                    {current.bssid && <> • BSSID: <span className="data-mono">{current.bssid}</span></>}
                  </p>
                  <p className="text-[10px] text-[var(--color-text-muted)] mt-0.5">
                    {current.baseValue !== null && <>Base value {current.baseValue.toFixed(3)} • </>}
                    {current.explainMs !== null && <>computed in {current.explainMs.toFixed(0)} ms • </>}
                    model {current.modelDir || 'unknown'}
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-xs text-[var(--color-text-muted)]">Features shown</p>
                  <p className="text-lg font-bold data-mono">{current.features.length}</p>
                </div>
              </div>

              {/* Feature importance bars */}
              <div className="space-y-0.5">
                <div className="hidden sm:flex items-center gap-2 py-1 mb-2 border-b border-[var(--color-border-soft)]">
                  <div className="w-[260px] shrink-0 text-right text-[10px] font-medium text-[var(--color-text-muted)] uppercase">
                    Feature Name
                  </div>
                  <div className="flex-1 text-[10px] font-medium text-[var(--color-text-muted)] uppercase">
                    SHAP Contribution
                  </div>
                  <span className="text-[10px] w-12 text-right shrink-0 font-medium text-[var(--color-text-muted)] uppercase">%</span>
                  <span className="w-3 shrink-0" />
                </div>
                {current.features.map((feat, i) => (
                  <FeatureBar key={i} feature={feat} />
                ))}
              </div>

              {/* Legend */}
              <div className="mt-4 flex items-center gap-6 text-[10px] text-[var(--color-text-muted)]">
                <span className="flex items-center gap-1">
                  <span className="w-3 h-3 rounded bg-red-500/60" /> Raises the probability of {current.label}
                </span>
                <span className="flex items-center gap-1">
                  <span className="w-3 h-3 rounded bg-green-500/60" /> Lowers the probability of {current.label}
                </span>
              </div>
            </Card>
          )}
        </>
      ) : (
        <Card className="p-8 text-center" delay={0.04}>
          <BrainCircuit size={40} className="mx-auto text-[var(--color-text-muted)] mb-3" />
          <p className="text-sm text-[var(--color-text-secondary)]">No SHAP explanations yet</p>
          <p className="text-xs text-[var(--color-text-muted)] mt-1">
            An explanation is stored each time the ML model predicts an attack with at least 50% confidence.
          </p>
        </Card>
      )}
    </div>
  );
}
