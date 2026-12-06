import type { ApReconSnapshot } from '../../lib/reconApi';
import { formatTsfUptime } from '../../lib/reconApi';

export default function ReconForensicsPanel({
  dossier,
  compact = false,
}: {
  dossier: ApReconSnapshot;
  compact?: boolean;
}) {
  const isPinned = dossier.pinnedUntilMs > Date.now();

  return (
    <div className="space-y-2.5">
      <div className="text-[11px] leading-relaxed text-[var(--color-text-secondary)] bg-[var(--color-bg)] border border-[var(--color-border-soft)] rounded-lg px-2.5 py-2">
        {dossier.activitySummary}
      </div>

      <div className="flex flex-wrap gap-1.5 text-[10px] data-mono">
        {isPinned && (
          <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/35">
            CH {dossier.channel} PINNED
          </span>
        )}
        {dossier.lanArpMatch && (
          <span className="px-1.5 py-0.5 rounded bg-red-500/15 text-red-300 border border-red-500/35">
            LAN ARP MATCH
          </span>
        )}
        {dossier.tsfResets > 0 && (
          <span className="px-1.5 py-0.5 rounded bg-orange-500/15 text-orange-300 border border-orange-500/35">
            TSF RESETS ×{dossier.tsfResets}
          </span>
        )}
        {dossier.randomizedMac && (
          <span className="px-1.5 py-0.5 rounded bg-yellow-500/15 text-yellow-300 border border-yellow-500/35">
            LAA / RANDOM MAC
          </span>
        )}
        {dossier.hasWps && (
          <span className="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/35">
            WPS ENABLED
          </span>
        )}
        {dossier.csaInjections > 0 && (
          <span className="px-1.5 py-0.5 rounded bg-red-500/15 text-red-300 border border-red-500/35">
            CSA/QUIET ×{dossier.csaInjections}
          </span>
        )}
        {dossier.navAbuseFrames > 0 && (
          <span className="px-1.5 py-0.5 rounded bg-red-500/15 text-red-300 border border-red-500/35">
            NAV ABUSE ×{dossier.navAbuseFrames}
          </span>
        )}
      </div>

      <div className={`grid ${compact ? 'grid-cols-2' : 'grid-cols-2 sm:grid-cols-3'} gap-2 text-[11px]`}>
        <MetricBox label="TSF Uptime" value={formatTsfUptime(dossier.tsfUptimeSecs)} mono />
        <MetricBox label="PMF Policy" value={dossier.pmfStatus || 'Unknown'} />
        <MetricBox
          label="Beacons / Probes"
          value={`${dossier.beaconsObserved} / ${dossier.probeResponses}`}
          mono
        />
        <MetricBox
          label="Deauths (Reasons)"
          value={
            dossier.deauthsSent > 0
              ? `${dossier.deauthsSent} (${dossier.deauthReasons.join(',') || '—'})`
              : '0'
          }
          mono
          highlight={dossier.deauthsSent > 0}
        />
        <MetricBox
          label="EAPOL M1 / M3"
          value={`${dossier.eapolM1} / ${dossier.eapolM3}`}
          mono
          highlight={dossier.eapolM1 > 0 || dossier.eapolM3 > 0}
        />
        <MetricBox
          label="Country / BI"
          value={`${dossier.countryCode || '—'} · ${dossier.beaconIntervalTu ?? '—'} TU`}
          mono
        />
      </div>

      {dossier.killChainStages.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
          <span className="text-[10px] text-[var(--color-text-muted)] uppercase tracking-wide mr-1">
            Stages:
          </span>
          {dossier.killChainStages.map((stage) => (
            <span
              key={stage}
              className="px-2 py-0.5 rounded-full text-[10px] bg-sky-500/10 text-sky-300 border border-sky-500/25"
            >
              {stage}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

function MetricBox({
  label,
  value,
  mono,
  highlight,
}: {
  label: string;
  value: string;
  mono?: boolean;
  highlight?: boolean;
}) {
  return (
    <div className="px-2 py-1.5 rounded bg-[var(--color-bg)] border border-[var(--color-border-soft)]">
      <div className="text-[10px] text-[var(--color-text-muted)]">{label}</div>
      <div
        className={`text-[11px] truncate ${mono ? 'data-mono' : ''} ${
          highlight ? 'text-amber-300 font-semibold' : 'text-[var(--color-text)]'
        }`}
        title={value}
      >
        {value}
      </div>
    </div>
  );
}
