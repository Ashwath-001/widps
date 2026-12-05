import { WifiOff, FlaskConical } from 'lucide-react';
import { useBackendHealth } from '../../lib/health';
import { useSystemStatus } from '../../hooks/useLiveData';

/** Banner shown when live monitoring is in standby or the sensor stops responding. */
export default function ConnectionBanner() {
  const { online, lastOk } = useBackendHealth();
  const status = useSystemStatus();
  if (!online) {
    const since = lastOk ? `Showing last update from ${new Date(lastOk).toLocaleTimeString('en-GB')}.` : 'Waiting for first sensor update.';
    return (
      <div role="alert" className="mb-4 flex items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
        <WifiOff size={14} className="shrink-0" />
        <span><strong>Sensor unreachable.</strong> {since} Values shown may be out of date.</span>
      </div>
    );
  }
  if (status.captureMode === 'simulated') {
    return (
      <div role="status" className="mb-4 flex items-center gap-2 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-xs text-sky-300">
        <FlaskConical size={14} className="shrink-0" />
        <span><strong>Monitoring Standby.</strong> Connect a monitor-mode Wi-Fi adapter to start scanning live wireless networks.</span>
      </div>
    );
  }
  return null;
}
