import { useMemo, useState, useEffect } from 'react';
import { X, Router, Smartphone, ShieldQuestion, Skull, Share2, Radio } from 'lucide-react';
import Card from '../components/common/Card';
import { useScannedNetworks } from '../hooks/useLiveData';
import type { NodeKind, TopologyNode, TopologyLink } from '../types';

interface ClientData {
  mac: string;
  probed_ssids: string[];
  associated_bssid: string | null;
  deauth_count: number;
  last_rssi?: number | null;
  channel?: number;
  randomized_mac?: boolean;
}

const NODE_STYLE: Record<NodeKind, { fill: string; stroke: string; label: string; icon: typeof Router }> = {
  ap: { fill: '#38bdf8', stroke: '#0284c7', label: 'Access Point', icon: Router },
  client: { fill: '#3fb950', stroke: '#16a34a', label: 'Client Station', icon: Smartphone },
  suspicious: { fill: '#facc15', stroke: '#ca8a04', label: 'Suspicious', icon: ShieldQuestion },
  attacker: { fill: '#f85149', stroke: '#b91c1c', label: 'Rogue / Attacker', icon: Skull },
};

async function fetchClients(): Promise<ClientData[]> {
  try {
    const res = await fetch('/api/clients');
    if (res.ok) return res.json();
  } catch { /* offline */ }
  return [];
}

export default function DeviceTopology() {
  const networks = useScannedNetworks();
  const [clients, setClients] = useState<ClientData[]>([]);
  const [selected, setSelected] = useState<TopologyNode | null>(null);
  const [filter, setFilter] = useState<'all' | 'infra' | 'hotspots' | 'threats'>('all');

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      const data = await fetchClients();
      if (!cancelled) setClients(data);
      if (!cancelled) setTimeout(poll, 5000);
    };
    poll();
    return () => {
      cancelled = true;
    };
  }, []);

  const filteredNetworks = useMemo(() => {
    if (filter === 'infra') return networks.filter((n) => n.category === 'AuthorizedInfra');
    if (filter === 'hotspots') return networks.filter((n) => n.category === 'PersonalHotspot');
    if (filter === 'threats') return networks.filter((n) => n.status !== 'Normal' || n.category === 'RogueThreat');
    return networks;
  }, [networks, filter]);

  const { nodes, links } = useMemo(() => {
    const nodeList: TopologyNode[] = [];
    const linkList: TopologyLink[] = [];
    const width = 960;
    const height = 540;
    const centerX = width / 2;
    const centerY = height / 2;

    const apCount = filteredNetworks.length;
    const apRadiusX = Math.min(240, Math.max(115, apCount * 24));
    const apRadiusY = Math.min(145, Math.max(80, apCount * 16));

    const visibleMacs = new Set(filteredNetworks.map((n) => n.bssid.toUpperCase()));

    filteredNetworks.forEach((ap, i) => {
      const angle = (i / Math.max(1, apCount)) * Math.PI * 2 - Math.PI / 2;
      const x = Math.round(centerX + Math.cos(angle) * apRadiusX);
      const y = Math.round(centerY + Math.sin(angle) * apRadiusY);

      nodeList.push({
        id: ap.id || `ap-${i}`,
        label: (ap.ssid || '<Hidden>').slice(0, 18),
        kind: ap.status === 'Malicious' ? 'attacker' : ap.status === 'Suspicious' ? 'suspicious' : 'ap',
        mac: ap.bssid,
        x,
        y,
      });
    });

    const visibleClients =
      filter === 'all'
        ? clients
        : clients.filter((c) => c.associated_bssid && visibleMacs.has(c.associated_bssid.toUpperCase()));

    const clientRadiusX = apRadiusX + 125;
    const clientRadiusY = apRadiusY + 85;
    const totalClients = visibleClients.length;

    visibleClients.forEach((client, idx) => {
      const angle = (idx / Math.max(1, totalClients)) * Math.PI * 2;
      const x = Math.round(centerX + Math.cos(angle) * clientRadiusX);
      const y = Math.round(centerY + Math.sin(angle) * clientRadiusY);

      const kind: NodeKind = client.deauth_count > 3 ? 'attacker' : client.deauth_count > 0 ? 'suspicious' : 'client';

      nodeList.push({
        id: `client-${client.mac}`,
        label: `${client.mac.slice(0, 8)}…`,
        kind,
        mac: client.mac,
        x,
        y,
      });

      if (client.associated_bssid) {
        const apNode = nodeList.find((n) => n.mac.toUpperCase() === client.associated_bssid?.toUpperCase());
        if (apNode) {
          linkList.push({
            source: apNode.id,
            target: `client-${client.mac}`,
            suspicious: client.deauth_count > 0,
          });
        }
      }
    });

    return { nodes: nodeList, links: linkList };
  }, [filteredNetworks, clients, filter]);

  const selectedAp = selected ? networks.find((n) => n.bssid.toUpperCase() === selected.mac.toUpperCase()) : undefined;
  const selectedClient = selected ? clients.find((c) => c.mac.toUpperCase() === selected.mac.toUpperCase()) : undefined;

  return (
    <div className="space-y-5 w-full">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">
            Network Map{nodes.length > 0 ? ` (${nodes.length})` : ''}
          </h1>
          <p className="text-sm text-[var(--color-text-secondary)] mt-1">
            {nodes.length === 0
              ? 'Waiting for nearby access points and connected devices'
              : `${filteredNetworks.length} access ${filteredNetworks.length === 1 ? 'point' : 'points'} and ${clients.length} connected ${clients.length === 1 ? 'device' : 'devices'}`}
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {(
            [
              { id: 'all', label: 'All Devices' },
              { id: 'infra', label: 'Campus Infra' },
              { id: 'hotspots', label: 'Hotspots' },
              { id: 'threats', label: 'Threats' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`h-8 px-3 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
                filter === tab.id
                  ? 'bg-sky-500/15 border-sky-400/45 text-sky-400'
                  : 'bg-[var(--color-card)] border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      <div className="flex items-center gap-5 flex-wrap text-xs text-[var(--color-text-secondary)]">
        {(Object.keys(NODE_STYLE) as NodeKind[]).map((kind) => (
          <div key={kind} className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: NODE_STYLE[kind].fill }} />
            <span>{NODE_STYLE[kind].label}</span>
          </div>
        ))}
      </div>

      {nodes.length === 0 ? (
        <Card className="p-12 text-center" hover={false}>
          <Share2 size={36} className="mx-auto text-[var(--color-text-muted)] mb-3 opacity-50" />
          <h3 className="text-base font-semibold">No Devices Mapped Yet</h3>
          <p className="text-xs text-[var(--color-text-muted)] max-w-md mx-auto mt-1 leading-relaxed">
            Once Wi-Fi routers and client devices are detected, their connections appear here automatically.
          </p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
          <Card className={`${selected ? 'xl:col-span-8' : 'xl:col-span-12'} p-3 sm:p-4`} delay={0.05} hover={false}>
            <svg viewBox="0 0 960 540" className="w-full h-auto aspect-[16/9] min-h-[300px] max-h-[600px] ops-grid-bg rounded-xl">
              {/* Central WIDPS Sensor Node */}
              <circle cx={480} cy={270} r={26} fill="rgba(56,189,248,0.08)" stroke="rgba(56,189,248,0.35)" strokeDasharray="4 4" />
              <foreignObject x={471} y={261} width={18} height={18}>
                <Radio size={18} color="#38bdf8" />
              </foreignObject>
              <text x={480} y={310} textAnchor="middle" fill="var(--color-text-muted)" fontSize={10} fontFamily="JetBrains Mono, monospace">
                SENSOR
              </text>

              {links.map((link, i) => {
                const source = nodes.find((n) => n.id === link.source);
                const target = nodes.find((n) => n.id === link.target);
                if (!source || !target) return null;
                return (
                  <line
                    key={i}
                    x1={source.x}
                    y1={source.y}
                    x2={target.x}
                    y2={target.y}
                    stroke={link.suspicious ? 'var(--color-accent-danger)' : 'rgba(148,163,184,0.35)'}
                    strokeWidth={link.suspicious ? 2 : 1.2}
                    strokeDasharray={link.suspicious ? '5 4' : undefined}
                  />
                );
              })}

              {nodes.map((node) => {
                const style = NODE_STYLE[node.kind];
                const Icon = style.icon;
                const isAp = node.kind === 'ap' || node.kind === 'suspicious' || node.kind === 'attacker';
                const radius = isAp ? 21 : 15;
                const isSelected = selected?.id === node.id;
                return (
                  <g
                    key={node.id}
                    transform={`translate(${node.x}, ${node.y})`}
                    className="cursor-pointer"
                    onClick={() => setSelected(node)}
                  >
                    <circle
                      r={radius}
                      fill={style.fill}
                      fillOpacity={isSelected ? 0.3 : 0.14}
                      stroke={isSelected ? '#ffffff' : style.stroke}
                      strokeWidth={isSelected ? 2.5 : 1.5}
                    />
                    <foreignObject x={-8} y={-8} width={16} height={16}>
                      <Icon size={16} color={style.fill} strokeWidth={2} />
                    </foreignObject>
                    <text
                      y={radius + 14}
                      textAnchor="middle"
                      fill="var(--color-text-secondary)"
                      fontSize={10}
                      fontFamily="Plus Jakarta Sans, Inter, sans-serif"
                    >
                      {node.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </Card>

          {selected && (
            <Card className="xl:col-span-4 p-5 space-y-4" hover={false}>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <p className="data-mono text-[10px] uppercase tracking-wider text-sky-400">
                    {NODE_STYLE[selected.kind].label}
                  </p>
                  <h2 className="text-base font-semibold mt-0.5 break-all">{selected.label}</h2>
                </div>
                <button
                  type="button"
                  onClick={() => setSelected(null)}
                  aria-label="Close inspector"
                  className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--color-text-secondary)] hover:bg-white/5 cursor-pointer"
                >
                  <X size={16} />
                </button>
              </div>

              <div className="space-y-2 text-xs">
                <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)]">
                  <span className="text-[var(--color-text-secondary)]">MAC / BSSID</span>
                  <span className="data-mono text-sky-400">{selected.mac}</span>
                </div>
                {selectedAp && (
                  <>
                    <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)]">
                      <span className="text-[var(--color-text-secondary)]">Category</span>
                      <span className="data-mono">{selectedAp.category || 'ObservedAp'}</span>
                    </div>
                    <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)]">
                      <span className="text-[var(--color-text-secondary)]">Channel / RSSI</span>
                      <span className="data-mono">Ch {selectedAp.channel} ({selectedAp.rssi} dBm)</span>
                    </div>
                    <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)]">
                      <span className="text-[var(--color-text-secondary)]">Security</span>
                      <span>{selectedAp.encryption}</span>
                    </div>
                    <div className="flex justify-between py-2">
                      <span className="text-[var(--color-text-secondary)]">Associated Clients</span>
                      <span className="data-mono">{selectedAp.clientCount}</span>
                    </div>
                  </>
                )}
                {selectedClient && (
                  <>
                    <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)]">
                      <span className="text-[var(--color-text-secondary)]">Associated AP</span>
                      <span className="data-mono">{selectedClient.associated_bssid || 'Unassociated'}</span>
                    </div>
                    <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)]">
                      <span className="text-[var(--color-text-secondary)]">MAC Privacy</span>
                      <span>{selectedClient.randomized_mac ? 'Randomized (LAA)' : 'Hardware OUI'}</span>
                    </div>
                    <div className="flex justify-between py-2">
                      <span className="text-[var(--color-text-secondary)]">Deauth Events</span>
                      <span className={selectedClient.deauth_count > 0 ? 'text-red-400 data-mono' : 'data-mono'}>
                        {selectedClient.deauth_count}
                      </span>
                    </div>
                  </>
                )}
              </div>
            </Card>
          )}
        </div>
      )}
    </div>
  );
}
