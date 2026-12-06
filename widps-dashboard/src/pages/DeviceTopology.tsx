import { useMemo, useState, useEffect } from 'react';
import {
  X,
  Router,
  Smartphone,
  ShieldQuestion,
  Skull,
  Share2,
  Radio,
  Search,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Maximize2,
  Layers,
} from 'lucide-react';
import Card from '../components/common/Card';
import { useScannedNetworks } from '../hooks/useLiveData';
import type { AccessPoint, NodeKind, TopologyLink, TopologyNode } from '../types';

interface ClientData {
  mac: string;
  probed_ssids: string[];
  associated_bssid: string | null;
  deauth_count: number;
  last_rssi?: number | null;
  channel?: number;
  randomized_mac?: boolean;
}

interface GraphNode extends TopologyNode {
  extraClients?: number;
  apBssid?: string;
  priority?: number;
}

const NODE_STYLE: Record<NodeKind, { fill: string; stroke: string; label: string; icon: typeof Router }> = {
  ap: { fill: '#38bdf8', stroke: '#0284c7', label: 'Access Point', icon: Router },
  client: { fill: '#3fb950', stroke: '#16a34a', label: 'Client Station', icon: Smartphone },
  suspicious: { fill: '#facc15', stroke: '#ca8a04', label: 'Suspicious', icon: ShieldQuestion },
  attacker: { fill: '#f85149', stroke: '#b91c1c', label: 'Rogue / Attacker', icon: Skull },
};

const WIDTH = 1120;
const HEIGHT = 640;
const CX = WIDTH / 2;
const CY = HEIGHT / 2;
const TOP_AP_LIMIT = 18;
const MAX_CLIENTS_PER_AP = 4;

async function fetchClients(): Promise<ClientData[]> {
  try {
    const res = await fetch('/api/clients');
    if (res.ok) return res.json();
  } catch { /* offline */ }
  return [];
}

function apKind(ap: AccessPoint): NodeKind {
  if (ap.status === 'Malicious' || ap.category === 'RogueThreat') return 'attacker';
  if (ap.status === 'Suspicious') return 'suspicious';
  return 'ap';
}

function apPriority(ap: AccessPoint, connectedCount: number): number {
  let score = 0;
  if (ap.status === 'Malicious' || ap.category === 'RogueThreat') score += 1000;
  else if (ap.status === 'Suspicious') score += 600;
  if (ap.category === 'AuthorizedInfra') score += 300;
  score += connectedCount * 25;
  score += Math.max(-100, ap.rssi) + 100;
  return score;
}

export default function DeviceTopology() {
  const networks = useScannedNetworks();
  const [clients, setClients] = useState<ClientData[]>([]);
  const [selected, setSelected] = useState<GraphNode | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [filter, setFilter] = useState<'all' | 'infra' | 'hotspots' | 'threats'>('all');
  const [search, setSearch] = useState('');
  const [showAllAps, setShowAllAps] = useState(false);
  const [showUnassociated, setShowUnassociated] = useState(false);
  const [isolatedApMac, setIsolatedApMac] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragStart, setDragStart] = useState<{ x: number; y: number } | null>(null);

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

  const clientsByAp = useMemo(() => {
    const map = new Map<string, ClientData[]>();
    for (const c of clients) {
      if (!c.associated_bssid) continue;
      const key = c.associated_bssid.toUpperCase();
      const list = map.get(key);
      if (list) list.push(c);
      else map.set(key, [c]);
    }
    return map;
  }, [clients]);

  const unassociatedClients = useMemo(
    () => clients.filter((c) => !c.associated_bssid),
    [clients],
  );

  const filteredNetworks = useMemo(() => {
    const q = search.trim().toLowerCase();
    let list = networks;
    if (isolatedApMac) {
      const target = isolatedApMac.toUpperCase();
      list = list.filter((n) => n.bssid.toUpperCase() === target);
    } else {
      if (filter === 'infra') list = list.filter((n) => n.category === 'AuthorizedInfra');
      else if (filter === 'hotspots') list = list.filter((n) => n.category === 'PersonalHotspot');
      else if (filter === 'threats') list = list.filter((n) => n.status !== 'Normal' || n.category === 'RogueThreat');
    }
    if (q) {
      list = list.filter(
        (n) =>
          (n.ssid || '').toLowerCase().includes(q) ||
          n.bssid.toLowerCase().includes(q) ||
          (clientsByAp.get(n.bssid.toUpperCase()) ?? []).some((c) => c.mac.toLowerCase().includes(q)),
      );
    }
    return [...list].sort((a, b) => {
      const ca = clientsByAp.get(a.bssid.toUpperCase())?.length ?? 0;
      const cb = clientsByAp.get(b.bssid.toUpperCase())?.length ?? 0;
      return apPriority(b, cb) - apPriority(a, ca);
    });
  }, [networks, filter, search, isolatedApMac, clientsByAp]);

  const hiddenApCount = useMemo(() => {
    if (isolatedApMac || showAllAps || search.trim() || filter !== 'all') return 0;
    return Math.max(0, filteredNetworks.length - TOP_AP_LIMIT);
  }, [filteredNetworks.length, isolatedApMac, showAllAps, search, filter]);

  const { nodes, links } = useMemo(() => {
    const nodeList: GraphNode[] = [];
    const linkList: TopologyLink[] = [];

    const visibleAps =
      hiddenApCount > 0 ? filteredNetworks.slice(0, TOP_AP_LIMIT) : filteredNetworks;

    // Isolated AP radial star layout
    if (isolatedApMac && visibleAps.length === 1) {
      const ap = visibleAps[0];
      const apId = ap.id || `ap-${ap.bssid}`;
      nodeList.push({
        id: apId,
        label: (ap.ssid || '<Hidden>').slice(0, 22),
        kind: apKind(ap),
        mac: ap.bssid,
        x: CX,
        y: CY,
        priority: 1,
      });

      const attached = clientsByAp.get(ap.bssid.toUpperCase()) ?? [];
      attached.forEach((client, idx) => {
        const ring = idx < 16 ? 0 : 1;
        const ringCount = ring === 0 ? Math.min(16, attached.length) : attached.length - 16;
        const ringIdx = ring === 0 ? idx : idx - 16;
        const angle = (ringIdx / Math.max(1, ringCount)) * Math.PI * 2 - Math.PI / 2;
        const r = ring === 0 ? 175 : 265;
        const x = Math.round(CX + Math.cos(angle) * r);
        const y = Math.round(CY + Math.sin(angle) * r);
        const kind: NodeKind =
          client.deauth_count > 3 ? 'attacker' : client.deauth_count > 0 ? 'suspicious' : 'client';
        const cid = `client-${client.mac}`;
        nodeList.push({
          id: cid,
          label: client.mac.slice(0, 11),
          kind,
          mac: client.mac,
          apBssid: ap.bssid,
          x,
          y,
        });
        linkList.push({ source: apId, target: cid, suspicious: client.deauth_count > 0 });
      });

      return { nodes: nodeList, links: linkList };
    }

    // Concentric 1- or 2-ring AP placement with localized outward client clusters (no cross-ring spaghetti)
    const apCount = visibleAps.length;
    const useTwoRings = apCount > 20;
    const innerCap = useTwoRings ? Math.min(16, Math.ceil(apCount * 0.35)) : apCount;
    const outerCap = Math.max(0, apCount - innerCap);

    visibleAps.forEach((ap, i) => {
      const inOuter = useTwoRings && i >= innerCap;
      const ringCount = inOuter ? outerCap : innerCap;
      const ringIdx = inOuter ? i - innerCap : i;
      const angleOffset = inOuter ? Math.PI / Math.max(1, ringCount) : 0;
      const angle = (ringIdx / Math.max(1, ringCount)) * Math.PI * 2 - Math.PI / 2 + angleOffset;

      const rx = inOuter ? 355 : apCount <= 6 ? 185 : 225;
      const ry = inOuter ? 215 : apCount <= 6 ? 120 : 140;
      const apX = Math.round(CX + Math.cos(angle) * rx);
      const apY = Math.round(CY + Math.sin(angle) * ry);
      const apId = ap.id || `ap-${ap.bssid}`;

      const attached = clientsByAp.get(ap.bssid.toUpperCase()) ?? [];
      const shownClients =
        useTwoRings ? attached.slice(0, 2) : attached.slice(0, MAX_CLIENTS_PER_AP);
      const extraClients = Math.max(0, attached.length - shownClients.length);

      nodeList.push({
        id: apId,
        label: (ap.ssid || '<Hidden>').slice(0, 16),
        kind: apKind(ap),
        mac: ap.bssid,
        x: apX,
        y: apY,
        extraClients,
        priority: apKind(ap) !== 'ap' ? 2 : i < 12 ? 1 : 0,
      });

      // Link AP cleanly to central sensor on subtle spoke
      linkList.push({
        source: 'sensor-root',
        target: apId,
        suspicious: apKind(ap) === 'attacker',
      });

      // Cluster attached clients tightly along the outward arc of this AP
      const spreadStep = 0.24;
      const dist = inOuter ? 68 : 74;
      shownClients.forEach((client, ci) => {
        const offset = (ci - (shownClients.length - 1) / 2) * spreadStep;
        const cAngle = angle + offset;
        const cx = Math.round(apX + Math.cos(cAngle) * dist);
        const cy = Math.round(apY + Math.sin(cAngle) * dist);
        const kind: NodeKind =
          client.deauth_count > 3 ? 'attacker' : client.deauth_count > 0 ? 'suspicious' : 'client';
        const cid = `client-${client.mac}`;
        nodeList.push({
          id: cid,
          label: `${client.mac.slice(0, 8)}…`,
          kind,
          mac: client.mac,
          apBssid: ap.bssid,
          x: cx,
          y: cy,
        });
        linkList.push({
          source: apId,
          target: cid,
          suspicious: client.deauth_count > 0,
        });
      });
    });

    // Optional unassociated probe ring (off by default when noisy, unless suspicious)
    const probePool = showUnassociated
      ? unassociatedClients.slice(0, 40)
      : unassociatedClients.filter((c) => c.deauth_count > 0).slice(0, 16);

    probePool.forEach((client, idx) => {
      const angle = (idx / Math.max(1, probePool.length)) * Math.PI * 2;
      const cx = Math.round(CX + Math.cos(angle) * 470);
      const cy = Math.round(CY + Math.sin(angle) * 275);
      const kind: NodeKind =
        client.deauth_count > 3 ? 'attacker' : client.deauth_count > 0 ? 'suspicious' : 'client';
      nodeList.push({
        id: `client-${client.mac}`,
        label: `${client.mac.slice(0, 8)}…`,
        kind,
        mac: client.mac,
        x: cx,
        y: cy,
      });
    });

    return { nodes: nodeList, links: linkList };
  }, [filteredNetworks, hiddenApCount, isolatedApMac, clientsByAp, unassociatedClients, showUnassociated]);

  const nodeMap = useMemo(() => {
    const m = new Map<string, GraphNode>();
    for (const n of nodes) m.set(n.id, n);
    return m;
  }, [nodes]);

  const selectedAp = selected ? networks.find((n) => n.bssid.toUpperCase() === selected.mac.toUpperCase()) : undefined;
  const selectedClient = selected ? clients.find((c) => c.mac.toUpperCase() === selected.mac.toUpperCase()) : undefined;
  const selectedApClients = selectedAp ? clientsByAp.get(selectedAp.bssid.toUpperCase()) ?? [] : [];

  const resetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  return (
    <div className="space-y-4 w-full">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">
            Network Map{networks.length > 0 ? ` (${networks.length} APs · ${clients.length} Clients)` : ''}
          </h1>
          <p className="text-xs sm:text-sm text-[var(--color-text-secondary)] mt-1">
            {isolatedApMac
              ? `Focused on AP ${selectedAp?.ssid || isolatedApMac} (${selectedApClients.length || clientsByAp.get(isolatedApMac.toUpperCase())?.length || 0} connected stations)`
              : hiddenApCount > 0
              ? `Showing top ${TOP_AP_LIMIT} priority AP clusters (${hiddenApCount} low-activity neighbors collapsed). Click any AP to isolate.`
              : `${filteredNetworks.length} access ${filteredNetworks.length === 1 ? 'point' : 'points'} mapped with localized client clusters.`}
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <div className="flex items-center gap-2 h-8 px-2.5 rounded-lg bg-[var(--color-card)] border border-[var(--color-border)] w-48">
            <Search size={12} className="text-[var(--color-text-muted)] shrink-0" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Find SSID or MAC..."
              className="bg-transparent text-xs outline-none w-full placeholder:text-[var(--color-text-muted)]"
            />
          </div>

          {(
            [
              { id: 'all', label: 'All' },
              { id: 'infra', label: 'Trusted' },
              { id: 'hotspots', label: 'Hotspots' },
              { id: 'threats', label: 'Threats' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setIsolatedApMac(null);
                setFilter(tab.id);
              }}
              className={`h-8 px-2.5 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
                !isolatedApMac && filter === tab.id
                  ? 'bg-sky-500/15 border-sky-400/45 text-sky-400'
                  : 'bg-[var(--color-card)] border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Controls & legend bar */}
      <div className="flex items-center justify-between gap-3 flex-wrap text-xs text-[var(--color-text-secondary)]">
        <div className="flex items-center gap-4 flex-wrap">
          {(Object.keys(NODE_STYLE) as NodeKind[]).map((kind) => (
            <div key={kind} className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: NODE_STYLE[kind].fill }} />
              <span>{NODE_STYLE[kind].label}</span>
            </div>
          ))}
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {isolatedApMac && (
            <button
              type="button"
              onClick={() => {
                setIsolatedApMac(null);
                resetView();
              }}
              className="h-7 px-2.5 rounded-lg border border-sky-400/45 bg-sky-500/15 text-sky-300 font-medium cursor-pointer flex items-center gap-1"
            >
              <RotateCcw size={11} /> Back to Cluster View
            </button>
          )}
          {networks.length > TOP_AP_LIMIT && !isolatedApMac && filter === 'all' && !search.trim() && (
            <button
              type="button"
              onClick={() => setShowAllAps((v) => !v)}
              className={`h-7 px-2.5 rounded-lg border transition-colors cursor-pointer flex items-center gap-1 ${
                showAllAps
                  ? 'border-sky-400/45 bg-sky-500/15 text-sky-300'
                  : 'border-[var(--color-border)] bg-[var(--color-card)] hover:text-[var(--color-text)]'
              }`}
            >
              <Layers size={11} /> {showAllAps ? `Top ${TOP_AP_LIMIT} Clusters` : `Show All ${networks.length} APs`}
            </button>
          )}
          {unassociatedClients.length > 0 && !isolatedApMac && (
            <button
              type="button"
              onClick={() => setShowUnassociated((v) => !v)}
              className={`h-7 px-2.5 rounded-lg border transition-colors cursor-pointer ${
                showUnassociated
                  ? 'border-emerald-400/45 bg-emerald-500/15 text-emerald-300'
                  : 'border-[var(--color-border)] bg-[var(--color-card)] hover:text-[var(--color-text)]'
              }`}
            >
              {showUnassociated ? 'Hide Probing Clients' : `Probing Clients (${unassociatedClients.length})`}
            </button>
          )}
          <div className="flex items-center gap-1 bg-[var(--color-card)] border border-[var(--color-border)] rounded-lg px-1.5 h-7">
            <button
              type="button"
              aria-label="Zoom out"
              onClick={() => setZoom((z) => Math.max(0.6, +(z - 0.2).toFixed(2)))}
              className="p-1 hover:text-[var(--color-text)] cursor-pointer"
            >
              <ZoomOut size={12} />
            </button>
            <span className="data-mono text-[10px] w-9 text-center">{Math.round(zoom * 100)}%</span>
            <button
              type="button"
              aria-label="Zoom in"
              onClick={() => setZoom((z) => Math.min(2.4, +(z + 0.2).toFixed(2)))}
              className="p-1 hover:text-[var(--color-text)] cursor-pointer"
            >
              <ZoomIn size={12} />
            </button>
            {(zoom !== 1 || pan.x !== 0 || pan.y !== 0) && (
              <button
                type="button"
                aria-label="Reset view"
                onClick={resetView}
                className="p-1 hover:text-[var(--color-text)] cursor-pointer"
              >
                <RotateCcw size={11} />
              </button>
            )}
          </div>
        </div>
      </div>

      {nodes.length === 0 ? (
        <Card className="p-12 text-center" hover={false}>
          <Share2 size={36} className="mx-auto text-[var(--color-text-muted)] mb-3 opacity-50" />
          <h3 className="text-base font-semibold">No Matching Devices</h3>
          <p className="text-xs text-[var(--color-text-muted)] max-w-md mx-auto mt-1 leading-relaxed">
            Adjust your filter or wait for Wi-Fi routers and client devices to be detected.
          </p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
          <Card className={`${selected ? 'xl:col-span-8' : 'xl:col-span-12'} p-2 sm:p-3 overflow-hidden`} delay={0.05} hover={false}>
            <svg
              viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
              className="w-full h-auto aspect-[16/9] min-h-[340px] max-h-[640px] ops-grid-bg rounded-xl select-none cursor-grab active:cursor-grabbing"
              onMouseDown={(e) => setDragStart({ x: e.clientX - pan.x, y: e.clientY - pan.y })}
              onMouseMove={(e) => {
                if (!dragStart) return;
                setPan({ x: e.clientX - dragStart.x, y: e.clientY - dragStart.y });
              }}
              onMouseUp={() => setDragStart(null)}
              onMouseLeave={() => setDragStart(null)}
              onWheel={(e) => {
                e.preventDefault();
                const delta = e.deltaY < 0 ? 0.12 : -0.12;
                setZoom((z) => Math.max(0.6, Math.min(2.4, +(z + delta).toFixed(2))));
              }}
            >
              <g transform={`translate(${CX + pan.x}, ${CY + pan.y}) scale(${zoom}) translate(${-CX}, ${-CY})`}>
                {/* Subtle orbital rings for visual orientation */}
                {!isolatedApMac && (
                  <>
                    <ellipse
                      cx={CX}
                      cy={CY}
                      rx={filteredNetworks.length <= 6 ? 185 : 225}
                      ry={filteredNetworks.length <= 6 ? 120 : 140}
                      fill="none"
                      stroke="rgba(56,189,248,0.10)"
                      strokeDasharray="4 6"
                    />
                    {(showAllAps || filteredNetworks.length > 20) && hiddenApCount === 0 && (
                      <ellipse
                        cx={CX}
                        cy={CY}
                        rx={355}
                        ry={215}
                        fill="none"
                        stroke="rgba(148,163,184,0.08)"
                        strokeDasharray="4 6"
                      />
                    )}
                  </>
                )}

                {/* Links */}
                {links.map((link, i) => {
                  const source =
                    link.source === 'sensor-root' ? { x: CX, y: CY, id: 'sensor-root', mac: '' } : nodeMap.get(link.source);
                  const target = nodeMap.get(link.target);
                  if (!source || !target) return null;
                  const isSensorSpoke = link.source === 'sensor-root';
                  const highlighted =
                    hoveredId === target.id ||
                    hoveredId === source.id ||
                    selected?.id === target.id ||
                    selected?.id === source.id;
                  const dimmed = Boolean(selected && !highlighted && !link.suspicious);

                  return (
                    <line
                      key={i}
                      x1={source.x}
                      y1={source.y}
                      x2={target.x}
                      y2={target.y}
                      stroke={
                        link.suspicious
                          ? 'var(--color-accent-danger)'
                          : highlighted
                          ? 'rgba(56,189,248,0.85)'
                          : isSensorSpoke
                          ? 'rgba(56,189,248,0.16)'
                          : 'rgba(148,163,184,0.38)'
                      }
                      strokeOpacity={dimmed ? 0.15 : 1}
                      strokeWidth={link.suspicious ? 2 : highlighted ? 1.8 : isSensorSpoke ? 0.9 : 1.2}
                      strokeDasharray={link.suspicious ? '5 4' : isSensorSpoke ? '3 5' : undefined}
                    />
                  );
                })}

                {/* Central WIDPS Sensor Node (in overview mode) */}
                {!isolatedApMac && (
                  <g>
                    <circle
                      cx={CX}
                      cy={CY}
                      r={24}
                      fill="rgba(56,189,248,0.10)"
                      stroke="rgba(56,189,248,0.45)"
                      strokeWidth={1.5}
                    />
                    <foreignObject x={CX - 9} y={CY - 9} width={18} height={18}>
                      <Radio size={18} color="#38bdf8" />
                    </foreignObject>
                    <rect
                      x={CX - 26}
                      y={CY + 27}
                      width={52}
                      height={15}
                      rx={4}
                      fill="rgba(10,17,30,0.85)"
                    />
                    <text
                      x={CX}
                      y={CY + 38}
                      textAnchor="middle"
                      fill="#7dd3fc"
                      fontSize={9}
                      fontFamily="JetBrains Mono, monospace"
                    >
                      SENSOR
                    </text>
                  </g>
                )}

                {/* Nodes */}
                {nodes.map((node) => {
                  const style = NODE_STYLE[node.kind];
                  const Icon = style.icon;
                  const isAp = !node.id.startsWith('client-');
                  const compactMode = nodes.length > 45;
                  const radius = isAp ? (compactMode ? 16 : 20) : compactMode ? 10 : 13;
                  const isSelected = selected?.id === node.id;
                  const isHovered = hoveredId === node.id;
                  const isRelated =
                    selected &&
                    (selected.id === node.id ||
                      selected.mac.toUpperCase() === node.apBssid?.toUpperCase() ||
                      selected.apBssid?.toUpperCase() === node.mac.toUpperCase());

                  const showLabel =
                    isHovered ||
                    isSelected ||
                    node.kind === 'attacker' ||
                    node.kind === 'suspicious' ||
                    Boolean(isolatedApMac) ||
                    (isAp && (!compactMode || (node.priority ?? 0) >= 1));

                  const pillWidth = Math.max(46, Math.min(116, node.label.length * 6.2 + 12));

                  return (
                    <g
                      key={node.id}
                      transform={`translate(${node.x}, ${node.y})`}
                      className="cursor-pointer"
                      style={{ opacity: selected && !isRelated ? 0.35 : 1 }}
                      onMouseEnter={() => setHoveredId(node.id)}
                      onMouseLeave={() => setHoveredId((prev) => (prev === node.id ? null : prev))}
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelected(node);
                      }}
                      onDoubleClick={(e) => {
                        e.stopPropagation();
                        if (isAp && !node.id.startsWith('client-')) {
                          setIsolatedApMac(node.mac);
                          resetView();
                        }
                      }}
                    >
                      {node.kind === 'attacker' && (
                        <circle
                          r={radius + 5}
                          fill="none"
                          stroke="#f85149"
                          strokeOpacity={0.5}
                          strokeWidth={1.5}
                          strokeDasharray="3 3"
                        />
                      )}
                      <circle
                        r={radius}
                        fill={style.fill}
                        fillOpacity={isSelected ? 0.32 : isHovered ? 0.24 : 0.14}
                        stroke={isSelected || isHovered ? '#ffffff' : style.stroke}
                        strokeWidth={isSelected ? 2.4 : 1.5}
                      />
                      <foreignObject x={-7} y={-7} width={14} height={14}>
                        <Icon size={14} color={style.fill} strokeWidth={2} />
                      </foreignObject>

                      {node.extraClients && node.extraClients > 0 ? (
                        <g transform={`translate(${radius - 2}, ${-radius + 2})`}>
                          <rect x={-10} y={-7} width={22} height={14} rx={7} fill="#14532d" stroke="#22c55e" strokeWidth={1} />
                          <text
                            x={1}
                            y={3}
                            textAnchor="middle"
                            fill="#bbf7d0"
                            fontSize={8.5}
                            fontFamily="JetBrains Mono, monospace"
                          >
                            +{node.extraClients}
                          </text>
                        </g>
                      ) : null}

                      {showLabel && (
                        <g>
                          <rect
                            x={-pillWidth / 2}
                            y={radius + 4}
                            width={pillWidth}
                            height={15}
                            rx={4}
                            fill="rgba(10,17,30,0.88)"
                            stroke={isSelected ? 'rgba(56,189,248,0.5)' : 'rgba(148,163,184,0.18)'}
                            strokeWidth={0.75}
                          />
                          <text
                            y={radius + 14.5}
                            textAnchor="middle"
                            fill={isSelected || isHovered ? '#f8fafc' : '#cbd5e1'}
                            fontSize={9.5}
                            fontFamily="Plus Jakarta Sans, Inter, sans-serif"
                          >
                            {node.label}
                          </text>
                        </g>
                      )}
                    </g>
                  );
                })}
              </g>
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
                    <div className="flex justify-between py-2 border-b border-[var(--color-border-soft)] gap-2">
                      <span className="text-[var(--color-text-secondary)] shrink-0">Security</span>
                      <span className="text-right break-all text-[11px]">{selectedAp.encryption}</span>
                    </div>
                    <div className="flex justify-between py-2">
                      <span className="text-[var(--color-text-secondary)]">Associated Clients</span>
                      <span className="data-mono">{selectedApClients.length || selectedAp.clientCount}</span>
                    </div>

                    <button
                      type="button"
                      onClick={() => {
                        setIsolatedApMac((prev) =>
                          prev?.toUpperCase() === selectedAp.bssid.toUpperCase() ? null : selectedAp.bssid,
                        );
                        resetView();
                      }}
                      className="w-full h-8 rounded-lg text-xs font-medium border border-sky-400/40 bg-sky-500/12 text-sky-300 hover:bg-sky-500/20 flex items-center justify-center gap-1.5 cursor-pointer transition-colors"
                    >
                      <Maximize2 size={12} />
                      {isolatedApMac?.toUpperCase() === selectedAp.bssid.toUpperCase()
                        ? 'Exit Cluster Focus'
                        : `Isolate AP Cluster (${selectedApClients.length} clients)`}
                    </button>

                    {selectedApClients.length > 0 && (
                      <div className="pt-2 border-t border-[var(--color-border-soft)]">
                        <p className="text-[10px] uppercase tracking-wider text-[var(--color-text-muted)] mb-1.5">
                          Connected Stations
                        </p>
                        <div className="space-y-1 max-h-40 overflow-y-auto pr-1">
                          {selectedApClients.map((c) => (
                            <div
                              key={c.mac}
                              className="flex items-center justify-between text-[11px] px-2 py-1 rounded bg-[var(--color-bg)] border border-[var(--color-border-soft)]"
                            >
                              <span className="data-mono text-emerald-300">{c.mac}</span>
                              <span className="text-[var(--color-text-muted)] data-mono">
                                {c.last_rssi != null ? `${c.last_rssi} dBm` : c.randomized_mac ? 'LAA' : 'OUI'}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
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
