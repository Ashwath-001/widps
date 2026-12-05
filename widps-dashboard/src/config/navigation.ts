/** WIDPS Navigation Config — Single Source of Truth */

import {
  LayoutDashboard,
  Wifi,
  Activity,
  BrainCircuit,
  Layers,
  Gauge,
  ShieldAlert,
  Shield,
  Bug,
  ScrollText,
  BarChart3,
  Share2,
  Terminal,
  Lock,
  FileBarChart,
  Settings,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';

export type PageKey =
  | 'overview'
  | 'network'
  | 'traffic'
  | 'ai'
  | 'shap'
  | 'scoring'
  | 'threats'
  | 'intel'
  | 'honeypot'
  | 'log'
  | 'stats'
  | 'topology'
  | 'logs'
  | 'audit'
  | 'reports'
  | 'settings';

export interface NavItem {
  key: PageKey;
  label: string;
  icon: LucideIcon;
}

export interface NavGroup {
  id: string;
  label: string;
  items: NavItem[];
}

export const NAV_GROUPS: NavGroup[] = [
  {
    id: 'monitor',
    label: 'Monitoring',
    items: [
      { key: 'overview', label: 'Overview', icon: LayoutDashboard },
      { key: 'network', label: 'Wi-Fi Networks', icon: Wifi },
      { key: 'traffic', label: 'Wi-Fi Traffic', icon: Activity },
    ],
  },
  {
    id: 'detection',
    label: 'Detection & AI',
    items: [
      { key: 'ai', label: 'AI Detection', icon: BrainCircuit },
      { key: 'shap', label: 'Explanations', icon: Layers },
      { key: 'scoring', label: 'Risk Scores', icon: Gauge },
    ],
  },
  {
    id: 'response',
    label: 'Response',
    items: [
      { key: 'threats', label: 'Active Threats', icon: ShieldAlert },
      { key: 'intel', label: 'Device Reputation', icon: Shield },
      { key: 'honeypot', label: 'Honeypot Traps', icon: Bug },
    ],
  },
  {
    id: 'analysis',
    label: 'Insights',
    items: [
      { key: 'log', label: 'Event History', icon: ScrollText },
      { key: 'stats', label: 'Analytics', icon: BarChart3 },
      { key: 'topology', label: 'Network Map', icon: Share2 },
    ],
  },
  {
    id: 'system',
    label: 'System',
    items: [
      { key: 'logs', label: 'System Logs', icon: Terminal },
      { key: 'audit', label: 'Integrity', icon: Lock },
      { key: 'reports', label: 'Reports', icon: FileBarChart },
      { key: 'settings', label: 'Settings', icon: Settings },
    ],
  },
];

// Flat list of all page keys (derived from groups)
export const ALL_PAGE_KEYS: PageKey[] = NAV_GROUPS.flatMap(g => g.items.map(i => i.key));
