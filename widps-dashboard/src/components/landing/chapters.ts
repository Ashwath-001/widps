export type ChapterId = 'sec-hero' | 'sec-telemetry' | 'sec-layers' | 'sec-architecture' | 'sec-console';

export const CHAPTERS: Array<{ id: ChapterId; code: string; label: string }> = [
  { id: 'sec-hero', code: '01', label: 'Spectrum' },
  { id: 'sec-telemetry', code: '02', label: 'Packet Lab' },
  { id: 'sec-layers', code: '03', label: '3-Tier AI' },
  { id: 'sec-architecture', code: '04', label: 'Pipeline' },
  { id: 'sec-console', code: '05', label: 'Console' },
];
