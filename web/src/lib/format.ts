export const pct = (p: number) => {
  if (!Number.isFinite(p)) return '–';
  const v = p * 100;
  if (v === 0) return '0%';
  if (v < 0.1) return '<0.1%';
  return `${v < 10 ? v.toFixed(1) : v.toFixed(0)}%`;
};
export const num = (n: number | null | undefined, d = 1) => (n === null || n === undefined || !Number.isFinite(n) ? '–' : n.toFixed(d));
export const us = (micros: number) => (micros >= 1000 ? `${(micros / 1000).toFixed(2)} ms` : `${micros.toFixed(micros < 10 ? 2 : 0)} µs`);

export const severityTone = (cvss: number) => (cvss >= 9 ? 'crit' : cvss >= 7 ? 'warn' : cvss >= 4 ? 'link' : 'fg-3');
export const actionTone = (a: string) => (a === 'Act' ? 'crit' : a === 'Attend' ? 'warn' : 'track');

export const TYPE_LABEL: Record<string, string> = {
  internet: 'Internet',
  firewall: 'Firewall',
  router: 'Router',
  vpn: 'Remote access',
  web: 'Web application',
  mail: 'Mail server',
  auth: 'Domain controller',
  server: 'Server',
  database: 'Database',
  backup: 'Backup',
  hypervisor: 'Hypervisor',
  siem: 'Monitoring',
  cloud: 'Cloud workload',
  storage: 'Cloud storage',
  workstation: 'Workstation',
};

export const SEGMENT_SHORT: Record<string, string> = {
  INET: 'Internet',
  DMZ: 'DMZ',
  CORP: 'Corporate',
  FIN: 'Finance',
  SRV: 'Servers',
  DATA: 'Data centre',
  MGMT: 'Management',
  CLOUD: 'Cloud',
};

export function download(filename: string, content: string, type = 'text/plain') {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const clsx = (...xs: (string | false | null | undefined)[]) => xs.filter(Boolean).join(' ');
