import {
  Archive, BrickWall, Cloud, Database, Globe, HardDrive, KeyRound, Laptop, Layers, Mail, Monitor, Network,
  Radar, Router, Server, ShieldEllipsis, AppWindow, type LucideIcon,
} from 'lucide-react';

const ICONS: Record<string, LucideIcon> = {
  internet: Globe,
  firewall: BrickWall,
  router: Router,
  vpn: ShieldEllipsis,
  web: AppWindow,
  mail: Mail,
  auth: KeyRound,
  server: Server,
  database: Database,
  backup: HardDrive,
  hypervisor: Layers,
  siem: Radar,
  cloud: Cloud,
  storage: Archive,
  workstation: Monitor,
  laptop: Laptop,
};

export function iconFor(type: string): LucideIcon {
  return ICONS[type] ?? Network;
}

export function DeviceIcon({ type, className }: { type: string; className?: string }) {
  const I = iconFor(type);
  return <I className={className ?? 'size-4'} aria-hidden />;
}
