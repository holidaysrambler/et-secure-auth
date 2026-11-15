/**
 * SecureAuth — SVG Icon Library
 * Premium monoline icons replacing all emoji.
 * All icons: 20×20 viewBox, currentColor stroke, no fill.
 */
import React from 'react';

interface IconProps {
  size?: number;
  color?: string;
  strokeWidth?: number;
  style?: React.CSSProperties;
  className?: string;
}

function Icon({ size = 20, color = 'currentColor', strokeWidth = 1.75, children, style, className }: IconProps & { children: React.ReactNode }) {
  return (
    <svg
      width={size} height={size} viewBox="0 0 20 20"
      fill="none" stroke={color} strokeWidth={strokeWidth}
      strokeLinecap="round" strokeLinejoin="round"
      style={style} className={className}
      aria-hidden="true"
    >
      {children}
    </svg>
  );
}

export function IconShield(p: IconProps) {
  return <Icon {...p}><path d="M10 2L4 5v5c0 3.5 2.5 6.3 6 7 3.5-.7 6-3.5 6-7V5l-6-3z"/></Icon>;
}
export function IconLock(p: IconProps) {
  return <Icon {...p}><rect x="4" y="9" width="12" height="9" rx="2"/><path d="M7 9V6a3 3 0 016 0v3"/></Icon>;
}
export function IconUnlock(p: IconProps) {
  return <Icon {...p}><rect x="4" y="9" width="12" height="9" rx="2"/><path d="M7 9V6a3 3 0 016 0"/></Icon>;
}
export function IconKey(p: IconProps) {
  return <Icon {...p}><circle cx="7.5" cy="12.5" r="3.5"/><path d="M11 9l7-7M15.5 4.5L17 6M13 7l1.5 1.5"/></Icon>;
}
export function IconFingerprint(p: IconProps) {
  return <Icon {...p}>
    <path d="M10 2a8 8 0 018 8M10 2a8 8 0 00-8 8"/>
    <path d="M10 6a4 4 0 014 4M10 6a4 4 0 00-4 4"/>
    <path d="M10 10v6M7 13s.5 3 3 3 3-3 3-3"/>
  </Icon>;
}
export function IconUsb(p: IconProps) {
  return <Icon {...p}>
    <path d="M10 2v14M7 13h6"/>
    <rect x="8" y="2" width="4" height="4" rx="1"/>
    <path d="M6 11v3a1 1 0 001 1h6a1 1 0 001-1v-3"/>
    <circle cx="6" cy="10" r="1.5"/>
    <circle cx="14" cy="10" r="1.5"/>
  </Icon>;
}
export function IconSmartphone(p: IconProps) {
  return <Icon {...p}><rect x="5" y="1" width="10" height="18" rx="2"/><circle cx="10" cy="16" r=".8" fill="currentColor" stroke="none"/></Icon>;
}
export function IconMail(p: IconProps) {
  return <Icon {...p}><rect x="2" y="4" width="16" height="13" rx="2"/><path d="M2 7l8 5 8-5"/></Icon>;
}
export function IconShieldCheck(p: IconProps) {
  return <Icon {...p}><path d="M10 2L4 5v5c0 3.5 2.5 6.3 6 7 3.5-.7 6-3.5 6-7V5l-6-3z"/><path d="M7 10l2 2 4-4"/></Icon>;
}
export function IconAlertTriangle(p: IconProps) {
  return <Icon {...p}><path d="M10 1L1 18h18L10 1z"/><path d="M10 8v4M10 15v.5"/></Icon>;
}
export function IconCheckCircle(p: IconProps) {
  return <Icon {...p}><circle cx="10" cy="10" r="8"/><path d="M6.5 10l2.5 2.5 4.5-4.5"/></Icon>;
}
export function IconXCircle(p: IconProps) {
  return <Icon {...p}><circle cx="10" cy="10" r="8"/><path d="M7 7l6 6M13 7l-6 6"/></Icon>;
}
export function IconInfo(p: IconProps) {
  return <Icon {...p}><circle cx="10" cy="10" r="8"/><path d="M10 9v5M10 7v.5"/></Icon>;
}
export function IconUser(p: IconProps) {
  return <Icon {...p}><circle cx="10" cy="7" r="3.5"/><path d="M3 18c0-3.9 3.1-7 7-7s7 3.1 7 7"/></Icon>;
}
export function IconUsers(p: IconProps) {
  return <Icon {...p}><circle cx="7" cy="7" r="3"/><path d="M1 18c0-3.3 2.7-6 6-6"/><circle cx="13" cy="7" r="3"/><path d="M13 12c3.3 0 6 2.7 6 6"/></Icon>;
}
export function IconSettings(p: IconProps) {
  return <Icon {...p}>
    <circle cx="10" cy="10" r="2.5"/>
    <path d="M10 2v2M10 16v2M2 10h2M16 10h2M4.2 4.2l1.4 1.4M14.4 14.4l1.4 1.4M4.2 15.8l1.4-1.4M14.4 5.6l1.4-1.4"/>
  </Icon>;
}
export function IconLogOut(p: IconProps) {
  return <Icon {...p}><path d="M13 15l3-3-3-3M7 10h9"/><path d="M9 18H5a2 2 0 01-2-2V4a2 2 0 012-2h4"/></Icon>;
}
export function IconActivity(p: IconProps) {
  return <Icon {...p}><polyline points="2,10 6,10 8,4 12,16 14,10 18,10"/></Icon>;
}
export function IconDatabase(p: IconProps) {
  return <Icon {...p}><ellipse cx="10" cy="5" rx="8" ry="2.5"/><path d="M18 5v5c0 1.4-3.6 2.5-8 2.5S2 11.4 2 10V5"/><path d="M18 10v5c0 1.4-3.6 2.5-8 2.5S2 16.4 2 15v-5"/></Icon>;
}
export function IconLink(p: IconProps) {
  return <Icon {...p}><path d="M8 12l-3 3a3 3 0 004.2 4.2l3-3M12 8l3-3a3 3 0 00-4.2-4.2l-3 3"/><path d="M9 11l2 2"/></Icon>;
}
export function IconChevronRight(p: IconProps) {
  return <Icon {...p}><path d="M7 5l5 5-5 5"/></Icon>;
}
export function IconSun(p: IconProps) {
  return <Icon {...p}><circle cx="10" cy="10" r="3.5"/><path d="M10 1v2M10 17v2M1 10h2M17 10h2M3.5 3.5l1.5 1.5M15 15l1.5 1.5M3.5 16.5L5 15M15 5l1.5-1.5"/></Icon>;
}
export function IconMoon(p: IconProps) {
  return <Icon {...p}><path d="M17 12.7A8 8 0 117.3 3 6 6 0 0017 12.7z"/></Icon>;
}
export function IconMonitor(p: IconProps) {
  return <Icon {...p}><rect x="2" y="3" width="16" height="11" rx="2"/><path d="M7 18h6M10 14v4"/></Icon>;
}
export function IconWifi(p: IconProps) {
  return <Icon {...p}><path d="M5 12.5A7 7 0 0115 12.5"/><path d="M7.5 15A3.5 3.5 0 0112.5 15"/><circle cx="10" cy="17.5" r=".8" fill="currentColor" stroke="none"/></Icon>;
}
export function IconWifiOff(p: IconProps) {
  return <Icon {...p}><path d="M5 12.5A7 7 0 0115 12.5" strokeDasharray="2 2"/><path d="M2 2l16 16"/></Icon>;
}
export function IconStar(p: IconProps) {
  return <Icon {...p}><polygon points="10,2 12.5,7.5 18.5,8 14,12.5 15.5,18.5 10,15.5 4.5,18.5 6,12.5 1.5,8 7.5,7.5"/></Icon>;
}
export function IconOtp(p: IconProps) {
  return <Icon {...p}><rect x="2" y="6" width="16" height="10" rx="2"/><path d="M6 11h1M9.5 11h1M13 11h1"/></Icon>;
}
export function IconOffline(p: IconProps) {
  return <Icon {...p}><circle cx="10" cy="10" r="8"/><path d="M10 6v5l3 3"/><path d="M2 10h2M16 10h2"/></Icon>;
}
export function IconCloud(p: IconProps) {
  return <Icon {...p}><path d="M6 17H5a4 4 0 01-.5-8A6 6 0 0117 11a3 3 0 01-1 5.8"/></Icon>;
}
export function IconRefresh(p: IconProps) {
  return <Icon {...p}><path d="M17 2v5h-5"/><path d="M3 12A7 7 0 0117 7l-5 0M3 18v-5h5"/><path d="M17 8a7 7 0 01-14 4l5 0"/></Icon>;
}
export function IconArrowRight(p: IconProps) {
  return <Icon {...p}><path d="M4 10h12M11 5l5 5-5 5"/></Icon>;
}
export function IconCode(p: IconProps) {
  return <Icon {...p}><polyline points="6,8 2,12 6,16"/><polyline points="14,8 18,12 14,16"/><line x1="11" y1="5" x2="9" y2="19"/></Icon>;
}
export function IconBuilding(p: IconProps) {
  return <Icon {...p}><rect x="2" y="6" width="16" height="13"/><path d="M6 19V9M10 19V9M14 19V9M2 10h16"/></Icon>;
}
export function IconClipboard(p: IconProps) {
  return <Icon {...p}><path d="M8 3H5a2 2 0 00-2 2v13a2 2 0 002 2h10a2 2 0 002-2V5a2 2 0 00-2-2h-3"/><rect x="8" y="1" width="4" height="4" rx="1"/></Icon>;
}
export function IconDeviceApproval(p: IconProps) {
  return <Icon {...p}><path d="M12 21s-7-5.5-7-11a7 7 0 0114 0c0 5.5-7 11-7 11z"/><path d="M9 11l2 2 4-4"/></Icon>;
}
