export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type ThreatType =
  | 'PORT_SCAN'
  | 'SSH_BRUTE_FORCE'
  | 'DDOS_FLOOD'
  | 'ARP_SPOOFING'
  | 'DNS_TUNNELING'
  | 'DEAUTH_ATTACK';

export interface AIExplanation {
  what_is_it: string;
  why_dangerous: string;
  what_attacker_wants: string;
  recommended_action: string;
  severity_explanation: string;
}

export interface ThreatAlert {
  id?: number;
  threat_id: string;
  timestamp: string;
  threat_type: ThreatType;
  severity: Severity;
  src_ip: string;
  dst_ip: string;
  description: string;
  evidence: Record<string, unknown>;
  confidence: number;
  ai_explanation?: AIExplanation | null;
}

export interface Stats {
  total_alerts: number;
  alerts_today: number;
  by_severity: Record<Severity, number>;
  by_threat_type: Record<ThreatType, number>;
  ws_clients: number;
}
