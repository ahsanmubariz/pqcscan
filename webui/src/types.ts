export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type ModuleName = 'tls' | 'ssh' | 'source' | 'deps' | 'binary' | 'doc' | 'fs';

export interface QuantumRisk {
  level: string;
  reason: string;
  algorithm: string;
  standard_ref: string;
}

export interface Asset {
  type: string;
  location: string;
  metadata?: Record<string, string>;
}

export interface Recommendation {
  title: string;
  description: string;
  action: string;
}

export interface Finding {
  id: string;
  module: ModuleName;
  asset: Asset;
  severity: Severity;
  title: string;
  description: string;
  quantum_risk: QuantumRisk;
  recommendations?: Recommendation[];
  discovered_at: string;
}

export interface AssessmentResult {
  target: string;
  started: string;
  finished: string;
  modules_run: ModuleName[];
}

export interface DimensionScore {
  name: string;
  score: number;
  max_score: number;
  description: string;
}

export interface ComplianceStatus {
  standard: string;
  compliant: boolean;
  gaps?: string[];
}

export interface Assessment {
  result: AssessmentResult;
  overall_risk: string;
  score: number;
  dimensions: Record<string, DimensionScore>;
  compliance: Record<string, ComplianceStatus>;
  recommendations?: Recommendation[];
  findings?: Finding[];
  generated_at: string;
}
