// Types for filename-only GitHub repository scouting (Node only).
export const PROTOCOL: 'valun-gh-scout/1';
export const MAX_BYTES: number;
export const MAX_FILES: 2000;

export interface ScoutOptions {
  dir?: string | null;
  repo?: string | null;
  scout_handle?: string | null;
  scoutHandle?: string | null;
  base_url?: string;
  baseUrl?: string;
  fetchImpl?: typeof fetch;
}

export interface ScoutSignals {
  has_python: boolean;
  has_javascript: boolean;
  has_rust: boolean;
  has_go: boolean;
  dual_runtime: boolean;
  has_parsers_or_codecs: boolean;
  has_test_vectors: boolean;
  has_github_workflows: boolean;
  has_valun_pr_gate: boolean;
}

export interface RecommendedBounty {
  id: string;
  kind: string;
  recommended_credits: number;
  title: string;
  deliverable: string;
  verify_hint: string;
}

export interface ScoutReferral {
  scout_handle: string | null;
  scan_url: string;
  launch_url: string;
  audit_url_template: string;
  pr_badge_markdown_template: string;
}

export interface ScoutReport {
  protocol: typeof PROTOCOL;
  repo: string | null;
  files_scanned: number;
  signals: ScoutSignals;
  fit_score: number;
  tier: 'prime' | 'good' | 'starter';
  recommended_bounties: RecommendedBounty[];
  scout_referral: ScoutReferral;
}

/** Filename-only inspection; rejects with an Error carrying a stable string code. */
export function scoutRepository(options?: ScoutOptions): Promise<ScoutReport>;
export const scout_repository: typeof scoutRepository;
export function cleanText(value: unknown): string;
export const clean_text: typeof cleanText;
export function reportJson(value: unknown): string;
export const report_json: typeof reportJson;
export function main(argv?: string[]): Promise<number>;
