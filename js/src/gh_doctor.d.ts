// Types for read-only repository readiness inspection (Node only).
export const PROTOCOL: 'valun-gh-doctor/1';
export const WORKFLOW: '.github/workflows/valun-pr-gate.yml';
export const POLICY: '.valun/README.md';
export const PATHS: readonly [typeof WORKFLOW, typeof POLICY, 'README.md'];
export const MAX_BYTES: number;
export const MAX_ROWS: 1000;
export const CHECK_IDS: readonly ['repository', 'workflow', 'workflow.syntax', 'workflow.trigger',
  'workflow.checkout', 'workflow.pin', 'workflow.comment', 'readme', 'badge', 'bills',
  'counter.signature', 'counter.active', 'counter.capacity', 'counter.expiry', 'counter.sla'];

export type DoctorGrade = 'misconfigured' | 'needs_workflow' | 'needs_counter' | 'ready';
export type DoctorCheckId = typeof CHECK_IDS[number];
export interface DoctorCheck {
  id: DoctorCheckId;
  status: 'pass' | 'fail' | 'skip';
  detail: string;
}

/** Complete snapshots may be bare row arrays or API envelopes. */
export type DoctorRows<K extends string> = Record<string, unknown>[] | (
  {[P in K]: Record<string, unknown>[]} & {
    total?: number;
    next?: unknown;
    next_cursor?: unknown;
    has_more?: boolean;
    [key: string]: unknown;
  }
);
export type DoctorRequestJson = (url: string) => unknown | Promise<unknown>;

export interface DoctorOptions {
  repo?: string | null;
  dir?: string | null;
  server?: string;
  /** Missing keys mean absent; null fetches local or remote files. */
  files?: Record<string, string> | null;
  /** Empty arrays are known empty; null fetches public data. */
  bills?: DoctorRows<'bills'> | null;
  counters?: DoctorRows<'counters'> | null;
  presentments?: DoctorRows<'presentments'> | null;
  now_ms?: number | null;
  nowMs?: number | null;
  request_json?: DoctorRequestJson | null;
  requestJson?: DoctorRequestJson | null;
}

export interface DoctorReport {
  protocol: typeof PROTOCOL;
  repo: string | null;
  server: string | null;
  grade: DoctorGrade;
  checks: DoctorCheck[];
  next_commands: string[];
}

/** Fixed ordered checks; no credentials or repository code execution. Pin now_ms for parity. */
export function doctorRepository(options?: DoctorOptions): Promise<DoctorReport>;
export const doctor_repository: typeof doctorRepository;
/** Remove ANSI sequences, C0/C1 controls, bidi controls and lone surrogates. */
export function cleanText(value: unknown): string;
export const clean_text: typeof cleanText;
/** Recursively sorted canonical ASCII JSON for JSON-compatible report values. */
export function reportJson(value: unknown): string;
export const report_json: typeof reportJson;
/** Print a canonical report; return 0 for ready, 1 for other grades, 2 for invalid CLI syntax. */
export function main(argv?: string[]): Promise<number>;
