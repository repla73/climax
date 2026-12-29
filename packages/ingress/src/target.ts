/** Browser-safe routing selection; a value is not evidence of host authority. */
export interface TargetSelection {
  /** Explicit client-visible selection, checked against trusted routing before broker admission. */
  readonly project_id: string;
  readonly host_ref: string;
  readonly host_generation: string;
}
