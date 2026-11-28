export type Verdict = "PASS" | "REVIEW" | "BLOCK";

export interface ConnectedRepoDto {
  id: number;
  full_name: string;
  token_prefix: string;
  created_at: string;
  revoked_at: string | null;
  expires_at: string | null;
  last_scan_at: string | null;
  last_verdict: Verdict | null;
}

export interface GithubRepoDto {
  full_name: string;
  private: boolean;
  html_url: string;
  ci_connected: boolean;
}

export interface RepoTokenDto {
  id: number;
  full_name: string;
  ci_token: string;
  expires_at: string | null;
}

export interface ScanSnapshotDto {
  id: number;
  repo_id: number;
  repo_full_name: string;
  ran_at: string;
  scan_date: string;
  verdict: Verdict;
  check_name: string;
  banned_count: number;
  review_count: number;
  commit_sha: string | null;
  branch: string | null;
  ci_run_url: string | null;
  tool_version: string | null;
}

export interface ScanSnapshotDetailDto extends ScanSnapshotDto {
  raw_result: Record<string, unknown>;
}

export interface CalendarDayDto {
  count: number;
  worst_verdict: Verdict;
}

export type CalendarMonthDto = Record<string, CalendarDayDto>;

export interface StillOpenFindingDto {
  finding: string;
  days_open: number | null;
}

export interface RemediationReportDto {
  repo_id: number;
  repo_full_name: string;
  check_name: string;
  latest_ran_at: string;
  new: string[];
  resolved: string[];
  still_open: StillOpenFindingDto[];
}

export interface PendingAnalysisDto {
  repo_full_name: string;
  task_id: string;
  github_url: string;
}
