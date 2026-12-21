export type Status = "ok" | "falla" | "no_evaluado";
export interface Rule { rule: string; status: Status; detail: string; items: string[] }
export interface Row { variant: string; description: string; expected_allowed: boolean; allowed: boolean; expected_failed: string[]; failed: string[]; exact: boolean }
export interface Report { images: number; tp: number; fp: number; fn: number; tn: number; precision: number; recall: number; exact_reasons: number; rows: Row[]; notes?: string[] }
export interface Summary {
  decisions: number; allowed: number; denied: number; by_rule: Record<string, number>; active_exceptions: number;
  latest_run: { id: number; label: string; created_at: string; report: Report } | null;
}
export interface Decision {
  id: number; ts: string; ref: string; environment: string; requested_by: string; allowed: boolean; failed: string[]; latency_ms: number;
  rules?: Rule[];
  summary?: { packages: { name: string; version: string; licenses: string[] }[]; provenance: { builder: string; repository: string; ref: string; commit: string } | null; sbom_components: number; not_evaluated: string[] };
}
export interface VexException { id: number; digest: string; advisory: string; justification: string; reason: string; approved_by: string; created_at: string; expires_on: string; revoked_by: string | null; active: boolean }
export interface Advisory { id: string; package: string; severity: string; summary: string; fixed: string }
export interface Policy { allowed_repositories: string[]; allowed_builders: string[]; allowed_source_repos: string[]; allowed_refs: string[]; block_severity: string[]; deny_licenses: string[]; banned: string[]; advisories: Advisory[]; trusted_keys: string[] }

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, init);
  if (!r.ok) {
    let msg = `${r.status}`;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch { /* sin cuerpo */ }
    throw new Error(msg);
  }
  return r.json() as Promise<T>;
}

const post = (token: string, body?: unknown): RequestInit => ({
  method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
  body: body === undefined ? undefined : JSON.stringify(body),
});

export const api = {
  summary: () => req<Summary>("/api/summary"),
  decisions: () => req<Decision[]>("/api/decisions?limit=200"),
  decision: (id: number) => req<Decision>(`/api/decisions/${id}`),
  exceptions: () => req<VexException[]>("/api/exceptions"),
  policy: () => req<Policy>("/api/policy"),
  addException: (token: string, body: Record<string, string>) => req<VexException>("/api/exceptions", post(token, body)),
  revoke: (token: string, id: number) => req<VexException>(`/api/exceptions/${id}/revoke`, post(token)),
};
