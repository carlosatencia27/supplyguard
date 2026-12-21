import { useCallback, useEffect, useState } from "react";
import { api, Decision, Policy, Summary, VexException } from "./api";

const RULE: Record<string, string> = {
  referencia: "Referencia (repo + digest)", firma: "Firma (Cosign)", sbom: "SBOM firmado", procedencia: "Procedencia (SLSA)",
  sbom_fiel: "El SBOM dice la verdad", vulnerabilidades: "Vulnerabilidades", licencias: "Licencias", paquetes_sospechosos: "Paquetes sospechosos",
};
const ST: Record<string, string> = { ok: "✔ ok", falla: "✘ falla", no_evaluado: "? sin evaluar" };
const JUST: Record<string, string> = {
  component_not_present: "El componente no está presente", vulnerable_code_not_present: "El código vulnerable no está",
  vulnerable_code_not_in_execute_path: "El código vulnerable no se ejecuta", vulnerable_code_cannot_be_controlled_by_adversary: "Un atacante no puede alcanzarlo",
  inline_mitigations_already_exist: "Ya hay mitigaciones",
};
const short = (ref: string) => ref.replace(/^[^/]+\//, "").replace(/@sha256:([a-f0-9]{12})[a-f0-9]+$/, "@sha256:$1…");
const when = (iso: string) => new Date(iso).toLocaleString("es-CO", { dateStyle: "short", timeStyle: "short" });

function Detail({ id }: { id: number }) {
  const [d, setD] = useState<Decision | null>(null);
  useEffect(() => { api.decision(id).then(setD).catch(() => setD(null)); }, [id]);
  if (!d) return <p className="muted">Cargando…</p>;
  const p = d.summary?.provenance;
  return (
    <div>
      <p className="mono">{d.ref}</p>
      <p className="small muted">{when(d.ts)} · pedido por {d.requested_by} · {d.environment} · {d.latency_ms} ms</p>
      <h3>{d.allowed ? "Se puede desplegar" : "Bloqueada"}: las 8 reglas</h3>
      <div className="rules">{(d.rules ?? []).map((r) => (
        <div key={r.rule}><span className={`st st-${r.status}`}>{ST[r.status]}</span><b>{RULE[r.rule] ?? r.rule}</b>
          <span>{r.detail}{r.items.length > 0 && <ul>{r.items.map((it) => <li key={it}>{it}</li>)}</ul>}</span></div>))}
      </div>
      {p && <><h4>Procedencia firmada</h4><p className="small">Constructor <code>{p.builder}</code><br />Código <code>{p.repository}</code> · <code>{p.ref}</code> · commit <code>{p.commit}</code></p></>}
      {(d.summary?.packages.length ?? 0) > 0 && <><h4>Paquetes de la aplicación según el SBOM firmado ({d.summary?.sbom_components} componentes en total)</h4>
        <div className="chips">{d.summary!.packages.map((k) => <span className="chip" key={k.name}>{k.name} {k.version}{k.licenses.length ? ` · ${k.licenses.join(", ")}` : ""}</span>)}</div></>}
    </div>
  );
}

function Exceptions({ items, policy, onChange }: { items: VexException[]; policy: Policy | null; onChange: () => void }) {
  const [token, setToken] = useState("");
  const [f, setF] = useState({ digest: "", advisory: "ACME-2026-0001", justification: "vulnerable_code_not_in_execute_path", reason: "", expires_on: "" });
  const [msg, setMsg] = useState("");
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const act = (p: Promise<unknown>, ok: string) => p.then(() => { setMsg(ok); onChange(); }).catch((e: Error) => setMsg(`Error: ${e.message}`));
  return (
    <div className="card">
      <h2>Excepciones (VEX)</h2>
      <p className="small muted">Seguridad documenta que UNA imagen (digest) no está afectada por un aviso, con justificación y fecha de vencimiento (máx. 90 días). Queda auditado.</p>
      <table><thead><tr><th>Imagen</th><th>Aviso</th><th>Justificación</th><th>Aprobó</th><th>Vence</th><th></th></tr></thead>
        <tbody>{items.map((e) => (
          <tr key={e.id}><td className="mono">{e.digest.slice(0, 12)}…</td><td>{e.advisory}</td><td title={e.reason}>{JUST[e.justification] ?? e.justification}</td>
            <td>{e.approved_by}</td><td className="nowrap">{e.expires_on}{!e.active && <span className="tag">{e.revoked_by ? `revocada por ${e.revoked_by}` : "vencida"}</span>}</td>
            <td>{e.active && <button className="ghost" disabled={!token} onClick={() => act(api.revoke(token, e.id), "Excepción revocada.")}>Revocar</button>}</td></tr>))}
          {items.length === 0 && <tr><td colSpan={6} className="muted">Sin excepciones.</td></tr>}</tbody></table>
      <details><summary>Nueva excepción</summary>
        <div className="form">
          <input className="full" type="password" placeholder="Token de analista" value={token} onChange={(e) => setToken(e.target.value)} />
          <input className="full mono" placeholder="Digest de la imagen (64 hex)" value={f.digest} onChange={set("digest")} />
          <select value={f.advisory} onChange={set("advisory")}>{(policy?.advisories ?? []).map((a) => <option key={a.id} value={a.id}>{a.id} · {a.package}</option>)}</select>
          <select value={f.justification} onChange={set("justification")}>{Object.entries(JUST).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
          <input type="date" value={f.expires_on} onChange={set("expires_on")} />
          <textarea rows={2} placeholder="Por qué no aplica (mín. 15 caracteres)" value={f.reason} onChange={set("reason")} />
          <button disabled={!token} onClick={() => act(api.addException(token, f), "Excepción creada.")}>Crear</button>
        </div>
      </details>
      {msg && <p className={msg.startsWith("Error") ? "err" : "small"}>{msg}</p>}
    </div>
  );
}

export default function App() {
  const [s, setS] = useState<Summary | null>(null);
  const [decisions, setDecisions] = useState<Decision[]>([]);
  const [exc, setExc] = useState<VexException[]>([]);
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [sel, setSel] = useState<number | null>(Number(new URLSearchParams(window.location.search).get("d")) || null);
  const [only, setOnly] = useState("");
  const [err, setErr] = useState("");

  const load = useCallback(() => {
    Promise.all([api.summary(), api.decisions(), api.exceptions(), api.policy()])
      .then(([a, b, c, d]) => { setS(a); setDecisions(b); setExc(c); setPolicy(d); setErr(""); })
      .catch((e: Error) => setErr(e.message));
  }, []);
  useEffect(() => { load(); }, [load]);

  const run = s?.latest_run?.report;
  const rules = Object.entries(s?.by_rule ?? {});
  const maxRule = Math.max(1, ...rules.map(([, n]) => n));
  const shown = decisions.filter((d) => only === "" || (only === "bloqueadas" ? !d.allowed : d.allowed));

  return (
    <div className="page">
      <div className="row between">
        <div><h1>SupplyGuard</h1><p className="muted">Acme Andina · ninguna imagen llega a producción sin firma, SBOM fiel y procedencia verificada</p></div>
        <button className="ghost" onClick={load}>Actualizar</button>
      </div>
      {err && <p className="err">No se pudo cargar: {err}</p>}

      <div className="tiles">
        <div className="tile"><span>Intentos de despliegue</span><b>{s?.decisions ?? "–"}</b><small>pedidos al gate</small></div>
        <div className="tile"><span>Permitidos</span><b>{s?.allowed ?? "–"}</b><small>pasaron las 8 reglas</small></div>
        <div className="tile"><span>Bloqueados</span><b>{s?.denied ?? "–"}</b><small>al menos una regla falló</small></div>
        <div className="tile"><span>Excepciones vigentes</span><b>{s?.active_exceptions ?? "–"}</b><small>VEX con fecha de vencimiento</small></div>
      </div>

      <div className="cols">
        <div className="card">
          <h2>Laboratorio: 13 imágenes con problemas conocidos{s?.latest_run && <span className="tag">{when(s.latest_run.created_at)}</span>}</h2>
          {run ? <>
            <p className="small">TP <b>{run.tp}</b> · FP <b>{run.fp}</b> · FN <b>{run.fn}</b> · TN <b>{run.tn}</b> · precisión {run.precision} · recall {run.recall} · motivo exacto en {run.exact_reasons}/{run.images}</p>
            <div className="tbl-scroll"><table><thead><tr><th>Imagen</th><th>Qué tiene</th><th>Esperado</th><th>Resultado</th><th>Reglas que fallaron</th></tr></thead>
              <tbody>{run.rows.map((r) => (
                <tr key={r.variant}><td className="nowrap"><b>{r.variant}</b></td><td>{r.description}</td>
                  <td className="nowrap">{r.expected_allowed ? "pasa" : "bloquear"}</td>
                  <td className="nowrap">{r.exact && r.allowed === r.expected_allowed ? "✔ " : "✘ "}{r.allowed ? "pasa" : "bloqueada"}</td>
                  <td>{r.failed.map((f) => RULE[f] ?? f).join(", ") || "—"}</td></tr>))}</tbody></table></div>
            {run.notes && <details><summary>Notas de la corrida</summary><ul>{run.notes.map((n) => <li key={n}>{n}</li>)}</ul></details>}
          </> : <p className="muted">Aún no hay corridas. Ejecuta <code>docker compose run --build --rm lab</code>.</p>}
        </div>
        <div className="card">
          <h2>Bloqueos por regla</h2>
          <div className="bars">{rules.map(([r, n]) => (
            <div className="bar" key={r} title={`${RULE[r] ?? r}: ${n}`}><span>{RULE[r] ?? r}</span>
              <div className="track"><div className="fill" style={{ width: `${(n / maxRule) * 100}%` }} /></div><span className="num">{n}</span></div>))}
          </div>
          {policy && <><h3>Política</h3><p className="small">
            Repositorios: {policy.allowed_repositories.map((x) => <code key={x}>{x} </code>)}<br />
            Llaves de confianza: {policy.trusted_keys.join(", ")}<br />
            Ramas: {policy.allowed_refs.join(", ")} · bloquea {policy.block_severity.join(" y ")} con arreglo<br />
            Licencias prohibidas: {policy.deny_licenses.join(", ")}</p></>}
        </div>
      </div>

      <div className="cols">
        <div className="card">
          <h2>Decisiones del gate
            <select value={only} onChange={(e) => setOnly(e.target.value)}><option value="">Todas</option><option value="bloqueadas">Bloqueadas</option><option value="permitidas">Permitidas</option></select></h2>
          <div className="tbl-scroll"><table className="clickable"><thead><tr><th>#</th><th>Imagen</th><th>Quién</th><th>Resultado</th><th>Reglas que fallaron</th></tr></thead>
            <tbody>{shown.map((d) => (
              <tr key={d.id} className={sel === d.id ? "sel" : ""} onClick={() => setSel(d.id)}>
                <td className="num">{d.id}</td><td className="mono">{short(d.ref)}</td><td>{d.requested_by}</td>
                <td><span className={`dec ${d.allowed ? "dec-allow" : "dec-block"}`}>{d.allowed ? "permitida" : "bloqueada"}</span></td>
                <td>{d.failed.map((f) => RULE[f] ?? f).join(", ") || "—"}</td></tr>))}</tbody></table></div>
        </div>
        <div className="card"><h2>Detalle</h2>{sel ? <Detail id={sel} /> : <p className="muted">Elige una decisión para ver las 8 reglas.</p>}</div>
      </div>

      <Exceptions items={exc} policy={policy} onChange={load} />
    </div>
  );
}
