"use client";
import { useState, useEffect, useRef, ReactNode, FormEvent } from "react";
import {
  Bell,
  Layers,
  Radar,
  ScanLine,
  Activity,
  ArrowRight,
  ArrowUpRight,
  LayoutDashboard,
  Server,
  ShieldAlert,
  Radio,
  FolderOpen,
  ClipboardList,
  LogOut,
  Search,
  RefreshCw,
  Plus,
  Download,
  X,
  ShieldCheck,
  Monitor,
  ChevronRight,
  Menu,
  FileText,
  Clock3,
  KeyRound,
  Trash2,
  Network,
  Check,
  Database,
  ChartNoAxesCombined,
} from "lucide-react";
const nav = [
  ["Overview", LayoutDashboard],
  ["Alerts", ShieldAlert],
  ["Incidents", FolderOpen],
  ["Events", Radio],
  ["Threat hunting", Radar],
  ["Detections", ShieldCheck],
  ["Live feed", ScanLine],
  ["Assets", Server],
  ["Telemetry", Activity],
  ["Reports", FileText],
  ["Audit log", ClipboardList],
] as const;
type Page = (typeof nav)[number][0];
type Asset = {
  id: string;
  name: string;
  ip: string;
  kind: string;
  zone: string;
  status: string;
  agent: boolean;
  seen: string;
};
type Row = {
  finding?: Finding;
  risk?: {score:number; base:number; reason:string; count:number; model:string; historical:boolean} | null;
  id: string;
  host: string;
  time: string;
  title: string;
  detail: string;
  source: string;
  severity: string;
  status: string;
  incident: string;
  priority: string;
  number: string;
  notes: string;
};
type Point = {
  host: string;
  time: string;
  cpu: number;
  ram: number;
  disk: number;
};
type Data = {
  feed?: StreamStatus;
  policies: Policy[];
  demo: boolean;
  assets: Asset[];
  events: Row[];
  alerts: Row[];
  cases: Row[];
  audit: Row[];
  metrics: Point[];
};
const stamp = (s: string) =>
  new Date(s).toLocaleString("en-GB", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });
const color = (s: string) =>
  ({
    Critical: "#ff6385",
    High: "#ff9e63",
    Medium: "#f7cd68",
    Low: "#50caff",
    Informational: "#91a5bf",
    Online: "#45dbc1",
    Offline: "#ff6385",
    Resolved: "#45dbc1",
  })[s] || "#8ea8cb";
function Badge({ s }: { s: string }) {
  return (
    <span
      className="badge"
      style={{ background: color(s) + "15", color: color(s) }}
    >
      <i />
      {s}
    </span>
  );
}
function Mark() {
  return (
    <div className="brand">
      <svg width="36" height="40" viewBox="0 0 36 40" aria-hidden="true">
        <path
          fill="#a498ff"
          d="M18 1 34 7 34 14 18 8 9 11 9 15 29 22 26 28 2 19 2 7Z"
        />
        <path
          fill="#4ce2cf"
          d="m34 18-6-2v6q-2 6-10 10L4 24Q7 33 18 39 34 31 34 18Z"
        />
      </svg>
      <strong>SecByte</strong>
      <span>SOC</span>
    </div>
  );
}
function Graph({
  values,
  stroke,
  mini = false,
}: {
  values: number[];
  stroke: string;
  mini?: boolean;
}) {
  const [point, set] = useState<number | null>(null);
  const w = mini ? 110 : 680,
    h = mini ? 38 : 170,
    max = Math.max(1, ...values) * 1.1;
  const id = "g" + stroke.slice(1);
  const pts = values.map((v, i) => [
    (w * i) / Math.max(1, values.length - 1),
    h - 3 - ((h - 8) * v) / max,
  ]);
  const path = pts.map((p) => p.join(",")).join(" ");
  const pt = point === null ? null : pts[point];
  return (
    <svg
      role="img"
      aria-label={"Trend, " + values.length + " samples"}
      className={mini ? "spark" : "plot"}
      viewBox={"0 0 " + w + " " + h}
      preserveAspectRatio="none"
      onMouseLeave={() => set(null)}
      onMouseMove={(e) => {
        const r = e.currentTarget.getBoundingClientRect();
        set(Math.round(((e.clientX - r.left) / r.width) * (values.length - 1)));
      }}
    >
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
          <stop stopColor={stroke} stopOpacity=".33" />
          <stop offset="100%" stopColor={stroke} stopOpacity="0" />
        </linearGradient>
      </defs>
      {!mini &&
        [0, 1, 2, 3, 4].map((n) => (
          <g key={n}>
            <path
              d={"M0 " + (5 + n * 40) + "H680"}
              stroke="#25364a"
              strokeDasharray="4 4"
            />
            <text x="1" y={14 + n * 40} fill="#8597af" fontSize="10">
              {Math.round((max * (4 - n)) / 4)}
            </text>
          </g>
        ))}
      <polygon
        points={"0," + h + " " + path + " " + w + "," + h}
        fill={"url(#" + id + ")"}
      />
      <polyline
        points={path}
        stroke={stroke}
        fill="none"
        strokeWidth={mini ? 2 : 2.6}
        strokeLinejoin="round"
      />
      {pts.length === 1 && <circle r="4" cy={pts[0][1]} cx="4" fill={stroke} />}
      {!mini && pt && point !== null && (
        <g>
          <path
            d={"M" + pt[0] + " 0V170"}
            stroke={stroke}
            strokeDasharray="3 5"
          />
          <circle cx={pt[0]} cy={pt[1]} r="5" fill={stroke} />
          <text
            x={Math.min(648, pt[0] + 6)}
            y={Math.max(14, pt[1] - 10)}
            fill="white"
          >
            {values[point]}
          </text>
        </g>
      )}
    </svg>
  );
}
async function request(path: string, body?: object, method?: string) {
  const res = await fetch("/api/v1/" + path, {
    method: method || (body ? "POST" : "GET"),
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
  });
  const json = await res.json().catch(() => null);
  if (!res.ok || !json)
    throw Error(
      res.status === 401
        ? "Sign in required."
        : typeof json?.detail === "string"
          ? json.detail
          : json?.detail?.[0]?.msg || "API unavailable. Use Start.command.",
    );
  return json;
}
function download(demo: boolean, type: string) {
  return "/api/v1/reports/" + type + "?demo=" + demo;
}
const severity = ["Critical", "High", "Medium", "Low", "Informational"];
const clock = (t: number) =>
  new Date(t).toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
  });
function Volume({
  events,
  end,
  hours,
  range,
}: {
  events: Row[];
  end: number;
  hours: number;
  range: (n: number) => void;
}) {
  const [hover, focus] = useState<number | null>(null);
  const step = (hours * 3600000) / 72;
  const buckets = Array.from({ length: 72 }, () => [0, 0]);
  events.forEach((e) => {
    const i = 71 - Math.floor((end - Date.parse(e.time)) / step);
    if (buckets[i]) {
      buckets[i][0]++;
      if (["High", "Critical"].includes(e.severity)) buckets[i][1]++;
    }
  });
  const ceiling = Math.max(
    4,
    Math.ceil(Math.max(...buckets.map((b) => b[0])) / 4) * 4,
  );
  const total = buckets.reduce((x, b) => x + b[0], 0);
  function series(i: number) {
    const points = buckets.map((b, j) => [
      j * 10,
      160 - (160 * b[i]) / ceiling,
    ]);
    return points
      .map(([x, y], j) =>
        j
          ? "C" +
            (x - 5) +
            " " +
            points[j - 1][1] +
            " " +
            (x - 5) +
            " " +
            y +
            " " +
            x +
            " " +
            y
          : "M0 " + y,
      )
      .join(" ");
  }
  return (
    <section className="panel volume">
      <div className="between">
        <h2>Event activity</h2>
        <select
          aria-label="Period"
          value={hours}
          onChange={(e) => range(+e.target.value)}
        >
          {[1, 6, 12, 24].map((n) => (
            <option key={n} value={n}>
              Last {n}h
            </option>
          ))}
        </select>
      </div>
      <div className="vlegend">
        <span>
          <i />
          All events <b>{total}</b>
        </span>
        <span>
          <i />
          High & critical <b>{buckets.reduce((x, b) => x + b[1], 0)}</b>
        </span>
      </div>
      <div
        className="volumegraph"
        onPointerLeave={() => focus(null)}
        onPointerMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          focus(
            Math.min(
              71,
              Math.max(0, Math.round((71 * (e.clientX - r.left)) / r.width)),
            ),
          );
        }}
      >
        {[0, 1, 2, 3, 4].map((n) => (
          <div key={n} style={{ top: n * 25 + "%" }} className="gridline">
            <span>{(ceiling * (4 - n)) / 4}</span>
          </div>
        ))}
        <svg
          viewBox="0 0 710 160"
          preserveAspectRatio="none"
          aria-label="Events per interval"
        >
          {["#9787ff", "#38ddcb"].map((c, i) => (
            <g key={c}>
              <defs>
                <linearGradient id={"fill" + i} x1="0" y1="0" x2="0" y2="1">
                  <stop stopColor={c} stopOpacity=".48" />
                  <stop offset="1" stopColor={c} stopOpacity=".01" />
                </linearGradient>
              </defs>
              <path
                d={series(i) + " L710 160H0Z"}
                fill={"url(#fill" + i + ")"}
              />
              <path
                d={series(i)}
                fill="none"
                stroke={c}
                strokeWidth="2"
                vectorEffect="non-scaling-stroke"
              />
            </g>
          ))}
        </svg>
        {hover !== null && (
          <>
            <div className="cross" style={{ left: (hover / 71) * 100 + "%" }} />
            <div
              className="tooltip"
              style={{
                left:
                  "clamp(0px," + (hover / 71) * 100 + "% - 65px,100% - 136px)",
              }}
            >
              {clock(end - (72 - hover) * step)} –{" "}
              {clock(end - (71 - hover) * step)}
              <p>Events · {buckets[hover][0]}</p>
              <p>High / crit · {buckets[hover][1]}</p>
            </div>
          </>
        )}
        {!total && <div className="none">No events in this period</div>}
      </div>
      <div className="axis">
        {[6, 5, 4, 3, 2, 1, 0].map((i) => (
          <span key={i}>{clock(end - i * step * 12)}</span>
        ))}
      </div>
    </section>
  );
}
type Policy = {
  code: string;
  name: string;
  technique: string;
  risk: number;
  condition: string;
  review: string;
};
type Finding = Policy & {
  count: number;
  first: string;
  last: string;
  samples: Record<string, unknown>[];
};
function Technique({ id }: { id: string }) {
  return (
    <a
      className="tech"
      href={"https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/"}
      rel="noreferrer"
      target="_blank"
    >
      {id}
      <ArrowUpRight size={12} />
    </a>
  );
}
function Risk({ n }: { n: number }) {
  const c = color(n >= 90 ? "Critical" : n >= 70 ? "High" : "Medium");
  return (
    <span className="risk" style={{ color: c }}>
      {n}
      <span>
        <span style={{ width: n + "%", background: c }} />
      </span>
    </span>
  );
}
function DetectionPage({
  data,
  inspect,
  load,
}: {
  data: Data;
  inspect: (r: Row) => void;
  load: () => void;
}) {
  const [selected, set] = useState("");
  const [keyword, query] = useState("");
  const list = data.alerts
    .filter((r) => r.finding)
    .sort((a, b) => b.finding!.risk - a.finding!.risk);
  const filtered = list.filter(
    (a) => !selected || a.finding?.code === selected,
  );
  const rules = data.policies.filter((r) =>
    Object.values(r).join(" ").toLowerCase().includes(keyword.toLowerCase()),
  );
  return (
    <div className="engine">
      <div className="between enginebar">
        <div className="tools">
          <ShieldCheck size={20} /> <b>{data.policies.length} active rules</b>
          <span>·</span>
          {list.filter((a) => a.status !== "Resolved").length} open findings{" "}
          <span>·</span> {new Set(list.map((a) => a.host)).size} affected assets
        </div>
        <button className="primary" onClick={load}>
          <Plus size={16} />
          {data.assets.length ? "Import signals" : "Register asset first"}
        </button>
      </div>
      <div className="enginegrid">
        <section className="panel rulebook">
          <div className="between">
            <h2>Detection rules</h2>
            <button
              className="link"
              onClick={() => {
                set("");
                query("");
              }}
            >
              Show all
            </button>
          </div>
          <input
            placeholder="Find a rule or ATT&CK ID"
            aria-label="Find a rule"
            value={keyword}
            onChange={(e) => query(e.target.value)}
          />
          {rules.map((r) => (
            <button
              key={r.code}
              className={"rule " + (selected === r.code ? "current" : "")}
              onClick={() => set(selected === r.code ? "" : r.code)}
            >
              <div>
                <b>{r.name}</b>
                <p>
                  {r.code} · {r.technique}
                </p>
              </div>
              <Risk n={r.risk} />
            </button>
          ))}
          {!rules.length && <p>No rules match.</p>}
        </section>
        <div className="results">
          {selected &&
            data.policies
              .filter((r) => r.code === selected)
              .map((r) => (
                <section key={r.code} className="panel why">
                  <div className="between">
                    <h2>{r.name}</h2>
                    <Technique id={r.technique} />
                  </div>
                  <p>{r.condition}</p>
                  <p>{r.review}</p>
                </section>
              ))}
          <article className="panel">
            <div className="heading between">
              <h2>
                Correlated alerts <small>{filtered.length}</small>
              </h2>
              <span>Highest risk first</span>
            </div>
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    {["Risk", "Finding", "Asset", "Evidence", "State"].map(
                      (s) => (
                        <th key={s}>{s}</th>
                      ),
                    )}
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((a) => (
                    <tr key={a.id} onClick={() => inspect(a)}>
                      <td>
                        <Risk n={a.finding!.risk} />
                      </td>
                      <td>
                        <button className="findrow">{a.title}</button>
                        <p>
                          {a.finding!.code} · {stamp(a.time)}
                        </p>
                      </td>
                      <td className="mono">{a.host}</td>
                      <td>{a.finding!.count} events</td>
                      <td>
                        <span className={"state " + a.status}>
                          <i />
                          {a.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!filtered.length && (
              <div className="empty">
                No matching findings in this snapshot. Import normalized signals
                to evaluate the rules.
              </div>
            )}
          </article>
          <div className="panel explainer">
            <h2>Analyst guidance</h2>
            <p>
              Risk is a fixed rule priority out of 100. ATT&CK links suggest
              what to investigate. A match alone does not confirm an intrusion.
            </p>
            <p>
              Rules run on import and supported live signals. Review up to 500
              recent alerts here. Select a rule for its condition, or open a
              finding to see the supporting records.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

type StreamStatus = {
  state: string;
  manager?: string;
  checked?: string;
  received?: number;
  alerts?: number;
  rotations?: number;
  rejected?: number;
  last?: string;
};
function FeedView({
  data,
  inspect,
}: {
  data: Data;
  inspect: (r: Row) => void;
}) {
  const stats = data.feed;
  const [search, set] = useState("");
  const [name, select] = useState("");
  const [focus, focusOn] = useState(false);
  const rows = data.events.filter((e) => (e.source === "Wazuh Live" || e.source === "macOS Direct"));
  const hosts = Array.from(new Set(rows.map((r) => r.host)));
  const list = rows.filter(
    (e) =>
      (!name || e.host === name) &&
      (!focus || /^(4624|4625|46[78]|47|1102)/.test(e.title)) &&
      [e.host, e.title, e.detail]
        .join(" ")
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
  );
  const online = stats?.state === "Receiving";
  if (!stats)
    return (
      <section className="panel">
        <h2>Switch to Live to see your connected machines</h2>
        <p>
          Demo is isolated. Automatic collection runs in Live, even while this
          view is closed.
        </p>
      </section>
    );
  return (
    <>
      {stats.manager === "Local test" && (
        <div className="simulation">
          SIMULATION · Synthetic stream in an isolated test database
        </div>
      )}
      <div className="enginebar between">
        <div className="tools">
          <Radio size={19} />
          <b style={{ color: online ? "#55e8cd" : "#ffc371" }}>{stats.state}</b>
          <span>{stats.manager || "Wazuh / macOS Direct"} · Security logs</span>
        </div>
        <p>
          {stats.checked
            ? "Last contact · " + new Date(stats.checked).toLocaleTimeString()
            : "Waiting for the collector"}
        </p>
      </div>
      <div className="stats">
        {[
          ["Events received", stats.received || 0, "Since connection setup"],
          ["Alerts created", stats.alerts || 0, "Rules and correlations"],
          ["Reporting sources", hosts.length, "In recent events"],
          [
            "Rejected records",
            stats.rejected || 0,
            (stats.rotations || 0) + " file changes",
          ],
        ].map(([title, value, note]) => (
          <div className="panel stat" key={title}>
            <div className="stathead">{title}</div>
            <div className="statbody">
              <strong>{value}</strong>
            </div>
            <p>{note}</p>
          </div>
        ))}
      </div>
      {!online && (
        <section className="panel why">
          <h2>
            {stats.state === "Retrying"
              ? "Connection interrupted · retrying automatically"
              : "Connect a log source"}
          </h2>
          <p>
            For local macOS logs, create a Live asset and issue a key. Run bash Mac-Agent.command. For Wazuh, see docs/AUTO.md.
          </p>
        </section>
      )}
      <article className="panel livepanel">
        <div className="heading between">
          <h2>
            Incoming events <small>{list.length}</small>
          </h2>
          <div className="tools">
            <input
              aria-label="Search live feed"
              placeholder="Event, machine, account…"
              value={search}
              onChange={(e) => set(e.target.value)}
            />
            <select
              aria-label="Feed host"
              value={name}
              onChange={(e) => select(e.target.value)}
            >
              <option value="">All machines</option>
              {Array.from(new Set([...hosts, ...(name ? [name] : [])])).map(
                (h) => (
                  <option key={h}>{h}</option>
                ),
              )}
            </select>
            <button
              aria-pressed={focus}
              className={focus ? "primary" : ""}
              onClick={() => focusOn(!focus)}
            >
              Windows security
            </button>
          </div>
        </div>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {["Event time", "Machine", "Event", "Severity", ""].map((x) => (
                  <th key={x}>{x}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {list.slice(0, 100).map((e) => (
                <tr key={e.id} onClick={() => inspect(e)}>
                  <td className="mono">
                    {stamp(e.time)}:
                    {String(new Date(e.time).getSeconds()).padStart(2, "0")}
                  </td>
                  <td>
                    <b>{e.host}</b>
                  </td>
                  <td>
                    <button className="findrow">{e.title}</button>
                    <p title={e.detail}>{e.detail}</p>
                  </td>
                  <td>
                    <Badge s={e.severity} />
                    {e.risk && <p className="matchcode" style={{color:color(e.severity)}}>Risk {e.risk.score}/100</p>}
                  </td>
                  <td>
                    <button className="icon" aria-label={"Inspect " + e.title}>
                      <ChevronRight size={16} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!list.length && (
          <div className="empty">No matching events in this snapshot.</div>
        )}
      </article>
      <p className="cap">
        Latest 100 matches from the last 1,000 records · Refresh every 3 seconds
        · Event times shown locally
      </p>
    </>
  );
}

function Context({
  row,
  events,
  asset,
  onHost,
  inspect,
}: {
  row: Row;
  events: Row[];
  asset?: Asset;
  onHost: () => void;
  inspect: (r: Row) => void;
}) {
  const [raw, setRaw] = useState(false);
  const related = events
    .filter((e) => e.host === row.host && e.time !== row.time)
    .sort(
      (a, b) =>
        Math.abs(Date.parse(a.time) - Date.parse(row.time)) -
        Math.abs(Date.parse(b.time) - Date.parse(row.time)),
    )
    .slice(0, 5)
    .sort((a, b) => Date.parse(b.time) - Date.parse(a.time));
  return (
    <div className="context">
      <div className="between">
        <Badge s={row.severity} />
        <span className="mono">
          {row.source} · {row.id.slice(0, 8)}
        </span>
      </div>
      <h1>{row.title}</h1>
      <p>{row.detail}</p>
      {row.risk && (
        <div className="why">
          <div className="between"><b>Risk score</b><b style={{color:color(row.severity)}}>{row.risk.score}/100 · {row.severity}</b></div>
          <div style={{height:8,background:"#303849",borderRadius:8,overflow:"hidden",margin:"12px 0"}}><div style={{height:8,width:row.risk.score+"%",background:color(row.severity)}} /></div>
          <p>{row.risk.reason}</p>
          <p className="cap">{row.risk.historical ? "Historical base estimate" : "Ingestion-time heuristic"} · Base {row.risk.base}/100 · Not proof of compromise</p>
        </div>
      )}
      {row.finding && (
        <div className="why">
          <div className="between">
            <b>
              {row.finding.code} · Risk {row.finding.risk}/100
            </b>
            <Technique id={row.finding.technique} />
          </div>
          <p>{row.finding.review}</p>
          <details>
            <summary>
              {row.finding.count} contributing events · View evidence
            </summary>
            <p>
              {stamp(row.finding.first)} – {stamp(row.finding.last)} · Last{" "}
              {row.finding.samples.length} shown
            </p>
            {row.finding.samples.map((sample, i) => (
              <pre key={i}>{JSON.stringify(sample, null, 2)}</pre>
            ))}
          </details>
        </div>
      )}
      <div className="facts">
        {[
          ["Recorded", stamp(row.time)],
          ["State", row.status || "Event"],
          ["Asset", row.host],
          ["IP address", asset?.ip],
          ["Network", asset?.zone],
          ["Type", asset?.kind],
        ].map(([k, v]) => (
          <div key={k}>
            <p>{k}</p>
            {v || "—"}
          </div>
        ))}
      </div>
      <div className="between">
        <h2>Asset timeline</h2>
        <button className="link" onClick={onHost}>
          All events <ArrowUpRight size={15} />
        </button>
      </div>
      {related.length === 0 && (
        <p>No other events for this asset in the snapshot.</p>
      )}
      {related.map((e) => (
        <button className="timeline" key={e.id} onClick={() => inspect(e)}>
          <i style={{ color: color(e.severity) }} />
          <div>
            {e.title}
            <p>
              {stamp(e.time)} · {e.source}{e.risk ? ` · Risk ${e.risk.score}/100` : ""}
            </p>
          </div>
          <ChevronRight size={15} />
        </button>
      ))}
      <button className="raw" onClick={() => setRaw(!raw)}>
        {raw ? "Hide" : "View"} normalized JSON
      </button>
      {raw && <pre>{JSON.stringify(row, null, 2)}</pre>}
    </div>
  );
}

function Hunt({
  events,
  end,
  open,
}: {
  events: Row[];
  end: number;
  open: (host: string, start: number, high: boolean) => void;
}) {
  const [high, restrict] = useState(false);
  const hour = 3600000;
  const t = new Date(end);
  t.setMinutes(0, 0, 0);
  const start = +t - 23 * hour;
  const stamps = Array.from({ length: 24 }, (_, i) => start + i * hour);
  const groups = new Map<string, number[]>();
  for (const r of events) {
    const i = Math.floor((Date.parse(r.time) - start) / hour);
    if (
      i < 0 ||
      i >= 24 ||
      (high && !["Critical", "High"].includes(r.severity))
    )
      continue;
    if (!groups.has(r.host)) groups.set(r.host, Array(24).fill(0));
    groups.get(r.host)![i]++;
  }
  const rows = [...groups.entries()]
    .map(([host, values]) => ({
      host,
      values,
      total: values.reduce((a, b) => a + b, 0),
    }))
    .sort((a, b) => b.total - a.total);
  const peak = Math.max(1, ...rows.flatMap((x) => x.values));
  const shades = [
    "#252b3c",
    "#36345e",
    "#4a4387",
    "#6558b5",
    "#8976e5",
    "#baa4ff",
  ];
  return (
    <section className="panel hunt">
      <div className="between">
        <h2>Event density by asset</h2>
        <div className="switch">
          {["All events", "High & critical"].map((name, i) => (
            <button
              key={i}
              className={high === !!i ? "selected" : ""}
              onClick={() => restrict(!!i)}
            >
              {name}
            </button>
          ))}
        </div>
      </div>
      <p>
        {stamp(new Date(start).toISOString())} –{" "}
        {stamp(new Date(end).toISOString())} · Local time · Latest 1,000 events
      </p>
      <div className="scroll">
        <div className="matrix">
          <b>Asset</b>
          {stamps.map((t) => (
            <span key={t}>{clock(t).slice(0, 2)}</span>
          ))}
          <b>Total</b>
        </div>
        {rows.map(({ host, values, total }) => (
          <div key={host} className="matrix">
            <b title={host}>{host}</b>
            {values.map((n, j) => {
              const label =
                host +
                " · " +
                stamp(new Date(stamps[j]).toISOString()) +
                " · " +
                n +
                " events";
              return (
                <button
                  key={j}
                  title={label}
                  aria-label={label}
                  disabled={!n}
                  style={{
                    background: shades[Math.ceil((5 * n) / peak)],
                    color: n > peak * 0.61 ? "#101223" : "white",
                  }}
                  onClick={() => open(host, stamps[j], high)}
                >
                  {n || ""}
                </button>
              );
            })}
            <b>{total}</b>
          </div>
        ))}
      </div>
      {!rows.length && (
        <div className="empty">No matching events in this period.</div>
      )}
      <div className="between">
        <p>Select a cell to inspect its events.</p>
        <div className="tools">
          0{" "}
          {shades.map((c) => (
            <i key={c} style={{ background: c }} />
          ))}{" "}
          {peak}
        </div>
      </div>
    </section>
  );
}

export default function Console() {
  const [user, login] = useState(""),
    [ready, setReady] = useState(false),
    [demo, mode] = useState(true),
    [data, store] = useState<Data | null>(null),
    [page, go] = useState<Page>("Overview"),
    [err, error] = useState(""),
    [busy, loading] = useState(false),
    [filter, search] = useState(""),
    [level, choose] = useState("All"),
    [menu, toggle] = useState(false),
    [modal, show] = useState(""),
    [row, pick] = useState<Row | null>(null),
    [host, select] = useState(""),
    [key, setKey] = useState(""),
    [last, updated] = useState(""),
    [hours, range] = useState(24),
    [notice, notify] = useState("");
  const [state, setState] = useState("All states"),
    [origin, setOrigin] = useState("All sources"),
    [machine, setMachine] = useState("All assets"),
    [sort, order] = useState("Newest");
  const serial = useRef(0);
  function close() {
    show("");
    pick(null);
    setKey("");
    error("");
  }
  const [windowFilter, setWindowFilter] = useState<{
    start: number;
    high: boolean;
  } | null>(null);
  function jump(p: Page) {
    setWindowFilter(null);
    go(p);
    setState("All states");
    setOrigin("All sources");
    setMachine("All assets");
    order("Newest");
    window.scrollTo(0, 0);
    search("");
    choose("All");
    toggle(false);
    close();
    window.history.replaceState(
      null,
      "",
      "/dashboard/#" + encodeURIComponent(p),
    );
  }
  function out() {
    serial.current++;
    login("");
    store(null);
    close();
    search("");
    select("");
    mode(true);
    go("Overview");
    window.history.replaceState(null, "", "/login/");
  }
  useEffect(() => {
    const path = location.pathname;
    const p = nav.find(
      ([name]) => encodeURIComponent(name) === location.hash.slice(1),
    )?.[0];
    go(
      p ||
        (path.includes("assets")
          ? "Assets"
          : path.includes("live-metrics")
            ? "Telemetry"
            : "Overview"),
    );
    request("auth/me")
      .then((x) => login(x.username))
      .catch((e) => {
        if (e.message !== "Sign in required.") error(e.message);
      })
      .finally(() => setReady(true));
  }, []);
  const q = "?demo=" + demo;
  async function refresh() {
    const id = ++serial.current;
    try {
      const result = await request("overview" + q);
      if (id === serial.current) {
        store(result);
        updated(new Date().toLocaleTimeString());
        error((prev) => (prev.startsWith("Connection") ? "" : prev));
      }
    } catch (e) {
      if (id === serial.current) {
        if ((e as Error).message === "Sign in required.") out();
        else error("Connection lost · showing last snapshot");
      }
    }
  }
  useEffect(() => {
    if (!user) return;
    refresh();
    const id = setInterval(refresh, demo ? 15000 : 3000);
    return () => clearInterval(id);
  }, [user, demo]);
  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => notify(""), 3000);
    return () => clearTimeout(t);
  }, [notice]);
  useEffect(() => {
    function esc(e: KeyboardEvent) {
      if (e.key === "Escape") {
        close();
        toggle(false);
      }
    }
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, []);
  async function run(fn: () => Promise<void>) {
    if (busy) return;
    loading(true);
    error("");
    try {
      await fn();
    } catch (e) {
      const m = (e as Error).message;
      if (user && m === "Sign in required.") out();
      error(
        m === "Sign in required." ? "Check your username and password." : m,
      );
    } finally {
      loading(false);
    }
  }
  function act(path: string, body = {}, method = "POST") {
    run(async () => {
      const r = await request(path, body, method);
      close();
      if (r.key) {
        setKey(r.key);
        show("Agent key");
      } else notify("Changes saved");
      await refresh();
    });
  }
  function form(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    return Object.fromEntries(new FormData(e.currentTarget));
  }
  if (!ready) return <div className="center">Opening SecByte…</div>;
  if (!user)
    return (
      <div className="center">
        <form
          className="sign panel"
          onSubmit={(e) => {
            const f = form(e);
            run(async () => {
              const r = await request("auth/login", f);
              jump("Overview");
              login(r.username);
            });
          }}
        >
          <Mark />
          <h1>Sign in to your console</h1>
          <p>Use the local credentials shown in your terminal.</p>
          <label>
            Username
            <input
              autoComplete="username"
              name="username"
              required
              defaultValue="admin"
            />
          </label>
          <label>
            Password
            <input
              autoComplete="current-password"
              name="password"
              type="password"
              required
              autoFocus
            />
          </label>
          {err && <p role="alert">{err}</p>}
          <button disabled={busy} className="primary">
            {busy ? "Signing in…" : "Sign in"}
            <ArrowRight size={18} />
          </button>
        </form>
      </div>
    );
  const d = data?.demo === demo ? data : null;
  const assets = d?.assets || [],
    alerts = d?.alerts || [],
    events = d?.events || [],
    cases = d?.cases || [],
    metrics = d?.metrics || [];
  const active = alerts.filter((a) => a.status !== "Resolved"),
    critical = active.filter((a) => a.severity === "Critical"),
    open = cases.filter((i) => !["Resolved", "Closed"].includes(i.status));
  const match = (r: object) =>
    Object.values(r)
      .join(" ")
      .toLowerCase()
      .includes(filter.trim().toLowerCase());
  const online = assets.filter((a) => a.status === "Online").length;
  const stat = [
    [
      "Security events",
      events.length,
      Activity,
      "#a293ff",
      "Latest 1,000",
      "Events",
    ],
    [
      "Open alerts",
      active.length,
      ShieldAlert,
      "#ff718e",
      critical.length + " critical",
      "Alerts",
    ],
    [
      "Active incidents",
      open.length,
      FolderOpen,
      "#ffb06d",
      cases.length + " total",
      "Incidents",
    ],
    [
      "Monitored assets",
      assets.length,
      Server,
      "#47dfc4",
      online + " online",
      "Assets",
    ],
  ] as const;
  const sources = Array.from(new Set(metrics.map((m) => m.host)));
  const current = sources.includes(host) ? host : sources[0];
  const readings = metrics.filter((m) => m.host === current);
  const tick = demo
    ? +new Date(events[0]?.time || Date.now()) + 1000
    : Date.now();
  const feed = page === "Alerts" ? alerts : events;
  const shown = feed.filter(
    (r) =>
      match(r) &&
      (level === "All" || level === r.severity) &&
      (state === "All states" ||
        (state === "Open" ? r.status !== "Resolved" : state === r.status)) &&
      (!windowFilter ||
        (Date.parse(r.time) >= windowFilter.start &&
          Date.parse(r.time) < windowFilter.start + 3600000 &&
          (!windowFilter.high || ["Critical", "High"].includes(r.severity)))) &&
      (machine === "All assets" || machine === r.host) &&
      (origin === "All sources" || origin === r.source),
  );
  if (sort === "Severity")
    shown.sort(
      (a, b) => severity.indexOf(a.severity) - severity.indexOf(b.severity),
    );
  if (sort === "Oldest") shown.reverse();
  function facet(
    label: string,
    values: string[],
    value: string,
    change: (v: string) => void,
  ) {
    return (
      <select
        aria-label={label}
        value={value}
        onChange={(e) => change(e.target.value)}
      >
        {Array.from(new Set([label, ...values, value])).map((v) => (
          <option key={v}>{v}</option>
        ))}
      </select>
    );
  }
  const ranked = Array.from(new Set(events.map((e) => e.host)))
    .map((host) => ({ host, n: events.filter((e) => e.host === host).length }))
    .sort((a, b) => b.n - a.n)
    .slice(0, 6);
  function drill(host: string) {
    jump("Events");
    setMachine(host);
  }
  const byPriority = [...active].sort(
    (a, b) => severity.indexOf(a.severity) - severity.indexOf(b.severity),
  );
  const field = (hint: string, opts?: string[]) => (
    <div className="tools">
      <label className="find">
        <Search size={17} />
        <input
          aria-label="Search"
          placeholder={hint}
          value={filter}
          onChange={(e) => search(e.target.value)}
        />
      </label>
      {opts && (
        <select
          aria-label="Filter"
          value={level}
          onChange={(e) => choose(e.target.value)}
        >
          {["All", ...opts].map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
      )}
    </div>
  );
  const empty = (msg: string) => <div className="empty">{msg}</div>;
  function table(head: string[], rows: ReactNode[]) {
    return rows.length ? (
      <div className="scroll">
        <table>
          <thead>
            <tr>
              {head.map((h) => (
                <th key={h}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
    ) : (
      empty(
        filter || level !== "All"
          ? "No matching results."
          : "No records in this workspace yet.",
      )
    );
  }
  function eventTable(list: Row[], eventsOnly = false) {
    return table(
      [
        "Severity",
        "Detection",
        "Asset",
        eventsOnly ? "Source" : "Status",
        "Recorded",
        "Details",
      ],
      list.map((a) => (
        <tr
          key={a.id}
          onClick={() => {
            pick(a);
            show(eventsOnly ? "Event details" : "Alert details");
          }}
        >
          <td>
            <Badge s={a.severity} />
          </td>
          <td>
            <b>{a.title}</b>
            {a.risk && <p className="matchcode" style={{color:color(a.severity)}}>Risk {a.risk.score}/100</p>}
            {a.finding && (
              <p className="matchcode">
                {a.finding.code} · Risk {a.finding.risk}
              </p>
            )}
          </td>
          <td className="mono">{a.host}</td>
          <td>
            {eventsOnly ? (
              a.source
            ) : (
              <span className={"state " + a.status}>
                <i />
                {a.status}
              </span>
            )}
          </td>
          <td>{stamp(a.time)}</td>
          <td>
            <button aria-label={"Inspect " + a.title} className="icon">
              <ChevronRight size={17} />
            </button>
          </td>
        </tr>
      )),
    );
  }
  const counts = severity
    .filter(
      (s) => s !== "Informational" || active.some((a) => a.severity === s),
    )
    .map((s) => ({
      s,
      n: active.filter((a) => a.severity === s).length,
    }));
  let start = 0;
  const ring = counts
    .map(({ s, n }) => {
      const old = start;
      start += (100 * n) / (active.length || 1);
      return n
        ? color(s) +
            " " +
            old +
            "% " +
            (start - Math.min(0.7, (start - old) / 3)) +
            "%, transparent " +
            (start - Math.min(0.7, (start - old) / 3)) +
            "% " +
            start +
            "%"
        : "";
    })
    .filter(Boolean)
    .join(",");
  const titles = {
    "Live feed": "Live event stream",
    Detections: "Detection engine",
    "Threat hunting": "Threat hunting",
    Overview: "Security overview",
    Assets: "Asset inventory",
    Telemetry: "System telemetry",
    Events: "Security events",
    Alerts: "Alert queue",
    Incidents: "Incident management",
    Reports: "Reports",
    "Audit log": "Operator activity",
  };
  return (
    <div className="shell">
      {menu && <div className="shade" onClick={() => toggle(false)} />}
      <aside className={menu ? "shown" : ""}>
        <Mark />
        <nav>
          {nav.map(([s, I], i) => (
            <div key={s}>
              {[0, 7, 9].includes(i) && (
                <small>
                  {i === 0
                    ? "Workspace"
                    : i === 7
                      ? "Infrastructure"
                      : "Review"}
                </small>
              )}
              <button
                className={page === s ? "on" : ""}
                onClick={() => jump(s)}
              >
                <I size={18} />
                {s}
                {s === "Alerts" && active.length > 0 && (
                  <em>{active.length}</em>
                )}
              </button>
            </div>
          ))}
        </nav>
        <div className="site">
          <Layers size={17} />
          <div>
            <b>{demo ? "Marrakech HQ" : "Local workspace"}</b>
            <p>{demo ? "Simulation" : "Local collector"}</p>
          </div>
        </div>
        <footer>
          <div className="avatar">AD</div>
          <div>
            <b>{user}</b>
            <p>Administrator</p>
          </div>
          <button
            title="Sign out"
            className="icon"
            onClick={() =>
              run(async () => {
                await request("auth/logout", {});
                out();
              })
            }
          >
            <LogOut size={18} />
          </button>
        </footer>
      </aside>
      <main>
        <header>
          <button
            className="hamb icon"
            aria-label="Menu"
            onClick={() => toggle(true)}
          >
            <Menu />
          </button>
          <span className="crumb">
            <ScanLine size={18} /> Security operations{" "}
            <ChevronRight size={15} /> <b>{page}</b>
          </span>
          <div className="tools">
            <form
              className="global"
              onSubmit={(e) => {
                e.preventDefault();
                const term = new FormData(e.currentTarget).get("term");
                jump("Events");
                search(String(term || ""));
                e.currentTarget.reset();
              }}
            >
              <Search size={15} />
              <input
                name="term"
                placeholder="Search events…"
                aria-label="Search all events"
              />
            </form>
            <div className="switch">
              {["Demo", "Live"].map((s, i) => (
                <button
                  className={demo === (i === 0) ? "selected" : ""}
                  key={s}
                  onClick={() => {
                    if (demo === (i === 0)) return;
                    serial.current++;
                    store(null);
                    mode(i === 0);
                    select("");
                    jump("Overview");
                  }}
                >
                  {s}
                </button>
              ))}
            </div>
            <button
              className="icon"
              aria-label="Refresh"
              onClick={() => refresh()}
            >
              <RefreshCw size={17} />
            </button>
            <button
              className="icon bell"
              aria-label="New alerts"
              onClick={() => {
                jump("Alerts");
                setState("New");
              }}
            >
              <Bell size={18} />
              {active.some((a) => a.status === "New") && <i />}
            </button>
          </div>
        </header>
        <div className="content">
          <div className="title">
            <div>
              <h1>{titles[page]}</h1>
              <p className="sub">
                <i />
                {demo
                  ? "Demo data"
                  : d?.feed?.manager === "Local test"
                    ? "Simulation · Isolated database"
                    : "Live · " + (d?.feed?.state || "Local")}
                {last && "  ·  Updated " + last}
              </p>
            </div>
            {page === "Assets" ? (
              <button
                className="primary"
                onClick={() => show("Register asset")}
              >
                <Plus size={17} />
                Add asset
              </button>
            ) : (
              page === "Overview" && (
                <a className="button primary" href={download(demo, "pdf")}>
                  <Download size={16} />
                  Export PDF
                </a>
              )
            )}
          </div>
          {err && !modal && <p role="alert">{err}</p>}
          {!d ? (
            empty("Loading workspace…")
          ) : page === "Overview" ? (
            <>
              <div className="stats">
                {stat.map(([s, n, I, col, note, target]) => (
                  <button
                    key={s}
                    className="stat panel"
                    style={{
                      background:
                        "radial-gradient(ellipse at 0 0," +
                        col +
                        "12, transparent 85%),var(--card)",
                    }}
                    onClick={() => {
                      jump(target);
                      if (target === "Alerts") setState("Open");
                    }}
                  >
                    <div className="stathead">
                      <div style={{ background: col + "1b", color: col }}>
                        <I size={19} />
                      </div>
                      {s}
                      <ArrowUpRight size={15} />
                    </div>
                    <div className="statbody">
                      <strong>{n}</strong>
                      <span style={{ color: col }}>
                        {s === "Security events"
                          ? new Set(events.map((e) => e.source)).size +
                            " sources"
                          : note}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
              {!demo && !metrics.length && !events.length && (
                <div className="panel onboarding">
                  <div>
                    <h3>Connect your first machine</h3>
                    <p>
                      Add a live asset, generate its agent key and start the
                      local collector.
                    </p>
                  </div>
                  <button className="primary" onClick={() => jump("Assets")}>
                    Open assets <ArrowRight size={16} />
                  </button>
                </div>
              )}
              <div className="split">
                <Volume
                  events={events}
                  end={tick}
                  hours={hours}
                  range={range}
                />
                <section className="panel">
                  <div className="between">
                    <h2>Alert severity</h2>
                    <button
                      className="icon"
                      aria-label="Open alerts"
                      onClick={() => {
                        jump("Alerts");
                        setState("Open");
                      }}
                    >
                      <ArrowUpRight size={17} />
                    </button>
                  </div>
                  <div className="donutrow">
                    <div
                      className="ring"
                      style={{
                        background: active.length
                          ? "conic-gradient(" + ring + ")"
                          : "#1a2a40",
                      }}
                    >
                      <div>
                        <strong>{active.length}</strong>
                        <p>Open</p>
                      </div>
                    </div>
                    <div className="keys">
                      {counts.map(({ s, n }) => (
                        <button
                          key={s}
                          onClick={() => {
                            jump("Alerts");
                            setState("Open");
                            choose(s);
                          }}
                        >
                          <i style={{ background: color(s) }} />
                          {s}
                          <b>{n}</b>
                        </button>
                      ))}
                    </div>
                  </div>
                </section>
              </div>
              <div className="lower">
                <article className="panel">
                  <div className="between heading">
                    <h2>
                      Priority alerts <small>{active.length}</small>
                    </h2>
                    <button
                      className="link"
                      onClick={() => {
                        jump("Alerts");
                        setState("Open");
                      }}
                    >
                      View all <ArrowRight size={15} />
                    </button>
                  </div>
                  {eventTable(byPriority.slice(0, 6))}
                </article>
                <section className="panel ranking">
                  <div className="between">
                    <h2>Top assets</h2>
                    <Radar size={19} />
                  </div>
                  <p>Ranked by event volume</p>
                  {!ranked.length && empty("No events yet.")}
                  {ranked.map(({ host, n }, i) => (
                    <button key={host} onClick={() => drill(host)}>
                      <div className="between">
                        <span>{host}</span>
                        <b>{n}</b>
                      </div>
                      <div className="track">
                        <div
                          style={{
                            width: (n / ranked[0].n) * 100 + "%",
                            background: [
                              "#9285ff",
                              "#54dac8",
                              "#61adff",
                              "#c28eff",
                              "#ffaf77",
                              "#72d3f8",
                            ][i],
                          }}
                        />
                      </div>
                    </button>
                  ))}
                </section>
              </div>
              <p className="cap">
                Snapshot · Up to 1,000 recent events, 500 alerts and 500
                incidents · Refresh every {demo ? 15 : 3}s
              </p>
            </>
          ) : page === "Assets" ? (
            <article className="panel">
              <div className="heading between">
                {field("Search by name or IP", [
                  "Online",
                  "Offline",
                  "Unknown",
                ])}
                <a className="button" href={download(demo, "csv")}>
                  CSV <Download size={14} />
                </a>
              </div>
              {table(
                [
                  "Hostname",
                  "IP address",
                  "Type",
                  "Group",
                  "Status",
                  "Actions",
                ],
                assets
                  .filter(
                    (a) => match(a) && (level === "All" || a.status === level),
                  )
                  .map((a) => (
                    <tr key={a.id}>
                      <td>
                        <b>{a.name}</b>
                      </td>
                      <td className="mono">{a.ip}</td>
                      <td>{a.kind}</td>
                      <td>{a.zone}</td>
                      <td>
                        <Badge s={a.status} />
                      </td>
                      <td>
                        <div className="tools">
                          <button onClick={() => drill(a.name)}>
                            <Radio size={14} />
                            Events
                          </button>
                          {!demo && (
                            <>
                              <button
                                onClick={() => {
                                  if (
                                    !a.agent ||
                                    confirm("Replace existing key?")
                                  )
                                    act("agents/" + a.id + "/key");
                                }}
                              >
                                <KeyRound size={14} />
                                {a.agent ? "Rotate" : "Key"}
                              </button>
                              {a.agent && (
                                <button
                                  onClick={() =>
                                    confirm("Revoke this agent?") &&
                                    act("agents/" + a.id + "/key?revoke=true")
                                  }
                                >
                                  Revoke
                                </button>
                              )}
                            </>
                          )}
                          <button
                            aria-label={"Remove " + a.name}
                            onClick={() =>
                              confirm(
                                "Remove " + a.name + " and its metrics?",
                              ) && act("assets/" + a.id + q, {}, "DELETE")
                            }
                          >
                            <Trash2 size={15} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  )),
              )}
            </article>
          ) : page === "Telemetry" ? (
            readings.length ? (
              <>
                <div className="between">
                  <select
                    value={current}
                    onChange={(e) => select(e.target.value)}
                  >
                    {sources.map((s) => (
                      <option key={s}>{s}</option>
                    ))}
                  </select>
                  <p>Last sample · {stamp(readings.at(-1)!.time)}</p>
                </div>
                <div className="charts">
                  {(["cpu", "ram", "disk"] as const).map((key, i) => (
                    <section key={key} className="panel">
                      <h2>{key.toUpperCase()} usage</h2>
                      <strong>{readings.at(-1)![key]}%</strong>
                      <Graph
                        stroke={["#499fff", "#48dcc5", "#b293ff"][i]}
                        values={readings.map((p) => p[key])}
                      />
                    </section>
                  ))}
                </div>
              </>
            ) : (
              empty("No samples. Register an asset and connect its agent.")
            )
          ) : page === "Live feed" ? (
            <FeedView
              data={d}
              inspect={(r) => {
                pick(r);
                show("Event details");
              }}
            />
          ) : page === "Detections" ? (
            <DetectionPage
              data={d}
              inspect={(r) => {
                pick(r);
                show("Alert details");
              }}
              load={() =>
                assets.length ? show("Import signals") : jump("Assets")
              }
            />
          ) : page === "Threat hunting" ? (
            <Hunt
              events={events}
              end={tick}
              open={(host, start, high) => {
                drill(host);
                setWindowFilter({ start, high });
              }}
            />
          ) : page === "Events" || page === "Alerts" ? (
            <article className="panel">
              <div className="heading between">
                {field("Search detections", [
                  "Critical",
                  "High",
                  "Medium",
                  "Low",
                  "Informational",
                ])}
                {page === "Events" && (
                  <button
                    onClick={() =>
                      assets.length ? show("Import Wazuh") : jump("Assets")
                    }
                  >
                    {assets.length ? "Import Wazuh" : "Register asset first"}
                  </button>
                )}
              </div>
              <div className="facets tools">
                {windowFilter && (
                  <button onClick={() => setWindowFilter(null)}>
                    {stamp(new Date(windowFilter.start).toISOString())} · 1h{" "}
                    {windowFilter.high ? "· High & critical" : ""}
                    <X size={13} />
                  </button>
                )}
                {page === "Alerts" &&
                  facet(
                    "All states",
                    [
                      "Open",
                      "New",
                      "Acknowledged",
                      "Investigating",
                      "Resolved",
                    ],
                    state,
                    setState,
                  )}
                {facet(
                  "All assets",
                  assets.map((a) => a.name),
                  machine,
                  setMachine,
                )}
                {facet(
                  "All sources",
                  feed.map((a) => a.source),
                  origin,
                  setOrigin,
                )}
                <select
                  aria-label="Sort"
                  value={sort}
                  onChange={(e) => order(e.target.value)}
                >
                  {["Newest", "Oldest", "Severity"].map((x) => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
                <button className="link" onClick={() => jump(page)}>
                  Reset
                </button>
                <p>
                  {shown.length} / {feed.length} records
                </p>
              </div>
              {eventTable(shown, page === "Events")}
            </article>
          ) : page === "Incidents" ? (
            <article className="panel">
              <div className="heading">{field("Search incidents")}</div>
              {cases.length ? (
                table(
                  [
                    "Reference",
                    "Title",
                    "Priority",
                    "Status",
                    "Created",
                    "Update",
                  ],
                  cases.filter(match).map((r) => (
                    <tr key={r.id}>
                      <td>{r.number}</td>
                      <td>{r.title}</td>
                      <td>{r.priority}</td>
                      <td>
                        <Badge s={r.status} />
                      </td>
                      <td>{stamp(r.time)}</td>
                      <td>
                        <button
                          onClick={() => {
                            pick(r);
                            show("Update incident");
                          }}
                        >
                          Manage
                        </button>
                      </td>
                    </tr>
                  )),
                )
              ) : (
                <div className="empty">
                  Start an investigation from an alert.
                  <button
                    onClick={() => {
                      jump("Alerts");
                      setState("Open");
                    }}
                  >
                    Open alerts
                  </button>
                </div>
              )}
            </article>
          ) : page === "Reports" ? (
            <div className="charts">
              {["pdf", "csv"].map((type, i) => (
                <section className="panel" key={type}>
                  <FileText color="#58a5ff" />
                  <h2>{i ? "Asset register" : "Operations summary"}</h2>
                  <p>
                    {i
                      ? "Inventory and connection status"
                      : "Assets, alerts and incidents"}
                  </p>
                  <a className="button" href={download(demo, type)}>
                    <Download size={16} />
                    Download {type.toUpperCase()}
                  </a>
                </section>
              ))}
            </div>
          ) : (
            <article className="panel">
              {table(
                ["Time", "Action"],
                d.audit.map((a) => (
                  <tr key={a.id}>
                    <td>{stamp(a.time)}</td>
                    <td>{a.title}</td>
                  </tr>
                )),
              )}
            </article>
          )}
        </div>
      </main>
      {notice && (
        <div className="toast">
          <Check size={16} />
          {notice}
        </div>
      )}
      {modal && (
        <div
          className={"overlay " + (modal.endsWith("details") ? "drawer" : "")}
          onClick={close}
        >
          <section
            role="dialog"
            aria-label={modal}
            className="panel dialog"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="between">
              <h2>{modal}</h2>
              <button className="icon" aria-label="Close" onClick={close}>
                <X size={18} />
              </button>
            </div>
            {(modal === "Import Wazuh" || modal === "Import signals") && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  const fd = new FormData(e.currentTarget);
                  run(async () => {
                    const f = fd.get("file") as File;
                    if (f.size > 2000000)
                      throw Error("Maximum file size is 2 MB.");
                    const raw = (await f.text()).trim();
                    let list;
                    try {
                      const value = JSON.parse(raw);
                      list = Array.isArray(value) ? value : [value];
                    } catch {
                      list = raw
                        .split(/\r?\n/)
                        .filter(Boolean)
                        .map((s) => JSON.parse(s));
                    }
                    const signals = modal === "Import signals";
                    const records = signals
                      ? list
                      : list.map((r) => ({
                          ...(["4624", "4625"].includes(
                            String(r.data?.win?.system?.eventID),
                          )
                            ? {
                                windows_id: String(r.data.win.system.eventID),
                                user: r.data.win.eventdata?.targetUserName,
                                src: r.data.win.eventdata?.ipAddress,
                              }
                            : {}),
                          timestamp: r.timestamp,
                          rule: {
                            id: String(r.rule?.id),
                            level: r.rule?.level,
                            description: r.rule?.description,
                          },
                        }));
                    const res = await request(
                      (signals ? "detections/import" : "wazuh/import") + q,
                      {
                        asset: fd.get("asset"),
                        records,
                      },
                    );
                    close();
                    notify(
                      signals || res.hits
                        ? res.count +
                            " imported · " +
                            res.hits +
                            " new findings"
                        : res.count === 1
                          ? "1 event imported"
                          : res.count + " events imported",
                    );
                    await refresh();
                  });
                }}
              >
                <p>
                  {modal === "Import signals"
                    ? "Select a JSON or JSONL file containing up to 250 normalized events for one asset. Try docs/signals-example.json in Demo. Repeated records are skipped."
                    : "Up to 250 Wazuh alerts per asset. Imports rule ID, level, description and time. For Windows 4624/4625, account and IP are also used when available. Review private fields before upload."}
                </p>
                <label>
                  Workspace: {demo ? "Demo" : "Live"} · Asset
                  <select name="asset" required>
                    {assets.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  {modal === "Import signals"
                    ? "Normalized events"
                    : "Wazuh alerts"}
                  <input
                    type="file"
                    name="file"
                    required
                    accept=".json,.jsonl,.ndjson"
                  />
                </label>
                <button className="primary" disabled={busy || !assets.length}>
                  Import events
                </button>
              </form>
            )}
            {modal === "Register asset" && (
              <form onSubmit={(e) => act("assets" + q, form(e))}>
                <label>
                  Hostname
                  <input
                    name="name"
                    required
                    maxLength={63}
                    placeholder="MAC01"
                  />
                </label>
                <label>
                  IP address
                  <input name="ip" required placeholder="127.0.0.1" />
                </label>
                <label>
                  Type
                  <select name="kind">
                    {[
                      "Workstation",
                      "Linux Server",
                      "Windows Server",
                      "Router",
                      "Switch",
                      "Firewall",
                      "Virtual Machine",
                      "Other",
                    ].map((k) => (
                      <option key={k}>{k}</option>
                    ))}
                  </select>
                </label>
                <label>
                  Group
                  <input name="zone" defaultValue="Lab" maxLength={36} />
                </label>
                <button className="primary" disabled={busy}>
                  Save asset
                </button>
              </form>
            )}
            {key && (
              <>
                <p>
                  Copy this key now. Run the command below in the project
                  directory, then paste the key at the hidden prompt.
                </p>
                <code>bash Agent.command</code>
                <input
                  aria-label="Agent key"
                  value={key}
                  readOnly
                  onFocus={(e) => e.target.select()}
                />
                <button
                  onClick={() =>
                    run(async () => {
                      await navigator.clipboard.writeText(key);
                      notify("Key copied");
                    })
                  }
                >
                  Copy key
                </button>
              </>
            )}
            {row && (
              <>
                {modal.endsWith("details") ? (
                  <Context
                    key={row.id}
                    row={row}
                    events={events}
                    asset={assets.find((a) => a.name === row.host)}
                    onHost={() => drill(row.host)}
                    inspect={(r) => {
                      pick(r);
                      show("Event details");
                      document.querySelector(".dialog")?.scrollTo(0, 0);
                    }}
                  />
                ) : (
                  <>
                    <h3>{row.title}</h3>
                    <p>{stamp(row.time)}</p>
                    <p>{row.detail}</p>
                  </>
                )}
                {modal === "Alert details" && (
                  <div className="tools">
                    {row.status === "New" && (
                      <button
                        onClick={() => act("alerts/" + row.id + "/ack" + q)}
                      >
                        Acknowledge
                      </button>
                    )}
                    {row.incident ? (
                      <button
                        className="primary"
                        onClick={() => {
                          jump("Incidents");
                          const linked = cases.find(
                            (c) => c.id === row.incident,
                          );
                          if (linked) {
                            pick(linked);
                            show("Update incident");
                          }
                        }}
                      >
                        View linked incident
                      </button>
                    ) : (
                      row.status !== "Resolved" && (
                        <>
                          <button
                            onClick={() =>
                              act("alerts/" + row.id + "/resolve" + q)
                            }
                          >
                            Resolve
                          </button>
                          <button
                            className="primary"
                            onClick={() =>
                              act("alerts/" + row.id + "/incident" + q)
                            }
                          >
                            Create incident
                          </button>
                        </>
                      )
                    )}
                  </div>
                )}
                {modal === "Update incident" && (
                  <form
                    onSubmit={(e) => {
                      const v = form(e);
                      act("incidents/" + row.id + q + "&status=" + v.status, {
                        text: v.text,
                      });
                    }}
                  >
                    <label>
                      Status
                      <select name="status" defaultValue={row.status}>
                        {[
                          "Open",
                          "Investigating",
                          "Contained",
                          "Resolved",
                          "Closed",
                        ].map((s) => (
                          <option key={s}>{s}</option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Investigation notes
                      <textarea
                        name="text"
                        maxLength={1500}
                        defaultValue={row.notes || ""}
                      />
                    </label>
                    <button className="primary" disabled={busy}>
                      Save incident
                    </button>
                  </form>
                )}
              </>
            )}
            {err && <p role="alert">{err}</p>}
          </section>
        </div>
      )}
    </div>
  );
}
