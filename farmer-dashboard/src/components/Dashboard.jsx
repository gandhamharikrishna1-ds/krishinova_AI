import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity, AlertTriangle, ArrowDownToLine, ArrowRight, Bell, Camera,
  Check, ChevronDown, ChevronRight, Clock3, Cloud, CloudOff,
  Eye, Filter, LayoutDashboard, Leaf, LogOut, Menu, MoreHorizontal,
  Radio, RefreshCw, Search, Shield, ShieldAlert, ShieldCheck,
  SlidersHorizontal, Sprout, Sun, VideoOff, Volume2, X,
} from "lucide-react";
import {
  CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ResponsiveContainer,
  Tooltip, XAxis, YAxis,
} from "recharts";
import { useAuth } from "../context/AuthContext.jsx";
import { signOut } from "../services/authService.js";
import {
  consumeMjpegStream,
  getCameraHealth,
  getFarmerDashboard,
  loadBackendStatus,
  openCameraMjpegStream,
  createFarmZone,
  provisionCameraSource,
  updateFarmerSettings,
} from "../services/dashboardService.js";

const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "camera", label: "Live Camera", icon: Camera },
  { id: "alerts", label: "Threat Alerts", icon: ShieldAlert },
  { id: "history", label: "Threat History", icon: Clock3 },
  { id: "status", label: "System Status", icon: Activity },
];
const SEVERITY_CLASS = { Critical: "critical", High: "high", Moderate: "moderate", Low: "low" };
const CHART_COLORS = ["#33966e", "#8bc4a7", "#e7b554", "#db7274"];

function shortDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function getSeverity(event) {
  if (event.severity) return event.severity;
  const confidence = Number(event.confidence ?? 0);
  return confidence >= 0.93 ? "Critical" : confidence >= 0.82 ? "High" : confidence >= 0.65 ? "Moderate" : "Low";
}

function classify(event) {
  const value = `${event.threat_class ?? ""} ${event.source ?? ""}`.toLowerCase();
  if (/bird|wild|boar|nilgai|porcupine|rodent|buffalo|elephant|monkey/.test(value)) return "wildlife";
  if (/cow|cattle|livestock/.test(value)) return "livestock";
  return "people";
}

function buildTrend(events) {
  if (!events.length) return [];
  const days = new Map();
  events.forEach((event) => {
    const date = new Date(event.detected_at);
    if (Number.isNaN(date.getTime())) return;
    const key = date.toISOString().slice(0, 10);
    const row = days.get(key) ?? {
      day: date.toLocaleDateString([], { weekday: "short", day: "numeric" }),
      timestamp: date.getTime(),
      wildlife: 0,
      livestock: 0,
      people: 0,
    };
    row[classify(event)] += 1;
    days.set(key, row);
  });
  return [...days.values()]
    .sort((left, right) => left.timestamp - right.timestamp)
    .slice(-7)
    .map(({ timestamp, ...row }) => row);
}

function buildClassSummary(events) {
  if (!events.length) return [];
  const summary = new Map();
  events.forEach((event) => summary.set(event.threat_class || "Other", (summary.get(event.threat_class || "Other") ?? 0) + 1));
  return [...summary.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4)
    .map(([name, value], index) => ({ name, value, color: CHART_COLORS[index % CHART_COLORS.length] }));
}

function buildSeveritySummary(events) {
  const colors = { Critical: "#db7274", High: "#e7b554", Moderate: "#8bc4a7", Low: "#33966e" };
  const values = events.reduce((summary, event) => {
    const severity = getSeverity(event);
    summary[severity] = (summary[severity] ?? 0) + 1;
    return summary;
  }, {});
  return ["Critical", "High", "Moderate", "Low"]
    .filter((name) => values[name])
    .map((name) => ({ name, value: values[name], color: colors[name] }));
}

function downloadCsv(events) {
  const headers = ["Threat", "Detected at", "Confidence", "Severity", "Zone"];
  const rows = events.map((event) => [
    event.threat_class || "",
    event.detected_at || "",
    `${Math.round(Number(event.confidence ?? 0) * 100)}%`,
    getSeverity(event),
    event.zone_name || event.zone || "",
  ]);
  const csv = [headers, ...rows].map((row) => row.map((field) => `"${String(field).replaceAll('"', '""')}"`).join(",")).join("\r\n");
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "krishinova-threat-events.csv";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

function EventIcon({ event }) {
  const category = classify(event);
  const Icon = category === "wildlife" ? AlertTriangle : category === "livestock" ? Sprout : Eye;
  return <span className={`event-icon ${category}`}><Icon size={15} /></span>;
}

function Sidebar({ active, onNavigate, profile, farm, cameras, onSettings, onLogout, open, onClose }) {
  return (
    <>
      {open && <button className="mobile-scrim" aria-label="Close navigation" onClick={onClose} />}
      <aside className={`sidebar ${open ? "sidebar-open" : ""}`}>
        <a className="brand-lockup sidebar-brand" href="#" onClick={(event) => { event.preventDefault(); onNavigate("overview"); }}>
          <span className="brand-mark"><Leaf size={17} /></span>
          <span><strong>KrishiNova AI</strong><small>Smart Crop Protection</small></span>
        </a>
        <div className="sidebar-farm">
          <span className="farm-avatar"><Sprout size={16} /></span>
          <span><strong>{farm?.name || "Your farm"}</strong><small>Farmer workspace</small></span>
          <ChevronDown size={14} />
        </div>
        <span className="sidebar-label">WORKSPACE</span>
        <nav className="sidebar-nav" aria-label="Dashboard navigation">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button key={id} className={`nav-link ${active === id ? "active" : ""}`} onClick={() => { onNavigate(id); onClose(); }}>
              <Icon size={16} /><span>{label}</span>
            </button>
          ))}
        </nav>
        <button className="add-zone" onClick={() => onNavigate("settings")}><span>＋</span> Farm settings</button>
        <div className="sidebar-bottom">
          <div className="camera-mini">
            <span className="camera-mini-label"><span className={`tiny-dot ${cameras.length ? "" : "muted"}`} /> CAMERA SETUP</span>
            <strong>{cameras.length ? `${cameras.length} source registered` : "No camera registered"}</strong>
            <small>{cameras.length ? "Ingestion not confirmed" : "Set up in Farm settings"}</small>
          </div>
          <div className="sidebar-profile">
            <span className="profile-avatar">{(profile?.full_name || "F").slice(0, 1).toUpperCase()}</span>
            <span className="profile-name"><strong>{profile?.full_name || "Farmer"}</strong><small>{farm?.name || "Farm profile"}</small></span>
            <button className="icon-button profile-menu" aria-label="Open profile settings" onClick={onSettings}><MoreHorizontal size={17} /></button>
          </div>
          <button className="logout-link" onClick={onLogout}><LogOut size={15} /> Sign out</button>
        </div>
      </aside>
    </>
  );
}

function Topbar({ profile, farm, onMenu, onSettings, onAlerts, onSearch, hasEvents }) {
  const now = new Date();
  const [searchText, setSearchText] = useState("");

  function submitSearch(event) {
    event.preventDefault();
    onSearch(searchText.trim());
  }

  return (
    <header className="topbar">
      <button className="icon-button mobile-menu" aria-label="Open navigation" onClick={onMenu}><Menu size={19} /></button>
      <div className="breadcrumb"><span>Farm overview</span><ChevronRight size={13} /><strong>{farm?.name || "Dashboard"}</strong></div>
      <form className="topbar-search" onSubmit={submitSearch}><Search size={14} /><input aria-label="Search alerts, animal species, or zones" value={searchText} onChange={(event) => setSearchText(event.target.value)} placeholder="Search alerts, animal species, or zones…" /><kbd>Enter</kbd></form>
      <div className="topbar-right">
        <span className="weather-chip"><Sun size={14} /><strong>24°C</strong><span>Sunny</span></span>
        <span className="topbar-date">{now.toLocaleDateString([], { weekday: "long", month: "short", day: "numeric" })}</span>
        <button className="topbar-alert" aria-label="Threat alerts" onClick={onAlerts}><Bell size={16} />{hasEvents && <i />}</button>
        <button className="user-chip" onClick={onSettings}>
          <span className="profile-avatar small">{(profile?.full_name || "F").slice(0, 1).toUpperCase()}</span>
          <span><strong>{profile?.full_name || "Farmer"}</strong><small>Farm administrator</small></span>
          <ChevronDown size={14} />
        </button>
      </div>
    </header>
  );
}

function PanelTitle({ title, subtitle, action }) {
  return <div className="panel-title"><div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div>{action}</div>;
}

function ThreatOverview({ events }) {
  const [view, setView] = useState("type");
  const summary = view === "type" ? buildClassSummary(events) : buildSeveritySummary(events);
  const total = summary.reduce((sum, item) => sum + item.value, 0);
  const todayCount = events.filter((event) => {
    const detectedAt = new Date(event.detected_at);
    const today = new Date();
    return !Number.isNaN(detectedAt.getTime()) &&
      detectedAt.getFullYear() === today.getFullYear() &&
      detectedAt.getMonth() === today.getMonth() &&
      detectedAt.getDate() === today.getDate();
  }).length;
  return (
    <section className="panel overview-panel">
      <PanelTitle title="Threat overview" subtitle={view === "type" ? "Detected activity by type" : "Detected activity by severity"} action={<div className="segmented-filter"><button className={view === "type" ? "selected" : ""} onClick={() => setView("type")}>By threat type</button><button className={view === "risk" ? "selected" : ""} onClick={() => setView("risk")}>By risk level</button></div>} />
      <div className="overview-content">
        <div className="donut-wrap">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie data={summary} dataKey="value" nameKey="name" innerRadius="68%" outerRadius="92%" paddingAngle={3} stroke="none">
                {summary.map((entry) => <Cell key={entry.name} fill={entry.color} />)}
              </Pie>
              <Tooltip formatter={(value, name) => [value, name]} />
            </PieChart>
          </ResponsiveContainer>
          <div className="donut-center"><strong>{total}</strong><small>REAL EVENTS</small></div>
        </div>
        <div className="legend-list">
          {summary.length ? summary.map((item) => <div className="legend-row" key={item.name}><span className="legend-dot" style={{ background: item.color }} /><span>{item.name}</span><strong>{item.value}</strong><small>{total ? Math.round((item.value / total) * 100) : 0}%</small></div>) : <span className="foot-muted">No real detections yet.</span>}
        </div>
      </div>
      <div className="panel-foot"><span><ShieldCheck size={13} /> {todayCount} real detections today</span><span className="foot-muted">{events.length} event{events.length === 1 ? "" : "s"}</span></div>
    </section>
  );
}

function CameraPanel({ cameras, accessToken, onSettings, lastEvent }) {
  const activeCameras = useMemo(
    () => cameras.filter((camera) => camera.is_active && camera.source_type === "opencv"),
    [cameras],
  );
  const [selectedCameraId, setSelectedCameraId] = useState(
    () => activeCameras[0]?.id || "",
  );
  const [connectionStatus, setConnectionStatus] = useState("unconfigured");
  const [streamError, setStreamError] = useState("");
  const [reconnectKey, setReconnectKey] = useState(0);
  const imageRef = useRef(null);
  const apiConfigured = Boolean(import.meta.env.VITE_CAMERA_API_URL?.trim());
  const selectedCamera = activeCameras.find((camera) => camera.id === selectedCameraId);

  useEffect(() => {
    if (!activeCameras.some((camera) => camera.id === selectedCameraId)) {
      setSelectedCameraId(activeCameras[0]?.id || "");
    }
  }, [activeCameras, selectedCameraId]);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    let retryTimer;
    setStreamError("");

    if (!apiConfigured) {
      setConnectionStatus("unconfigured");
      setStreamError("Set VITE_CAMERA_API_URL to the detector laptop's camera server.");
      return () => controller.abort();
    }
    if (!selectedCameraId) {
      setConnectionStatus("offline");
      setStreamError("Register an active OpenCV camera in Farm settings.");
      return () => controller.abort();
    }

    setConnectionStatus("connecting");
    const connect = async () => {
      let retryDelay = 1000;
      while (active && !controller.signal.aborted) {
        const attemptController = new AbortController();
        const abortAttempt = () => attemptController.abort();
        controller.signal.addEventListener("abort", abortAttempt, { once: true });
        let receivedFrame = false;
        let attemptTimedOut = false;
        let authorizationError = null;
        let firstFrameTimeout;
        let frameWatchdog;
        let authorizationCheck;
        try {
          await getCameraHealth(accessToken, selectedCameraId, attemptController.signal);
          const response = await openCameraMjpegStream(
            accessToken,
            selectedCameraId,
            attemptController.signal,
          );
          firstFrameTimeout = window.setTimeout(() => {
            if (active && !receivedFrame) {
              attemptTimedOut = true;
              attemptController.abort();
            }
          }, 15000);
          let lastFrameAt = Date.now();
          frameWatchdog = window.setInterval(() => {
            if (receivedFrame && Date.now() - lastFrameAt > 15000) {
              attemptTimedOut = true;
              attemptController.abort();
            }
          }, 5000);
          authorizationCheck = window.setInterval(async () => {
            if (attemptController.signal.aborted) return;
            try {
              await getCameraHealth(
                accessToken,
                selectedCameraId,
                attemptController.signal,
              );
            } catch (error) {
              if (!active) return;
              authorizationError = error;
              attemptController.abort();
            }
          }, 60000);
          await consumeMjpegStream(response, imageRef.current, attemptController.signal, () => {
            receivedFrame = true;
            lastFrameAt = Date.now();
            window.clearTimeout(firstFrameTimeout);
            if (active) {
              setConnectionStatus("live");
              setStreamError("");
            }
          });
          if (!controller.signal.aborted) {
            throw new Error("The camera stream ended unexpectedly.");
          }
        } catch (error) {
          if (!active || controller.signal.aborted) break;
          const failure = authorizationError || error;
          if (failure.status === 401 || failure.status === 403) {
            setConnectionStatus("error");
            setStreamError(failure.message || "Camera authorization expired.");
            break;
          }
          const detail = attemptTimedOut
            ? receivedFrame
              ? "The camera stream stopped providing frames."
              : "The camera has not provided a frame yet."
            : failure.message || "Could not connect to the camera stream.";
          setConnectionStatus("connecting");
          setStreamError(`${detail} Reconnecting shortly.`);
        } finally {
          window.clearTimeout(firstFrameTimeout);
          window.clearInterval(frameWatchdog);
          window.clearInterval(authorizationCheck);
          controller.signal.removeEventListener("abort", abortAttempt);
        }

        if (!active || controller.signal.aborted) break;
        await new Promise((resolve) => {
          const onAbort = () => {
            window.clearTimeout(retryTimer);
            retryTimer = null;
            resolve();
          };
          retryTimer = window.setTimeout(() => {
            controller.signal.removeEventListener("abort", onAbort);
            retryTimer = null;
            resolve();
          }, retryDelay);
          controller.signal.addEventListener("abort", onAbort, { once: true });
        });
        retryDelay = Math.min(retryDelay * 2, 15000);
        if (receivedFrame) retryDelay = 1000;
        if (active && !controller.signal.aborted) {
          setConnectionStatus("connecting");
        }
      }
    };
    connect();

    return () => {
      active = false;
      window.clearTimeout(retryTimer);
      controller.abort();
      const image = imageRef.current;
      if (image?.src.startsWith("blob:")) {
        URL.revokeObjectURL(image.src);
        image.removeAttribute("src");
      }
    };
  }, [accessToken, apiConfigured, reconnectKey, selectedCameraId]);

  function reconnectStream() {
    setReconnectKey((key) => key + 1);
  }

  const statusLabel = {
    unconfigured: "Not configured",
    offline: "Offline",
    connecting: "Connecting",
    live: "Live",
    error: "Connection error",
  }[connectionStatus];

  return (
    <section className="panel camera-panel">
      <div className="camera-frame">
        <img
          ref={imageRef}
          className={`camera-image ${connectionStatus === "live" ? "visible" : ""}`}
          alt={selectedCamera ? `Live view from ${selectedCamera.name}` : "Live farm camera"}
        />
        {connectionStatus !== "live" && (
          <div className="camera-placeholder">
            <div className="camera-sky" /><div className="camera-hills" /><div className="camera-field" />
            <div className="camera-grid" />
            <div className="camera-empty">
              <span><VideoOff size={20} /></span>
              <strong>{statusLabel}</strong>
              <small>{streamError}</small>
            </div>
          </div>
        )}
        <span className={`stream-pill ${connectionStatus === "live" ? "live" : ""}`}>
          <span className="live-dot" /> {connectionStatus === "live" ? "LIVE" : statusLabel.toUpperCase()}
        </span>
        <div className="camera-controls">
          <button
            title="Reconnect stream"
            aria-label="Reconnect stream"
            disabled={!apiConfigured || !selectedCameraId}
            onClick={reconnectStream}
          ><RefreshCw size={13} /></button>
        </div>
      </div>
      {connectionStatus === "error" && <p className="playback-error" role="alert">{streamError}</p>}
      <div className="camera-caption">
        <div>
          <strong>{selectedCamera?.name || "Farm perimeter camera"}</strong>
          <small><span className={`tiny-dot ${connectionStatus === "live" ? "" : "muted"}`} /> {streamError || statusLabel}</small>
        </div>
        {activeCameras.length > 1 && (
          <label className="camera-source-select">
            <span>CAMERA</span>
            <select
              aria-label="Select camera source"
              value={selectedCameraId}
              onChange={(event) => setSelectedCameraId(event.target.value)}
            >
              {activeCameras.map((camera) => (
                <option key={camera.id} value={camera.id}>{camera.name}</option>
              ))}
            </select>
          </label>
        )}
        {onSettings && <button className="text-button" onClick={onSettings}>Farm settings <ArrowRight size={13} /></button>}
      </div>
      <div className="camera-stats">
        <div><small>CONNECTION</small><strong>{statusLabel}</strong></div>
        <div><small>LAST DETECTED</small><strong>{lastEvent ? shortDate(lastEvent.detected_at) : "No event data"}</strong></div>
        <div><small>CAMERA SOURCE</small><strong>{selectedCamera?.source_type || "Not configured"}</strong></div>
      </div>
    </section>
  );
}

function ZoneStrip({ zones }) {
  const shown = zones.slice(0, 4);
  if (!shown.length) return <div className="zone-empty">No monitoring zones configured. Add zones in Farm settings.</div>;
  return <div className="zone-strip">{shown.map((zone, index) => {
    return <div key={zone.id || zone.name} className="zone-card"><small>{zone.name || `Zone ${index + 1}`}</small><strong>{zone.location || "Monitoring zone"}</strong></div>;
  })}</div>;
}

function PerimeterPanel({ events, zones, onFilter }) {
  const [selectedZone, setSelectedZone] = useState("all");
  const zoneList = zones;
  const filteredEvents = selectedZone === "all" ? events : events.filter((event) => {
    const zone = zones.find((item) => item.id === selectedZone);
    return (event.zone_id === selectedZone) ||
      (zone && (event.zone_name === zone.name || event.zone === zone.name));
  });
  const trend = buildTrend(filteredEvents);
  return (
    <section className="panel perimeter-panel">
      <PanelTitle
        title="Perimeter threat monitoring"
        subtitle="Activity across monitored zones"
        action={<div className="chart-filters"><button onClick={onFilter}><SlidersHorizontal size={12} /> Threat frequency <ChevronDown size={12} /></button><label className="zone-filter"><select aria-label="Filter perimeter chart by zone" value={selectedZone} onChange={(event) => setSelectedZone(event.target.value)}><option value="all">All zones ({zoneList.length || 0})</option>{zoneList.map((zone) => <option key={zone.id} value={zone.id}>{zone.name}</option>)}</select><ChevronDown size={11} /></label></div>}
      />
      <ZoneStrip zones={zones} />
      {trend.length ? <div className="line-chart">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={trend} margin={{ top: 10, right: 4, left: -18, bottom: 0 }}>
            <CartesianGrid stroke="#edf1ee" vertical={false} />
            <XAxis dataKey="day" tickLine={false} axisLine={false} tick={{ fill: "#929c96", fontSize: 9 }} />
            <YAxis tickLine={false} axisLine={false} tick={{ fill: "#929c96", fontSize: 9 }} />
            <Tooltip />
            <Line type="monotone" dataKey="wildlife" name="Wildlife" stroke="#dc6971" strokeWidth={2} dot={false} />
            <Line type="monotone" dataKey="livestock" name="Livestock" stroke="#e2ad4f" strokeWidth={2} dot={false} />
            <Line type="monotone" dataKey="people" name="Other" stroke="#5598cf" strokeWidth={2} dot={false} />
          </LineChart>
        </ResponsiveContainer>
      </div> : <div className="trend-empty">No real threat events are available for this chart yet.</div>}
      <div className="chart-legend"><span><i className="legend-red" /> Wildlife</span><span><i className="legend-amber" /> Livestock</span><span><i className="legend-blue" /> Other</span><span className="chart-range">Past 7 days</span></div>
    </section>
  );
}

function AlertRow({ event, onSnapshot, compact = false }) {
  const severity = getSeverity(event);
  const confidence = Math.round(Number(event.confidence ?? 0) * 100);
  return (
    <div className={`alert-row ${compact ? "alert-row-compact" : ""}`}>
      {event.snapshot_url ? <button className="alert-photo has-photo" onClick={() => onSnapshot(event)} aria-label="View threat snapshot"><img src={event.snapshot_url} alt={`${event.threat_class} camera snapshot`} /></button> : <EventIcon event={event} />}
      <div className="alert-main"><strong>{event.threat_class || "Unclassified activity"}</strong><small>{event.zone_name || event.zone || "Farm perimeter"} <span>·</span> {shortDate(event.detected_at)}</small></div>
      <div className="alert-score"><span className={`severity severity-${(SEVERITY_CLASS[severity] || "low")}`}>{severity}</span><div className="confidence-line"><i style={{ width: `${confidence}%` }} /><span>{confidence}% Conf.</span></div></div>
      {!compact && <button className="icon-button snapshot-button" aria-label="View snapshot" onClick={() => onSnapshot(event)}><Eye size={14} /></button>}
    </div>
  );
}

function RecentAlerts({ events, onViewAll, onSnapshot }) {
  return (
    <section className="panel recent-panel">
      <PanelTitle title="Recent threat alerts" subtitle={events.length ? "Latest events from your farm" : "Real farm events only"} action={<button className="text-button" onClick={onViewAll}>View all <ArrowRight size={12} /></button>} />
      {events.length ? <div className="alert-list">{events.slice(0, 4).map((event) => <AlertRow key={event.id || event.detected_at} event={event} onSnapshot={onSnapshot} compact />)}</div> : <EmptyState title="No real threat events yet" detail="Events appear here after a registered camera sends detections through the trusted ingestion function." />}
      <div className="deterrent-banner"><span className="deterrent-icon"><Volume2 size={15} /></span><span><small>SOUND DETERRENT</small><strong>Trigger deterrent manually</strong></span><button aria-label="Trigger sound deterrent" title="Backend control is not configured" disabled><ArrowRight size={15} /></button></div>
    </section>
  );
}

function SystemStrip({ connected, events }) {
  return (
    <section className="panel system-panel">
      <PanelTitle title="Supabase event stream & model engine" subtitle="Farm data is scoped by authenticated ownership and database policies" action={<span className={`connection-pill ${connected ? "connected" : "disconnected"}`}><span /> {connected ? "Supabase connected" : "Supabase not configured"}</span>} />
      <div className="system-cards">
        <div><small><span className="sys-icon green"><ShieldCheck size={13} /></span> MODEL ARCHITECTURE</small><strong>YOLOv8 COCO + YOLO-World</strong><em>API status unavailable</em></div>
        <div><small><span className="sys-icon blue"><Camera size={13} /></span> CAPTURE PIPELINE</small><strong>OpenCV Video Capture</strong><em>Stream status unavailable</em></div>
        <div><small><span className="sys-icon amber"><Cloud size={13} /></span> SUPABASE STORAGE</small><strong>Bucket: threat_images</strong><em>Private signed snapshots</em></div>
        <div><small><span className="sys-icon green"><Radio size={13} /></span> AUDIO ALERTS</small><strong>Local detector sounds</strong><em>Device status unavailable</em></div>
      </div>
      <div className="event-table-wrap">
        <table className="event-table">
          <thead><tr><th>EVENT ID</th><th>CLASS DETECTED</th><th>CONFIDENCE</th><th>SECTOR / ZONE</th><th>SOUND DETERRENT</th><th>TIME</th><th>ACTION</th></tr></thead>
          <tbody>{events.length ? events.slice(0, 3).map((event) => <tr key={event.id || event.detected_at}>
            <td className="mono">{event.id ? String(event.id).slice(0, 8) : "—"}</td>
            <td><span className="table-class-dot" />{event.threat_class || "Activity"}</td>
            <td><span className="confidence-tag">{Math.round(Number(event.confidence ?? 0) * 100)}%</span></td>
            <td>{event.zone_name || event.zone || "Farm perimeter"}</td><td>Playback unavailable</td><td>{shortDate(event.detected_at)}</td>
            <td><button className="text-button" onClick={() => event.snapshot_url && window.open(event.snapshot_url, "_blank", "noopener,noreferrer")}>View snapshot</button></td>
          </tr>) : <tr><td className="event-empty-row" colSpan="7">No real events have been recorded for this farm yet.</td></tr>}</tbody>
        </table>
      </div>
    </section>
  );
}

function OverviewPage({ data, onNavigate, onSnapshot, onExport, backendStatus, accessToken }) {
  return (
    <>
      <div className="page-heading"><div><span className="eyebrow">FARM MONITORING</span><h1>Good day, {data.profile?.full_name?.split(" ")[0] || "Farmer"} <span>👋</span></h1><p>Here's what's happening around {data.farm?.name || "your farm"}.</p></div><div className="heading-actions"><span className={`connection-pill ${backendStatus ? "connected" : "disconnected"}`}><span /> {backendStatus ? "Supabase session active" : "System status unavailable"}</span><button className="button button-outline" onClick={onExport}><ArrowDownToLine size={14} /> Export CSV</button></div></div>
      {(!data.cameras.length || !data.events.length) && <div className="notice notice-warn farm-setup-status"><Shield size={16} /><span><strong>Farm setup status</strong><small>{data.cameras.length ? `${data.cameras.length} camera source${data.cameras.length === 1 ? "" : "s"} registered; registration does not confirm the detector is connected. ` : "No camera source is registered yet. "} {data.events.length ? `${data.events.length} real event${data.events.length === 1 ? "" : "s"} available.` : "No real threat events have been recorded yet."} Configure the detector with its camera token and the trusted ingestion URL to send farm-assigned events.</small></span><button className="text-button" onClick={() => onNavigate("settings")}>Open farm setup <ArrowRight size={13} /></button></div>}
      <div className="overview-grid">
        <ThreatOverview events={data.events} />
        <CameraPanel cameras={data.cameras} accessToken={accessToken} onSettings={() => onNavigate("settings")} lastEvent={data.events[0]} />
      </div>
      <div className="middle-grid">
        <PerimeterPanel events={data.events} zones={data.zones} onFilter={() => onNavigate("alerts")} />
        <RecentAlerts events={data.events} onViewAll={() => onNavigate("alerts")} onSnapshot={onSnapshot} />
      </div>
      <SystemStrip connected={backendStatus} events={data.events} />
    </>
  );
}

function AlertsPage({ events, onSnapshot, onExport, searchTerm }) {
  const [query, setQuery] = useState(searchTerm);
  const [severityFilter, setSeverityFilter] = useState("all");
  const [typeFilter, setTypeFilter] = useState("all");
  useEffect(() => setQuery(searchTerm), [searchTerm]);
  const filtered = useMemo(() => events.filter((event) => {
    const matchesText = `${event.threat_class} ${event.zone_name || event.zone || ""}`.toLowerCase().includes(query.toLowerCase());
    const matchesSeverity = severityFilter === "all" || getSeverity(event).toLowerCase() === severityFilter;
    const matchesType = typeFilter === "all" || classify(event) === typeFilter;
    return matchesText && matchesSeverity && matchesType;
  }), [events, query, severityFilter, typeFilter]);
  return (
    <section className="panel full-page-panel">
      <PanelTitle title="Threat alerts" subtitle="Review and filter real detections recorded for your farm" action={<button className="button button-outline" onClick={onExport}><ArrowDownToLine size={14} /> Export CSV</button>} />
      <div className="filter-toolbar">
        <label className="filter-search"><Search size={15} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search threat or zone" /></label>
        <label className="select-filter"><Filter size={14} /><select value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}><option value="all">All severity</option><option value="critical">Critical</option><option value="high">High</option><option value="moderate">Moderate</option><option value="low">Low</option></select></label>
        <label className="select-filter"><select value={typeFilter} onChange={(event) => setTypeFilter(event.target.value)}><option value="all">All types</option><option value="wildlife">Wildlife</option><option value="livestock">Livestock</option><option value="people">Other</option></select></label>
      </div>
      <div className="alert-list alert-list-page">{filtered.length ? filtered.map((event) => <AlertRow key={event.id || event.detected_at} event={event} onSnapshot={onSnapshot} />) : <EmptyState title={events.length ? "No alerts match those filters" : "No real threat alerts yet"} detail={events.length ? "Adjust your search or severity filters and try again." : "Alerts will appear after the trusted camera ingestion function records farm-assigned events."} />}</div>
    </section>
  );
}

function HistoryPage({ events, onSnapshot, onExport }) {
  const [zoneFilter, setZoneFilter] = useState("all");
  const zones = [...new Set(events.map((event) => event.zone_name || event.zone).filter(Boolean))];
  const filtered = events.filter((event) => zoneFilter === "all" || (event.zone_name || event.zone) === zoneFilter);
  return (
    <section className="panel full-page-panel">
      <PanelTitle title="Threat history" subtitle="Event records returned by your farm's database access policies" action={<button className="button button-outline" onClick={onExport}><ArrowDownToLine size={14} /> Export CSV</button>} />
      <div className="filter-toolbar">
        <label className="select-filter"><Filter size={14} /><select value={zoneFilter} onChange={(event) => setZoneFilter(event.target.value)}><option value="all">All zones</option>{zones.map((zone) => <option key={zone} value={zone}>{zone}</option>)}</select></label>
        <span className="results-count">{filtered.length} event{filtered.length === 1 ? "" : "s"}</span>
      </div>
      {filtered.length ? <div className="history-table-wrap"><table className="history-table"><thead><tr><th>EVENT</th><th>THREAT TYPE</th><th>ZONE</th><th>CONFIDENCE</th><th>SEVERITY</th><th>DETECTED</th><th>SNAPSHOT</th></tr></thead><tbody>{filtered.map((event) => <tr key={event.id || event.detected_at}>
        <td className="mono">{event.id ? String(event.id).slice(0, 8) : "—"}</td><td><span className="table-class-dot" />{event.threat_class || "Unclassified"}</td><td>{event.zone_name || event.zone || "Farm perimeter"}</td><td>{Math.round(Number(event.confidence ?? 0) * 100)}%</td><td><span className={`severity severity-${SEVERITY_CLASS[getSeverity(event)] || "low"}`}>{getSeverity(event)}</span></td><td>{shortDate(event.detected_at)}</td><td>{event.snapshot_url ? <button className="text-button" onClick={() => onSnapshot(event)}><Eye size={13} /> View</button> : <span className="foot-muted">{event.snapshot_unavailable || "Unavailable"}</span>}</td>
      </tr>)}</tbody></table></div> : <EmptyState title="No threat history yet" detail="Events will appear here after your camera detection source is securely linked to this farm." />}
    </section>
  );
}

function CameraPage({ onSettings, accessToken, cameras }) {
  return (
    <div className="camera-page-grid">
      <section className="panel camera-page-card"><PanelTitle title="Live cameras" subtitle="Select the laptop webcam or Android IP Webcam source" action={<span className="connection-pill"><span /> Session and camera authorization required</span>} /><CameraPanel cameras={cameras} accessToken={accessToken} onSettings={onSettings} /></section>
      <section className="panel camera-info-card"><PanelTitle title="Camera setup" subtitle="Secure streaming over your local Wi-Fi" /><div className="setup-callout"><VideoOff size={20} /><strong>Use a trusted HTTPS endpoint</strong><p>The detector reuses the laptop webcam and reconnects to the Android IP Webcam MJPEG endpoint when its server returns. Sign in, select either active camera source, and trust the configured TLS certificate on each viewing device. The backend checks your Supabase session and the camera's owner-scoped RLS visibility before streaming.</p></div><div className="setup-step"><span>01</span><div><strong>Start the detector laptop backend</strong><small>Configure a trusted TLS certificate, the dashboard origin, Supabase URL, and the public Supabase key in the detector's protected environment.</small></div></div><div className="setup-step"><span>02</span><div><strong>Connect from the same Wi-Fi</strong><small>Set <code>VITE_CAMERA_API_URL</code> to the detector laptop's HTTPS address. Set <code>KRISHINOVA_MOBILE_CAMERA_URL</code> in the root environment to the phone's <code>/video</code> URL. Do not expose either service directly to the public internet.</small></div></div></section>
    </div>
  );
}

function StatusPage({ connected, accessToken }) {
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(Boolean(import.meta.env.VITE_HEALTH_API_URL));
  const [error, setError] = useState("");
  const endpoint = import.meta.env.VITE_HEALTH_API_URL?.trim();
  const refresh = useCallback(async () => {
    setLoading(true);
    setError("");
    try { setStatus(await loadBackendStatus(accessToken)); }
    catch (statusError) { setError(statusError.message || "Could not load backend status."); }
    finally { setLoading(false); }
  }, [accessToken]);
  useEffect(() => { if (endpoint) refresh(); }, [endpoint, refresh]);
  const services = [
    { name: "Supabase authentication", detail: "Farmer session and account access", state: connected ? "Connected" : "Not configured", ok: connected },
    { name: "Supabase database", detail: "Owner-scoped farm and event queries", state: connected ? "Connected" : "Not configured", ok: connected },
    { name: "YOLO / OpenCV detector", detail: "Detector health is not exposed by this app", state: "Backend status unavailable", ok: false },
    { name: "Live camera stream", detail: "HTTPS MJPEG stream with Supabase session and owner-scoped camera checks", state: import.meta.env.VITE_CAMERA_API_URL ? "API URL configured" : "Not configured", ok: false },
  ];
  return (
    <section className="panel full-page-panel">
      <PanelTitle title="System status" subtitle="Only configured services are reported; no detector health endpoint is assumed" action={<button className="button button-outline" onClick={refresh} disabled={loading}><RefreshCw size={14} /> Refresh</button>} />
      {!endpoint && <div className="notice notice-warn status-notice"><CloudOff size={17} /> No health API is configured. Add a real backend status endpoint URL to VITE_HEALTH_API_URL to enable live health checks.</div>}
      {error && <div className="notice notice-error status-notice">{error}</div>}
      {status?.configured && <div className="status-json"><strong>Configured endpoint response</strong><pre>{JSON.stringify(status.status, null, 2)}</pre></div>}
      <div className="status-list">{services.map((service) => <div className="status-item" key={service.name}><span className={`status-mark ${service.ok ? "ok" : ""}`}>{service.ok ? <Check size={14} /> : <Clock3 size={14} />}</span><span><strong>{service.name}</strong><small>{service.detail}</small></span><em className={service.ok ? "status-good" : ""}>{service.state}</em></div>)}</div>
    </section>
  );
}

function SettingsPage({ data, userId, onSaved, onLogout }) {
  const [fullName, setFullName] = useState(data.profile?.full_name || "");
  const [farmName, setFarmName] = useState(data.farm?.name || "");
  const [busy, setBusy] = useState(false);
  const [zoneBusy, setZoneBusy] = useState(false);
  const [cameraBusy, setCameraBusy] = useState(false);
  const [zoneName, setZoneName] = useState("");
  const [zoneLocation, setZoneLocation] = useState("");
  const [cameraName, setCameraName] = useState("");
  const [issuedCredential, setIssuedCredential] = useState(null);
  const [credentialCopied, setCredentialCopied] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  async function save(event) {
    event.preventDefault();
    if (!data.farm?.id) { setError("No farm is associated with this account. Contact your administrator."); return; }
    setBusy(true); setError(""); setMessage("");
    try {
      await updateFarmerSettings({ userId, fullName, farmId: data.farm.id, farmName });
      setMessage("Your profile and farm settings were saved.");
      onSaved();
    } catch (saveError) { setError(saveError.message || "Could not save your settings."); }
    finally { setBusy(false); }
  }

  async function addZone(event) {
    event.preventDefault();
    if (!data.farm?.id) { setError("No farm is associated with this account."); return; }
    setZoneBusy(true); setError(""); setMessage("");
    try {
      await createFarmZone({ farmId: data.farm.id, name: zoneName, location: zoneLocation });
      setZoneName("");
      setZoneLocation("");
      setMessage("Monitoring zone added to your farm.");
      onSaved();
    } catch (zoneError) { setError(zoneError.message || "Could not add the monitoring zone."); }
    finally { setZoneBusy(false); }
  }

  async function provisionCamera(event, camera = null) {
    event?.preventDefault();
    if (!data.farm?.id) { setError("No farm is associated with this account."); return; }
    const name = camera?.name || cameraName.trim();
    if (!name) { setError("Enter a camera name."); return; }
    setCameraBusy(true); setError(""); setMessage(""); setIssuedCredential(null); setCredentialCopied(false);
    try {
      const credential = await provisionCameraSource({
        farmId: data.farm.id,
        name,
        cameraId: camera?.id ?? null,
      });
      setIssuedCredential({ ...credential, name });
      if (!camera) setCameraName("");
      setMessage(camera ? "Camera credential rotated. The previous token is no longer valid." : "Camera registered. Copy its credential now; it will not be shown again.");
      onSaved();
    } catch (cameraError) { setError(cameraError.message || "Could not provision the camera credential."); }
    finally { setCameraBusy(false); }
  }

  async function copyCredential() {
    try {
      await navigator.clipboard.writeText(issuedCredential.token);
      setCredentialCopied(true);
    } catch {
      setError("Clipboard access is unavailable. Select and copy the displayed token manually.");
    }
  }

  return (
    <section className="panel settings-panel">
      <PanelTitle title="Profile settings" subtitle="Manage your farmer profile and farm details" />
      {message && <div className="notice notice-success">{message}</div>}
      {error && <div className="notice notice-error">{error}</div>}
      <form className="settings-form" onSubmit={save}><label>Farmer name<input required value={fullName} onChange={(event) => setFullName(event.target.value)} /></label><label>Farm name<input required value={farmName} onChange={(event) => setFarmName(event.target.value)} /></label><label>Email address<input value={data.profile?.email || ""} readOnly disabled /></label><div className="settings-actions"><button className="button button-primary" disabled={busy}>{busy ? "Saving…" : "Save changes"}</button><button type="button" className="button button-outline" onClick={onLogout}><LogOut size={14} /> Sign out</button></div></form>
      <section className="settings-section">
        <div className="settings-section-heading"><div><h3>Monitoring zones</h3><p>Create zones to organize activity around your farm.</p></div><span>{data.zones.length} configured</span></div>
        {data.zones.length ? <div className="setup-record-list">{data.zones.map((zone) => <div className="setup-record" key={zone.id}><span className="setup-record-icon"><Shield size={14} /></span><span><strong>{zone.name}</strong><small>{zone.location || "Location not specified"}</small></span><em>Configured</em></div>)}</div> : <div className="setup-empty">No monitoring zones have been added to this farm.</div>}
        <form className="setup-inline-form" onSubmit={addZone}>
          <label>Zone name<input required maxLength={120} value={zoneName} onChange={(event) => setZoneName(event.target.value)} placeholder="e.g. North field" /></label>
          <label>Location or notes<input maxLength={240} value={zoneLocation} onChange={(event) => setZoneLocation(event.target.value)} placeholder="e.g. North boundary" /></label>
          <button className="button button-primary" disabled={zoneBusy || !data.farm?.id}>{zoneBusy ? "Adding…" : "Add zone"}</button>
        </form>
      </section>
      <section className="settings-section">
        <div className="settings-section-heading"><div><h3>Camera sources</h3><p>Register a detector and issue a private ingestion token.</p></div><span>{data.cameras.length} registered</span></div>
        {data.cameras.length ? <div className="setup-record-list">{data.cameras.map((camera) => <div className="setup-record" key={camera.id}><span className="setup-record-icon"><Camera size={14} /></span><span><strong>{camera.name}</strong><small>{camera.source_type} · {camera.is_active ? "Enabled" : "Disabled"} · Connection not verified</small></span><button type="button" className="text-button" disabled={cameraBusy} onClick={(event) => provisionCamera(event, camera)}>{cameraBusy ? "Working…" : "Rotate token"}</button></div>)}</div> : <div className="setup-empty">No camera source is registered. Registering one does not start a live video stream or confirm detector connectivity.</div>}
        <form className="setup-inline-form camera-setup-form" onSubmit={(event) => provisionCamera(event)}>
          <label>Camera or detector name<input required maxLength={120} value={cameraName} onChange={(event) => setCameraName(event.target.value)} placeholder="e.g. North gate detector" /></label>
          <button className="button button-primary" disabled={cameraBusy || !data.farm?.id}>{cameraBusy ? "Provisioning…" : "Register camera"}</button>
        </form>
        {issuedCredential && <div className="credential-reveal" role="status"><strong>{issuedCredential.name} token — copy it now</strong><p>The plaintext token is shown only in this session. It is not stored in the database. Rotating it invalidates the previous token.</p><code>{issuedCredential.token}</code><small>Camera ID: <code>{issuedCredential.cameraId}</code></small><button type="button" className="button button-outline" onClick={copyCredential}>{credentialCopied ? "Copied" : "Copy token"}</button><small>In the root <code>.env</code>, use <code>KRISHINOVA_CAMERA_TOKEN</code> and <code>KRISHINOVA_LAPTOP_CAMERA_ID</code> for the laptop, or <code>KRISHINOVA_MOBILE_CAMERA_TOKEN</code> and <code>KRISHINOVA_MOBILE_CAMERA_ID</code> for the phone. Both use the trusted <code>KRISHINOVA_INGEST_URL</code>. Never place these tokens in the dashboard environment.</small></div>}
      </section>
      <div className="setup-callout setup-guidance"><strong>Setup status</strong><p>{data.cameras.length ? "A camera source is registered, but connectivity is not confirmed until the detector successfully sends a real event." : "Register a camera source and configure the detector with its token to begin trusted ingestion."} {data.events.length ? `${data.events.length} real farm event${data.events.length === 1 ? " is" : "s are"} currently available.` : "No real farm events are available yet."} Live video requires a separate streaming backend.</p></div>
      <div className="privacy-note"><Shield size={16} /><span><strong>Your farm data is private</strong><small>Access is enforced by Supabase row-level policies—not by browser-side filters.</small></span></div>
    </section>
  );
}

function EmptyState({ title, detail }) {
  return <div className="empty-state"><span><Search size={19} /></span><strong>{title}</strong><p>{detail}</p></div>;
}

function SnapshotModal({ event, onClose }) {
  if (!event) return null;
  return <div className="modal-backdrop" role="presentation" onClick={onClose}><section className="snapshot-modal" role="dialog" aria-modal="true" aria-label="Threat snapshot" onClick={(clickEvent) => clickEvent.stopPropagation()}><button className="icon-button modal-close" onClick={onClose} aria-label="Close snapshot"><X size={18} /></button>{event.snapshot_url ? <img src={event.snapshot_url} alt={`${event.threat_class} event snapshot`} /> : <div className="snapshot-placeholder"><Camera size={25} /><strong>Snapshot unavailable</strong><small>{event.snapshot_unavailable || "No saved image is available for this event."}</small></div>}<div className="snapshot-details"><strong>{event.threat_class}</strong><span>{shortDate(event.detected_at)} · {Math.round(Number(event.confidence ?? 0) * 100)}% confidence</span></div></section></div>;
}

const PAGE_META = {
  overview: ["Overview", "Your farm at a glance"],
  camera: ["Live Camera", "Monitor a connected farm camera"],
  alerts: ["Threat Alerts", "Review recent perimeter activity"],
  history: ["Threat History", "Browse events assigned to your farm"],
  status: ["System Status", "Connected services and integration health"],
  settings: ["Profile Settings", "Account and farm configuration"],
};

export default function Dashboard() {
  const { user, session } = useAuth();
  const hasLoadedDashboard = useRef(false);
  const [active, setActive] = useState("overview");
  const [data, setData] = useState({ profile: null, farm: null, zones: [], cameras: [], events: [] });
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [snapshot, setSnapshot] = useState(null);
  const [searchTerm, setSearchTerm] = useState("");
  const [backendStatus, setBackendStatus] = useState(false);

  useEffect(() => {
    let activeRequest = true;
    if (!hasLoadedDashboard.current) setLoading(true);
    setLoadError("");
    getFarmerDashboard(user.id)
      .then((result) => {
        if (activeRequest) {
          setData(result);
          hasLoadedDashboard.current = true;
        }
      })
      .catch((error) => { if (activeRequest) setLoadError(error.message || "Unable to load your farm dashboard."); })
      .finally(() => { if (activeRequest) setLoading(false); });
    return () => { activeRequest = false; };
  }, [user.id, refreshKey]);

  useEffect(() => {
    setBackendStatus(Boolean(session));
  }, [session]);

  const page = PAGE_META[active] || PAGE_META.overview;
  async function handleLogout() {
    setSigningOut(true);
    try { await signOut(); }
    catch (error) { setLoadError(`Could not sign out: ${error.message}`); setSigningOut(false); }
  }

  if (loading) return <div className="loading-screen"><span className="spinner" /><strong>Loading your farm dashboard…</strong><small>Checking your account's private farm data</small></div>;
  if (loadError) return <div className="error-screen"><span className="error-mark"><CloudOff size={20} /></span><h1>We couldn't load your farm data</h1><p>{loadError}</p><div><button className="button button-primary" onClick={() => setRefreshKey((key) => key + 1)}><RefreshCw size={14} /> Try again</button><button className="button button-outline" disabled={signingOut} onClick={handleLogout}><LogOut size={14} /> Sign out</button></div></div>;

  return (
    <div className="app-shell">
      <Sidebar active={active} onNavigate={setActive} profile={data.profile} farm={data.farm} cameras={data.cameras} onSettings={() => setActive("settings")} onLogout={handleLogout} open={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <div className="app-main">
        <Topbar profile={data.profile} farm={data.farm} onMenu={() => setSidebarOpen(true)} onSettings={() => setActive("settings")} onAlerts={() => setActive("alerts")} onSearch={(value) => { setSearchTerm(value); setActive("alerts"); }} hasEvents={data.events.length > 0} />
        <main className="dashboard-content">
          {active !== "overview" && active !== "settings" && <div className="section-heading"><div><span className="eyebrow">KRISHINOVA AI</span><h1>{page[0]}</h1><p>{page[1]}</p></div></div>}
          {active === "overview" && <OverviewPage data={data} onNavigate={setActive} onSnapshot={setSnapshot} onExport={() => downloadCsv(data.events)} backendStatus={backendStatus} accessToken={session?.access_token} />}
          {active === "alerts" && <AlertsPage events={data.events} onSnapshot={setSnapshot} onExport={() => downloadCsv(data.events)} searchTerm={searchTerm} />}
          {active === "history" && <HistoryPage events={data.events} onSnapshot={setSnapshot} onExport={() => downloadCsv(data.events)} />}
          {active === "camera" && <CameraPage onSettings={() => setActive("settings")} accessToken={session?.access_token} cameras={data.cameras} />}
          {active === "status" && <StatusPage connected={backendStatus} accessToken={session?.access_token} />}
          {active === "settings" && <SettingsPage data={data} userId={user.id} onSaved={() => setRefreshKey((key) => key + 1)} onLogout={handleLogout} />}
          <footer className="dashboard-footer"><span>© {new Date().getFullYear()} KrishiNova AI</span><span><ShieldCheck size={13} /> Protected farmer workspace</span><span>Support <ArrowRight size={12} /></span></footer>
        </main>
      </div>
      {snapshot && <SnapshotModal event={snapshot} onClose={() => setSnapshot(null)} />}
    </div>
  );
}
