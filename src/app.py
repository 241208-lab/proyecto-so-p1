from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import subprocess
import threading
import time

CGROUP_BASE = "/sys/fs/cgroup"
SUBGROUP = os.path.join(CGROUP_BASE, "suba_app")
HOST = "0.0.0.0"
PORTS = [3005, 3006]
LOCK = threading.Lock()
START_TIME = time.time()

_PREV_CPU: dict[int, tuple[float, int]] = {}


def ensure_subgroup() -> None:
    os.makedirs(SUBGROUP, exist_ok=True)
    root_subtree = os.path.join(CGROUP_BASE, "cgroup.subtree_control")
    if os.path.exists(root_subtree):
        with open(root_subtree, "r", encoding="utf-8") as f:
            available = f.read().strip()
        for ctrl in ("cpu", "memory"):
            if ctrl in available:
                try:
                    with open(root_subtree, "w", encoding="utf-8") as f:
                        f.write(f"+{ctrl}\n")
                except OSError:
                    pass


def read_file_safe(path: str) -> str | None:
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return None


def write_file(path: str, value: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(value.strip() + "\n")


def parse_cpu_stat(raw: str | None) -> dict[str, int]:
    result: dict[str, int] = {}
    if not raw:
        return result
    for line in raw.splitlines():
        parts = line.strip().split()
        if len(parts) == 2:
            try:
                result[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return result


def parse_cpu_quota_pct(cpu_max_raw: str | None) -> float | None:
    if not cpu_max_raw:
        return None
    parts = cpu_max_raw.strip().split()
    if len(parts) != 2 or parts[0] == "max":
        return None
    try:
        quota = float(parts[0])
        period = float(parts[1])
        if period > 0:
            return round((quota / period) * 100.0, 1)
    except ValueError:
        return None
    return None


def get_service_state() -> str:
    try:
        proc = subprocess.run(
            ["systemctl", "is-active", "cgroup-service.service"],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        out = (proc.stdout or "").strip()
        return out if out else "unknown"
    except OSError:
        return "n/a"


def compute_cpu_rate_pct(port: int, usage_usec: int | None) -> float:
    now = time.monotonic()
    if usage_usec is None:
        return 0.0
    with LOCK:
        prev = _PREV_CPU.get(port)
        _PREV_CPU[port] = (now, usage_usec)
    if not prev:
        return 0.0
    dt = now - prev[0]
    du_sec = (usage_usec - prev[1]) / 1_000_000.0
    if dt <= 0 or du_sec < 0:
        return 0.0
    pct = (du_sec / dt) * 100.0
    return round(min(max(pct, 0.0), 100.0 * max(os.cpu_count() or 1, 1)), 2)


def build_metrics_payload(port: int) -> dict:
    with LOCK:
        ensure_subgroup()
    mem_cur_raw = read_file_safe(os.path.join(SUBGROUP, "memory.current"))
    mem_max_raw = read_file_safe(os.path.join(SUBGROUP, "memory.max"))
    cpu_max_raw = read_file_safe(os.path.join(SUBGROUP, "cpu.max"))
    cpu_stat_raw = read_file_safe(os.path.join(SUBGROUP, "cpu.stat"))
    procs_raw = read_file_safe(os.path.join(SUBGROUP, "cgroup.procs"))
    loadavg_raw = read_file_safe("/proc/loadavg")

    mem_bytes = int(mem_cur_raw) if mem_cur_raw and mem_cur_raw.isdigit() else 0
    mem_limit_bytes = int(mem_max_raw) if mem_max_raw and mem_max_raw.isdigit() else None
    mem_pct = (
        round((mem_bytes / mem_limit_bytes) * 100.0, 2)
        if mem_limit_bytes and mem_limit_bytes > 0
        else None
    )

    cpu_stat = parse_cpu_stat(cpu_stat_raw)
    usage_usec = cpu_stat.get("usage_usec")
    cpu_pct = compute_cpu_rate_pct(port, usage_usec)
    cpu_quota_pct = parse_cpu_quota_pct(cpu_max_raw)

    pids = []
    if procs_raw:
        for token in procs_raw.split():
            if token.isdigit():
                pids.append(int(token))

    system_label = (
        "Control Radial (G5)"
        if port == 3005
        else "VolunTurno (G6)"
        if port == 3006
        else f"Puerto {port}"
    )

    return {
        "status": "ok",
        "port": port,
        "system": system_label,
        "service": "P1 - Control de Recursos cgroups v2",
        "systemd_state": get_service_state(),
        "subgroup": SUBGROUP,
        "uptime_sec": int(time.time() - START_TIME),
        "loadavg": loadavg_raw,
        "cpu_max": cpu_max_raw,
        "cpu_quota_pct": cpu_quota_pct,
        "cpu_pct_approx": cpu_pct,
        "cpu_stat": cpu_stat,
        "memory_current_bytes": mem_bytes,
        "memory_current_mb": round(mem_bytes / (1024 * 1024), 2),
        "memory_max": mem_max_raw,
        "memory_pct": mem_pct,
        "pids": pids,
        "proc_count": len(pids),
    }


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="es" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>P1 Telemetry & cgroups v2 Control</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js"></script>
  <style>
    @keyframes driftLightA {
      0%, 100% { transform: translate(-8%, -6%) scale(1); opacity: 0.72; }
      50% { transform: translate(22%, 14%) scale(1.16); opacity: 1; }
    }
    @keyframes driftLightB {
      0%, 100% { transform: translate(8%, 6%) scale(1.05); opacity: 0.68; }
      50% { transform: translate(-20%, -15%) scale(1.18); opacity: 0.96; }
    }
    @keyframes driftLightC {
      0%, 100% { transform: translate(0%, 0%) scale(0.95); opacity: 0.55; }
      50% { transform: translate(14%, -20%) scale(1.12); opacity: 0.85; }
    }
    @keyframes pulseBeat {
      0%, 100% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.45); }
      50% { box-shadow: 0 0 0 8px rgba(52, 211, 153, 0); }
    }
    @keyframes slideInRow {
      from { opacity: 0; transform: translateY(-6px); }
      to { opacity: 1; transform: translateY(0); }
    }
    body {
      background: #060911;
      color: #e6edf7;
      font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
      overflow-x: hidden;
    }
    .ambient-light {
      position: fixed;
      border-radius: 9999px;
      filter: blur(95px);
      pointer-events: none;
      z-index: 0;
      will-change: transform, opacity;
    }
    .light-radial {
      width: 440px; height: 440px;
      top: -80px; left: -60px;
      background: radial-gradient(circle, rgba(249, 115, 22, 0.34) 0%, rgba(239, 68, 68, 0.14) 65%, transparent 100%);
      animation: driftLightA 11s ease-in-out infinite;
    }
    .light-volunturno {
      width: 460px; height: 460px;
      bottom: -90px; right: -70px;
      background: radial-gradient(circle, rgba(34, 197, 94, 0.32) 0%, rgba(16, 185, 129, 0.14) 65%, transparent 100%);
      animation: driftLightB 13s ease-in-out infinite;
    }
    .light-warm {
      width: 360px; height: 360px;
      top: 36%; left: 38%;
      background: radial-gradient(circle, rgba(251, 146, 60, 0.18) 0%, rgba(34, 197, 94, 0.10) 70%, transparent 100%);
      animation: driftLightC 15s ease-in-out infinite;
    }
    .live-dot { animation: pulseBeat 2s infinite; }
    .log-anim { animation: slideInRow 0.24s ease-out; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .card {
      position: relative;
      z-index: 1;
      background: rgba(15, 23, 42, 0.78);
      backdrop-filter: blur(14px);
      border: 1px solid rgba(148, 163, 184, 0.18);
      border-radius: 16px;
      transition: transform 0.22s ease, border-color 0.22s ease, box-shadow 0.22s ease;
    }
    .card:hover {
      transform: translateY(-2px);
      border-color: rgba(251, 146, 60, 0.35);
      box-shadow: 0 12px 28px -12px rgba(15, 23, 42, 0.65);
    }
    .glow-radial {
      border-color: rgba(249, 115, 22, 0.45);
      box-shadow: 0 0 24px -6px rgba(249, 115, 22, 0.35);
    }
    .glow-volunturno {
      border-color: rgba(34, 197, 94, 0.45);
      box-shadow: 0 0 24px -6px rgba(34, 197, 94, 0.35);
    }
    .glow-offline {
      border-color: rgba(244, 63, 94, 0.45);
      box-shadow: 0 0 22px -6px rgba(244, 63, 94, 0.35);
    }
    .btn-press { transition: transform 0.12s ease, background-color 0.18s ease, box-shadow 0.18s ease; }
    .btn-press:active { transform: scale(0.97); }

    @media (prefers-reduced-motion: reduce) {
      .ambient-light, .live-dot, .log-anim, .card, .btn-press {
        animation: none !important;
        transition: none !important;
      }
      .card:hover { transform: none; }
    }
  </style>
</head>
<body class="min-h-screen p-4 md:p-7">
  <div class="ambient-light light-radial"></div>
  <div class="ambient-light light-volunturno"></div>
  <div class="ambient-light light-warm"></div>

  <div class="max-w-7xl mx-auto space-y-5 relative z-10">
    <!-- Header -->
    <header class="card p-5 flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4">
      <div>
        <div class="flex flex-wrap items-center gap-2.5">
          <span class="h-2.5 w-2.5 rounded-full bg-emerald-400 live-dot"></span>
          <span class="text-xs uppercase tracking-widest text-emerald-400 font-semibold">cgroups v2 · systemd · Tiempo Real</span>
          <span id="badgeSystemd" class="px-2.5 py-0.5 rounded-full text-[11px] mono bg-slate-800 text-slate-300 border border-slate-700">systemd: --</span>
        </div>
        <h1 class="text-2xl md:text-3xl font-bold mt-1.5 tracking-tight bg-gradient-to-r from-orange-300 via-white to-emerald-300 bg-clip-text text-transparent">
          Panel de Telemetría y Control — Microservicio P1
        </h1>
        <p class="text-xs md:text-sm text-slate-400 mt-1 mono" id="subgroupLabel">Subgrupo: /sys/fs/cgroup/suba_app</p>
      </div>

      <div class="flex flex-wrap items-center gap-2.5">
        <div class="flex bg-slate-900/95 p-1 rounded-xl border border-slate-700/80">
          <button id="btnPort3005" onclick="selectPort(3005)" class="btn-press px-3.5 py-1.5 rounded-lg text-xs font-semibold">
            :3005 Radial (G5)
          </button>
          <button id="btnPort3006" onclick="selectPort(3006)" class="btn-press px-3.5 py-1.5 rounded-lg text-xs font-semibold">
            :3006 VolunTurno (G6)
          </button>
        </div>
        <button onclick="copyMetricsJson()" class="btn-press px-3.5 py-2 rounded-xl bg-slate-800/90 hover:bg-slate-700 border border-slate-600/60 text-slate-200 text-xs font-semibold">
          Copiar JSON
        </button>
        <button onclick="pollAll()" class="btn-press px-4 py-2 rounded-xl bg-orange-500/20 hover:bg-orange-500/30 border border-orange-400/40 text-orange-200 text-xs font-semibold">
          Actualizar ahora
        </button>
      </div>
    </header>

    <!-- Dual Channel Strip -->
    <section class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div id="strip3005Card" class="card p-4 flex items-center justify-between">
        <div>
          <div class="text-xs text-slate-400">Canal Control Radial (G5) · <span class="mono text-orange-400 font-semibold">:3005</span></div>
          <div class="text-sm font-semibold mt-0.5 mono" id="strip3005Meta">Verificando enlace...</div>
        </div>
        <span id="strip3005Badge" class="px-3 py-1 rounded-full text-xs font-semibold mono bg-slate-800 text-slate-400">--</span>
      </div>

      <div id="strip3006Card" class="card p-4 flex items-center justify-between">
        <div>
          <div class="text-xs text-slate-400">Canal VolunTurno (G6) · <span class="mono text-emerald-400 font-semibold">:3006</span></div>
          <div class="text-sm font-semibold mt-0.5 mono" id="strip3006Meta">Verificando enlace...</div>
        </div>
        <span id="strip3006Badge" class="px-3 py-1 rounded-full text-xs font-semibold mono bg-slate-800 text-slate-400">--</span>
      </div>
    </section>

    <!-- KPI Cards -->
    <section class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
      <div class="card p-4 space-y-2">
        <div class="flex items-center justify-between text-xs text-slate-400">
          <span>CPU (Tasa / Cuota)</span>
          <span class="mono text-orange-300" id="kpiCpuQuota">cuota: --</span>
        </div>
        <div class="text-2xl font-bold mono text-orange-400" id="kpiCpu">--%</div>
        <div class="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
          <div id="barCpu" class="h-full bg-gradient-to-r from-red-500 to-orange-400 transition-all duration-300" style="width: 0%"></div>
        </div>
        <div class="text-xs text-slate-400 mono truncate" id="kpiCpuMax">cpu.max: --</div>
      </div>

      <div class="card p-4 space-y-2">
        <div class="flex items-center justify-between text-xs text-slate-400">
          <span>Memoria Cgroup</span>
          <span class="mono text-emerald-300" id="kpiMemPct">--</span>
        </div>
        <div class="text-2xl font-bold mono text-emerald-400" id="kpiMem">-- MB</div>
        <div class="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
          <div id="barMem" class="h-full bg-gradient-to-r from-emerald-500 to-lime-400 transition-all duration-300" style="width: 0%"></div>
        </div>
        <div class="text-xs text-slate-400 mono truncate" id="kpiMemMax">memory.max: --</div>
      </div>

      <div class="card p-4 space-y-2">
        <div class="text-xs text-slate-400">Procesos en Subgrupo</div>
        <div class="text-2xl font-bold mono text-emerald-400" id="kpiProcs">0</div>
        <div class="text-xs text-slate-400 mono truncate" id="kpiPids">PIDs: ninguno</div>
        <div class="text-xs text-slate-500 mono truncate" id="kpiCpuStat">u/sys/throttled: --</div>
      </div>

      <div class="card p-4 space-y-2">
        <div class="text-xs text-slate-400">Enlace & Latencia</div>
        <div class="text-2xl font-bold mono text-amber-300" id="kpiLat">-- ms</div>
        <div class="text-xs text-slate-400 mono truncate" id="kpiLoad">loadavg: --</div>
        <div class="text-xs text-slate-500 mono truncate" id="kpiUptime">uptime: --</div>
      </div>
    </section>

    <!-- Charts + Controls -->
    <section class="grid grid-cols-1 lg:grid-cols-3 gap-5">
      <div class="card p-5 lg:col-span-2 space-y-4">
        <div class="flex items-center justify-between">
          <div>
            <h2 class="font-semibold text-base">Historial de CPU (%) y Memoria (MB)</h2>
            <p class="text-xs text-slate-400">Muestreo cada 2 segundos sobre el puerto seleccionado</p>
          </div>
          <span class="text-xs text-slate-400 mono" id="lastSync">Sincronizando...</span>
        </div>
        <div class="h-64">
          <canvas id="telemetryChart"></canvas>
        </div>
      </div>

      <div class="card p-5 space-y-4">
        <div class="flex items-center justify-between">
          <h2 class="font-semibold text-base">Control (<span class="mono text-orange-400">POST /limits</span>)</h2>
          <button onclick="resetLimits()" class="btn-press px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-600 text-[11px] font-semibold text-amber-300">
            Restaurar max
          </button>
        </div>

        <div class="space-y-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">cpu.max (cuota / periodo)</label>
            <input id="inputCpuMax" type="text" value="max 100000" class="w-full px-3 py-2 rounded-lg bg-slate-900/90 border border-slate-700 focus:border-orange-400 focus:outline-none text-xs mono" />
            <div class="flex flex-wrap gap-1.5 mt-1.5">
              <button onclick="setPresetCpu('25000 100000')" class="btn-press px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] mono">25%</button>
              <button onclick="setPresetCpu('50000 100000')" class="btn-press px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] mono">50%</button>
              <button onclick="setPresetCpu('max 100000')" class="btn-press px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] mono">max</button>
            </div>
          </div>

          <div>
            <label class="block text-xs text-slate-300 mb-1">memory.max (bytes o "max")</label>
            <input id="inputMemMax" type="text" value="max" class="w-full px-3 py-2 rounded-lg bg-slate-900/90 border border-slate-700 focus:border-emerald-400 focus:outline-none text-xs mono" />
            <div class="flex flex-wrap gap-1.5 mt-1.5">
              <button onclick="setPresetMem('67108864')" class="btn-press px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] mono">64 MB</button>
              <button onclick="setPresetMem('134217728')" class="btn-press px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] mono">128 MB</button>
              <button onclick="setPresetMem('max')" class="btn-press px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] mono">max</button>
            </div>
          </div>

          <div>
            <label class="block text-xs text-slate-300 mb-1">Agregar PID a cgroup.procs (opcional)</label>
            <input id="inputPid" type="number" placeholder="Ej. 1234" class="w-full px-3 py-2 rounded-lg bg-slate-900/90 border border-slate-700 focus:border-emerald-400 focus:outline-none text-xs mono" />
          </div>

          <button onclick="applyLimits()" class="btn-press w-full py-2.5 rounded-xl bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-400/50 text-emerald-300 text-xs font-semibold">
            Aplicar cambios en cgroups v2
          </button>
        </div>
      </div>
    </section>

    <!-- Prueba 4: HTTP/JSON Tester (:3005 y :3006) -->
    <section class="card p-5 space-y-4">
      <div class="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div>
          <span class="text-[11px] uppercase tracking-wider text-orange-400 font-semibold mono">Prueba 4 · Simulación HTTP/JSON</span>
          <h2 class="font-semibold text-base mt-0.5">Probar <span class="mono text-emerald-300">/health</span> y <span class="mono text-orange-300">/status</span> en ambos puertos (:3005 y :3006)</h2>
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <button onclick="runDualEndpointTest('/health')" class="btn-press px-3.5 py-2 rounded-xl bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-400/40 text-emerald-300 text-xs font-semibold">
            Probar /health (:3005 y :3006)
          </button>
          <button onclick="runDualEndpointTest('/status')" class="btn-press px-3.5 py-2 rounded-xl bg-orange-500/20 hover:bg-orange-500/30 border border-orange-400/40 text-orange-200 text-xs font-semibold">
            Probar /status (:3005 y :3006)
          </button>
          <button onclick="copyProbeJson()" class="btn-press px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-600/60 text-slate-200 text-xs font-semibold">
            Copiar JSON
          </button>
        </div>
      </div>

      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div class="rounded-xl bg-slate-950/90 border border-orange-500/25 p-3.5 space-y-2">
          <div class="flex items-center justify-between text-xs mono">
            <span class="text-orange-400 font-semibold">Puerto 3005 · Control Radial (G5)</span>
            <span id="probeBadge3005" class="px-2 py-0.5 rounded bg-slate-800 text-slate-400">Listo</span>
          </div>
          <pre id="probeJson3005" class="text-[11px] mono text-slate-300 overflow-x-auto max-h-56 leading-relaxed">// Haz clic en "Probar /health" o "Probar /status" para inspeccionar el JSON de :3005</pre>
        </div>

        <div class="rounded-xl bg-slate-950/90 border border-emerald-500/25 p-3.5 space-y-2">
          <div class="flex items-center justify-between text-xs mono">
            <span class="text-emerald-400 font-semibold">Puerto 3006 · VolunTurno (G6)</span>
            <span id="probeBadge3006" class="px-2 py-0.5 rounded bg-slate-800 text-slate-400">Listo</span>
          </div>
          <pre id="probeJson3006" class="text-[11px] mono text-slate-300 overflow-x-auto max-h-56 leading-relaxed">// Haz clic en "Probar /health" o "Probar /status" para inspeccionar el JSON de :3006</pre>
        </div>
      </div>
    </section>

    <!-- Event Log -->
    <section class="card p-5 space-y-3">
      <div class="flex items-center justify-between">
        <h2 class="font-semibold text-base">Bitácora de Actividad</h2>
        <button onclick="document.getElementById('eventLog').innerHTML = ''" class="btn-press text-xs text-slate-400 hover:text-slate-200">Limpiar</button>
      </div>
      <div id="eventLog" class="space-y-1.5 max-h-44 overflow-y-auto text-xs mono text-slate-300"></div>
    </section>
  </div>

  <script>
    const defaultPort = Number(window.location.port) || 3006;
    let activePort = [3005, 3006].includes(defaultPort) ? defaultPort : 3006;
    let latestMetrics = null;
    let latestProbeBundle = null;
    const maxPoints = 25;
    const labels = [];
    const cpuSeries = [];
    const memSeries = [];

    const ctx = document.getElementById('telemetryChart').getContext('2d');
    const chart = new Chart(ctx, {
      type: 'line',
      data: {
        labels,
        datasets: [
          { label: 'CPU (%)', data: cpuSeries, borderColor: '#f97316', backgroundColor: 'rgba(249,115,22,0.16)', tension: 0.3, fill: true, yAxisID: 'y' },
          { label: 'Memoria (MB)', data: memSeries, borderColor: '#22c55e', backgroundColor: 'rgba(34,197,94,0.14)', tension: 0.3, fill: true, yAxisID: 'y1' }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        scales: {
          x: { ticks: { color: '#94a3b8' }, grid: { color: 'rgba(148,163,184,0.08)' } },
          y: { type: 'linear', position: 'left', min: 0, ticks: { color: '#fb923c' }, grid: { color: 'rgba(148,163,184,0.08)' } },
          y1: { type: 'linear', position: 'right', min: 0, ticks: { color: '#4ade80' }, grid: { drawOnChartArea: false } }
        },
        plugins: { legend: { labels: { color: '#cbd5e1' } } }
      }
    });

    function logEvent(msg, ok = true) {
      const el = document.getElementById('eventLog');
      const row = document.createElement('div');
      const timeStr = new Date().toLocaleTimeString();
      row.className = `log-anim ${ok ? 'text-slate-300' : 'text-rose-400'}`;
      row.textContent = `[${timeStr}] ${msg}`;
      el.prepend(row);
    }

    function updatePortButtons() {
      const b3005 = document.getElementById('btnPort3005');
      const b3006 = document.getElementById('btnPort3006');
      b3005.className = activePort === 3005
        ? 'btn-press px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-gradient-to-r from-red-500 to-orange-500 text-white shadow-sm'
        : 'btn-press px-3.5 py-1.5 rounded-lg text-xs font-semibold text-orange-200/80 hover:text-orange-200';
      b3006.className = activePort === 3006
        ? 'btn-press px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500 text-slate-950 shadow-sm'
        : 'btn-press px-3.5 py-1.5 rounded-lg text-xs font-semibold text-emerald-200/80 hover:text-emerald-200';
    }

    function selectPort(port) {
      activePort = port;
      updatePortButtons();
      labels.length = 0;
      cpuSeries.length = 0;
      memSeries.length = 0;
      logEvent(`Cambiado a canal http://localhost:${activePort}`);
      pollAll();
    }

    function setPresetCpu(val) { document.getElementById('inputCpuMax').value = val; }
    function setPresetMem(val) { document.getElementById('inputMemMax').value = val; }

    function resetLimits() {
      setPresetCpu('max 100000');
      setPresetMem('max');
      document.getElementById('inputPid').value = '';
      applyLimits();
    }

    async function copyMetricsJson() {
      if (!latestMetrics) return;
      try {
        await navigator.clipboard.writeText(JSON.stringify(latestMetrics, null, 2));
        logEvent(`JSON de :${activePort}/metrics copiado al portapapeles`);
      } catch {
        logEvent('No se pudo copiar automáticamente al portapapeles', false);
      }
    }

    async function runDualEndpointTest(endpoint) {
      const bundle = { endpoint, timestamp: new Date().toISOString(), results: {} };
      await Promise.all([3005, 3006].map(async (port) => {
        const badge = document.getElementById(`probeBadge${port}`);
        const pre = document.getElementById(`probeJson${port}`);
        badge.textContent = `Consultando ${endpoint}...`;
        badge.className = 'px-2 py-0.5 rounded bg-amber-500/20 text-amber-200 border border-amber-400/30';

        const t0 = performance.now();
        try {
          const res = await fetch(`http://localhost:${port}${endpoint}`, { cache: 'no-store' });
          const ms = Math.round(performance.now() - t0);
          const json = await res.json();
          badge.textContent = `HTTP ${res.status} · ${ms}ms`;
          badge.className = res.ok
            ? 'px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-400/30'
            : 'px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-400/30';
          pre.textContent = JSON.stringify(json, null, 2);
          bundle.results[port] = { httpStatus: res.status, latencyMs: ms, body: json };
          logEvent(`Prueba 4 (${endpoint}) en :${port} -> ${res.status} OK (${ms}ms)`);
        } catch (err) {
          badge.textContent = 'ERROR';
          badge.className = 'px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-400/30';
          pre.textContent = `Error en http://localhost:${port}${endpoint}: ${err.message}`;
          bundle.results[port] = { error: err.message };
          logEvent(`Prueba 4 (${endpoint}) falló en :${port} — ${err.message}`, false);
        }
      }));
      latestProbeBundle = bundle;
    }

    async function copyProbeJson() {
      if (!latestProbeBundle) {
        logEvent('Ejecuta primero una prueba de /health o /status para copiar su JSON', false);
        return;
      }
      try {
        await navigator.clipboard.writeText(JSON.stringify(latestProbeBundle, null, 2));
        logEvent(`JSON de Prueba 4 (${latestProbeBundle.endpoint}) copiado al portapapeles`);
      } catch {
        logEvent('No se pudo copiar el JSON de la prueba', false);
      }
    }

    async function updateDualStrip() {
      const ports = [3005, 3006];
      await Promise.all(ports.map(async (p) => {
        const cardEl = document.getElementById(`strip${p}Card`);
        const metaEl = document.getElementById(`strip${p}Meta`);
        const badgeEl = document.getElementById(`strip${p}Badge`);
        const onlineGlow = p === 3005 ? 'glow-radial' : 'glow-volunturno';
        const onlineBadge = p === 3005
          ? 'px-3 py-1 rounded-full text-xs font-semibold mono bg-orange-500/20 text-orange-200 border border-orange-400/40'
          : 'px-3 py-1 rounded-full text-xs font-semibold mono bg-emerald-500/20 text-emerald-300 border border-emerald-400/40';

        const t0 = performance.now();
        try {
          const r = await fetch(`http://localhost:${p}/metrics`, { cache: 'no-store' });
          const d = await r.json();
          const ms = Math.round(performance.now() - t0);
          metaEl.textContent = `CPU ${d.cpu_pct_approx ?? 0}% · RAM ${d.memory_current_mb ?? 0} MB · ${d.proc_count ?? 0} procs`;
          badgeEl.textContent = `ONLINE · ${ms}ms`;
          badgeEl.className = onlineBadge;
          cardEl.classList.remove('glow-offline', 'glow-radial', 'glow-volunturno');
          cardEl.classList.add(onlineGlow);
        } catch {
          metaEl.textContent = 'Sin respuesta desde localhost';
          badgeEl.textContent = 'OFFLINE';
          badgeEl.className = 'px-3 py-1 rounded-full text-xs font-semibold mono bg-rose-500/15 text-rose-300 border border-rose-400/30';
          cardEl.classList.remove('glow-radial', 'glow-volunturno');
          cardEl.classList.add('glow-offline');
        }
      }));
    }

    async function pollAll() {
      await updateDualStrip();
      const baseUrl = `http://localhost:${activePort}`;
      const t0 = performance.now();
      try {
        const res = await fetch(`${baseUrl}/metrics`, { cache: 'no-store' });
        const data = await res.json();
        latestMetrics = data;
        const ms = Math.round(performance.now() - t0);

        const cpuPct = Number(data.cpu_pct_approx ?? 0);
        const quotaPct = data.cpu_quota_pct;
        const cpuBarWidth = quotaPct ? Math.min(100, Math.round((cpuPct / quotaPct) * 100)) : Math.min(100, Math.round(cpuPct));
        const memPct = data.memory_pct;
        const memBarWidth = memPct !== null && memPct !== undefined ? Math.min(100, Math.round(memPct)) : Math.min(100, Math.round((data.memory_current_mb ?? 0) * 2));
        const stat = data.cpu_stat || {};

        document.getElementById('badgeSystemd').textContent = `systemd: ${data.systemd_state ?? 'n/a'}`;
        document.getElementById('subgroupLabel').textContent = `Subgrupo: ${data.subgroup} · ${data.system}`;
        document.getElementById('kpiCpu').textContent = `${cpuPct}%`;
        document.getElementById('kpiCpuQuota').textContent = quotaPct ? `tope: ${quotaPct}%` : 'sin tope %';
        document.getElementById('barCpu').style.width = `${cpuBarWidth}%`;
        document.getElementById('kpiCpuMax').textContent = `cpu.max: ${data.cpu_max ?? 'n/a'}`;

        document.getElementById('kpiMem').textContent = `${data.memory_current_mb ?? 0} MB`;
        document.getElementById('kpiMemPct').textContent = memPct !== null && memPct !== undefined ? `${memPct}%` : 'sin tope';
        document.getElementById('barMem').style.width = `${memBarWidth}%`;
        document.getElementById('kpiMemMax').textContent = `memory.max: ${data.memory_max ?? 'n/a'}`;

        document.getElementById('kpiProcs').textContent = String(data.proc_count ?? 0);
        document.getElementById('kpiPids').textContent = `PIDs: ${(data.pids && data.pids.length) ? data.pids.join(', ') : 'ninguno'}`;
        document.getElementById('kpiCpuStat').textContent = `u:${stat.usage_usec ?? 0}s | thr:${stat.nr_throttled ?? 0}`;

        document.getElementById('kpiLat').textContent = `${ms} ms`;
        document.getElementById('kpiLoad').textContent = `loadavg: ${(data.loadavg || '').split(' ').slice(0, 3).join(' ')}`;
        document.getElementById('kpiUptime').textContent = `uptime servicio: ${data.uptime_sec ?? 0}s`;
        document.getElementById('lastSync').textContent = `:${activePort} · ${new Date().toLocaleTimeString()}`;

        labels.push(new Date().toLocaleTimeString().slice(-8));
        cpuSeries.push(cpuPct);
        memSeries.push(data.memory_current_mb ?? 0);
        if (labels.length > maxPoints) {
          labels.shift();
          cpuSeries.shift();
          memSeries.shift();
        }
        chart.update();
      } catch (err) {
        document.getElementById('kpiLat').textContent = 'OFFLINE';
        logEvent(`Error consultando :${activePort}/metrics — ${err.message}`, false);
      }
    }

    async function applyLimits() {
      const cpu_max = document.getElementById('inputCpuMax').value.trim();
      const memory_max = document.getElementById('inputMemMax').value.trim();
      const pidRaw = document.getElementById('inputPid').value.trim();
      const proyecto = activePort === 3005 ? 'control-radial' : 'volunturno';

      const payload = { cpu_max, memory_max, proyecto };
      if (pidRaw) payload.pid = Number(pidRaw);

      try {
        const res = await fetch(`http://localhost:${activePort}/limits`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const out = await res.json();
        if (!res.ok) throw new Error(out.error || `HTTP ${res.status}`);
        logEvent(`Límites aplicados en :${activePort} (${proyecto}) -> ${JSON.stringify(out.applied)}`);
        document.getElementById('inputPid').value = '';
        pollAll();
      } catch (err) {
        logEvent(`Falló POST /limits en :${activePort} — ${err.message}`, false);
      }
    }

    updatePortButtons();
    pollAll();
    setInterval(pollAll, 2000);
  </script>
</body>
</html>
"""


class CgroupHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status_code: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:
        self._send_json(200, {"status": "ok"})

    def do_GET(self) -> None:
        port_used = self.server.server_address[1]
        clean_path = self.path.split("?", 1)[0]

        if clean_path in ("/", "/dashboard"):
            self._send_html(200, DASHBOARD_HTML)
            return

        if clean_path == "/health":
            with LOCK:
                ensure_subgroup()
            self._send_json(
                200,
                {
                    "status": "ok",
                    "port": port_used,
                    "service": "P1 - Control de Recursos cgroups v2",
                    "subgroup": SUBGROUP,
                    "cpu_max": read_file_safe(os.path.join(SUBGROUP, "cpu.max")),
                    "memory_max": read_file_safe(os.path.join(SUBGROUP, "memory.max")),
                },
            )
            return

        if clean_path == "/metrics":
            self._send_json(200, build_metrics_payload(port_used))
            return

        if clean_path == "/status":
            self._send_json(
                200,
                {
                    "port": port_used,
                    "subgroup": SUBGROUP,
                    "loadavg": read_file_safe("/proc/loadavg"),
                    "cpu_stat": read_file_safe(os.path.join(SUBGROUP, "cpu.stat")),
                    "memory_current": read_file_safe(os.path.join(SUBGROUP, "memory.current")),
                    "memory_max": read_file_safe(os.path.join(SUBGROUP, "memory.max")),
                    "cpu_max": read_file_safe(os.path.join(SUBGROUP, "cpu.max")),
                    "procs": read_file_safe(os.path.join(SUBGROUP, "cgroup.procs")),
                },
            )
            return

        self._send_json(404, {"error": "Endpoint no encontrado"})

    def do_POST(self) -> None:
        clean_path = self.path.split("?", 1)[0]
        if clean_path != "/limits":
            self._send_json(404, {"error": "Endpoint no encontrado"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length) if length > 0 else b"{}"

        try:
            data = json.loads(raw_body.decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json(400, {"error": "JSON inválido"})
            return

        applied = {}
        with LOCK:
            ensure_subgroup()
            try:
                if "cpu_max" in data and data["cpu_max"]:
                    cpu_path = os.path.join(SUBGROUP, "cpu.max")
                    write_file(cpu_path, str(data["cpu_max"]))
                    applied["cpu_max"] = read_file_safe(cpu_path)

                if "memory_max" in data and data["memory_max"] is not None:
                    mem_path = os.path.join(SUBGROUP, "memory.max")
                    write_file(mem_path, str(data["memory_max"]))
                    applied["memory_max"] = read_file_safe(mem_path)

                if "pid" in data and data["pid"] is not None:
                    procs_path = os.path.join(SUBGROUP, "cgroup.procs")
                    write_file(procs_path, str(int(data["pid"])))
                    applied["pid_added"] = int(data["pid"])
            except OSError as exc:
                self._send_json(500, {"error": f"Error al escribir en cgroups v2: {exc}"})
                return

        self._send_json(
            200,
            {
                "message": "Límites actualizados",
                "port": self.server.server_address[1],
                "proyecto": data.get("proyecto", "general"),
                "applied": applied,
            },
        )

    def log_message(self, format: str, *args) -> None:
        return


def serve_on_port(port: int) -> None:
    server = ThreadingHTTPServer((HOST, port), CgroupHandler)
    print(f"Servicio cgroups v2 escuchando en http://{HOST}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    ensure_subgroup()
    threads = []
    for p in PORTS:
        t = threading.Thread(target=serve_on_port, args=(p,), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()