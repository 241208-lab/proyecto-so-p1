import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CGROUP_BASE = "/sys/fs/cgroup"
SUBGROUP = os.path.join(CGROUP_BASE, "suba_app")
HOST = "0.0.0.0"
PORTS = [3005, 3006]
LOCK = threading.Lock()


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
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


def write_file(path: str, value: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(value.strip() + "\n")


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

    def do_OPTIONS(self) -> None:
        self._send_json(200, {"status": "ok"})

    def do_GET(self) -> None:
        port_used = self.server.server_address[1]
        if self.path == "/health":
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

        if self.path == "/status":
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
        if self.path != "/limits":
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
