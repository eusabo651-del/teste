"""Authenticated, local web control panel for the assembly proxy."""
from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import os
import queue
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
RUN_SCRIPT = ROOT / "run.py"
PAYLOAD = ROOT / "payload" / "assembly-csharp-patch.gz"
CERTIFICATE = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
PROFILE_FILE = Path.home() / ".config" / "fakher-assembly-proxy" / "profiles.json"
MAX_BODY = 2 * 1024 * 1024

PAGE = r'''<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Fakher Proxy | Painel Linux</title>
<style>
:root{color-scheme:dark;--bg:#090d14;--card:#111a27;--line:#25364b;--text:#dbe7f5;--muted:#90a4bb;--cyan:#25c9e8;--green:#4ade80;--red:#fb7185}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at top,#14243a,var(--bg) 55%);color:var(--text);font:15px system-ui,sans-serif}main{max-width:1000px;margin:38px auto;padding:0 18px}h1{font-size:26px;margin:0}header{display:flex;justify-content:space-between;align-items:center;margin-bottom:22px}header p,.muted{color:var(--muted);font-size:13px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:14px}.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px}.card h2{font-size:16px;margin:0 0 14px}.row{display:flex;gap:9px;align-items:center;margin:9px 0}.row>*{min-width:0}label{display:block;color:var(--muted);font-size:12px;margin:10px 0 5px}input,select{width:100%;padding:10px;background:#0a111c;color:var(--text);border:1px solid var(--line);border-radius:8px}button,.button{background:#13364a;color:#a7f3ff;border:1px solid #23617a;border-radius:8px;padding:9px 12px;cursor:pointer;text-decoration:none;font:inherit}button:hover,.button:hover{filter:brightness(1.2)}button.danger{background:#421f2b;border-color:#713342;color:#fecdd3}.status{font-weight:700}.led{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--muted);margin-right:8px}.led.on{background:var(--green);box-shadow:0 0 12px var(--green)}.wide{grid-column:1/-1}pre{height:250px;overflow:auto;white-space:pre-wrap;word-break:break-word;background:#070b11;padding:12px;border-radius:8px;color:#bed0e5;font-size:12px}.notice{border-color:#6b5324;color:#fde68a}.actions{display:flex;gap:9px;flex-wrap:wrap}.hidden{display:none!important}#login{max-width:420px;margin:12vh auto}.split{display:flex;gap:9px}.split>*{flex:1}.tag{font-size:12px;color:var(--muted)}@media(max-width:600px){main{margin:20px auto}.split{display:block}}
</style></head><body>
<section id="login" class="card"><h1>Acesso ao painel</h1><p class="muted">Informe o token exibido no terminal ao iniciar o painel.</p><label>Token de acesso</label><input id="token" type="password" autocomplete="current-password"><div class="actions" style="margin-top:12px"><button onclick="login()">Entrar</button></div><p id="loginError" class="muted"></p></section>
<main id="app" class="hidden"><header><div><h1>FAKHER ASSEMBLY PROXY</h1><p>Painel de controle Linux · mitmproxy</p></div><button onclick="logout()">Sair</button></header>
<div class="grid">
<section class="card"><h2>Status do proxy</h2><p class="status"><span id="led" class="led"></span><span id="status">Parado</span></p><div class="tag">IP local detectado: <b id="ip">—</b></div><div class="tag" style="margin-top:6px">Porta: <b id="activePort">—</b></div><div class="actions" style="margin-top:14px"><button onclick="action('/api/start')">Iniciar</button><button class="danger" onclick="action('/api/stop')">Parar</button></div></section>
<section class="card"><h2>Perfil mitmproxy</h2><label>Perfil ativo</label><select id="profiles" onchange="activateProfile()"></select><div class="split"><div><label>Nome do perfil</label><input id="profileName" placeholder="Casa"></div><div><label>IP de escuta (bind)</label><input id="profileHost" value="127.0.0.1"></div></div><label>Porta do proxy</label><input id="profilePort" type="number" min="1" max="65535" value="7777"><div class="actions" style="margin-top:12px"><button onclick="saveProfile()">Salvar perfil</button><button class="danger" onclick="deleteProfile()">Excluir perfil</button></div><p class="muted">Use 127.0.0.1 para acesso somente local. 0.0.0.0 expõe a porta em todas as interfaces; limite-a no firewall.</p></section>
<section class="card"><h2>Certificado CA</h2><p class="muted">O mitmproxy cria a CA após a primeira inicialização. Baixe apenas o certificado público; a chave privada não é disponibilizada.</p><p id="certStatus" class="tag">Verificando…</p><a id="certDownload" class="button hidden" href="/api/certificate">Baixar certificado PEM</a><p class="muted">Instalar uma CA em um dispositivo concede capacidade de inspecionar conexões TLS desse dispositivo. Use somente em dispositivos e redes autorizados.</p></section>
<section class="card"><h2>Payload e diagnóstico</h2><p id="payloadStatus" class="tag">Verificando payload…</p><div class="actions"><button onclick="action('/api/rebuild')">Reconstruir payload</button><button onclick="action('/api/verify')">Verificar arquivos</button></div><p class="muted">Rebuild e verify são executados no Codespace/host Linux, não na interface do navegador.</p></section>
<section class="card notice wide"><b>Limite do GitHub Codespaces:</b> o painel web pode abrir por encaminhamento de porta, mas esse encaminhamento não fornece ao celular um endpoint TCP direto para usar como proxy Wi-Fi. Para o celular trafegar pelo proxy, execute este projeto em um computador Linux acessível pela mesma rede local ou em uma VPS com IP público; não deixe a porta do proxy aberta para todos.</section>
<section class="card wide"><h2>Log</h2><pre id="log">Carregando…</pre><div class="actions"><button onclick="refreshLog()">Atualizar</button><button onclick="action('/api/clear-log')">Limpar log</button></div></section>
</div></main><script>
let auth=sessionStorage.getItem('panelToken')||'';let profiles=[];
async function api(path,options={}){options.headers={...(options.headers||{}),'X-Panel-Token':auth};let r=await fetch(path,options);let data=await r.json().catch(()=>({error:'Resposta inválida'}));if(!r.ok)throw Error(data.error||`HTTP ${r.status}`);return data}
async function login(){auth=document.getElementById('token').value.trim();try{await api('/api/status');sessionStorage.setItem('panelToken',auth);document.getElementById('login').classList.add('hidden');document.getElementById('app').classList.remove('hidden');await refreshAll()}catch(e){auth='';document.getElementById('loginError').textContent=e.message}}
function logout(){sessionStorage.removeItem('panelToken');location.reload()}
async function action(path){try{let d=await api(path,{method:'POST'});if(d.message)alert(d.message);await refreshAll()}catch(e){alert(e.message)}}
function currentProfile(){return profiles.find(p=>p.name===document.getElementById('profiles').value)}
function activateProfile(){let p=currentProfile();if(p){document.getElementById('profileName').value=p.name;document.getElementById('profileHost').value=p.host;document.getElementById('profilePort').value=p.port}}
async function loadProfiles(){let d=await api('/api/profiles');profiles=d.profiles;let s=document.getElementById('profiles');s.innerHTML='';profiles.forEach(p=>{let o=document.createElement('option');o.value=p.name;o.textContent=p.name;s.append(o)});if(d.active)s.value=d.active;activateProfile()}
async function saveProfile(){try{let d=await api('/api/profiles',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:document.getElementById('profileName').value,host:document.getElementById('profileHost').value,port:Number(document.getElementById('profilePort').value)})});await loadProfiles();document.getElementById('profiles').value=d.active;activateProfile()}catch(e){alert(e.message)}}
async function deleteProfile(){try{let p=currentProfile();if(!p)return;await api('/api/profiles?name='+encodeURIComponent(p.name),{method:'DELETE'});await loadProfiles()}catch(e){alert(e.message)}}
async function refreshLog(){try{let d=await api('/api/log');document.getElementById('log').textContent=d.lines.join('')||'Sem registros.';let el=document.getElementById('log');el.scrollTop=el.scrollHeight}catch(e){document.getElementById('log').textContent=e.message}}
async function refreshAll(){try{let d=await api('/api/status');document.getElementById('status').textContent=d.running?'Em execução':'Parado';document.getElementById('led').classList.toggle('on',d.running);document.getElementById('ip').textContent=d.ip;document.getElementById('activePort').textContent=d.port||'—';document.getElementById('certStatus').textContent=d.certificate.exists?'Certificado público disponível':'Será criado ao iniciar mitmproxy';document.getElementById('certDownload').classList.toggle('hidden',!d.certificate.exists);document.getElementById('payloadStatus').textContent=d.payload?'Payload encontrado':'Payload ausente; use Reconstruir payload'}await loadProfiles();await refreshLog()}catch(e){alert(e.message)}}
document.getElementById('token').addEventListener('keydown',e=>{if(e.key==='Enter')login()});if(auth){document.getElementById('token').value=auth;login()}setInterval(()=>{if(auth&&!document.getElementById('app').classList.contains('hidden'))refreshAll()},5000);
</script></body></html>'''

class PanelState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.proc: subprocess.Popen[str] | None = None
        self.lines: queue.deque[str] = queue.deque(maxlen=500)  # type: ignore[attr-defined]
        self.profiles, self.active = self._load_profiles()

    def _load_profiles(self) -> tuple[list[dict[str, object]], str]:
        try:
            data = json.loads(PROFILE_FILE.read_text(encoding="utf-8"))
            profiles = data.get("profiles", [])
            active = data.get("active", "")
            if isinstance(profiles, list) and profiles:
                checked = [validate_profile(p) for p in profiles]
                if any(p["name"] == active for p in checked):
                    return checked, active
        except (OSError, ValueError, TypeError, KeyError):
            pass
        return [{"name": "Local", "host": "127.0.0.1", "port": 7777}], "Local"

    def save_profiles(self) -> None:
        PROFILE_FILE.parent.mkdir(parents=True, exist_ok=True)
        temp = PROFILE_FILE.with_suffix(".tmp")
        temp.write_text(json.dumps({"profiles": self.profiles, "active": self.active}, indent=2), encoding="utf-8")
        temp.chmod(0o600)
        temp.replace(PROFILE_FILE)

    def log(self, message: str) -> None:
        with self.lock:
            self.lines.append(f"[{time.strftime('%H:%M:%S')}] {message}\n")

    def read_process(self, proc: subprocess.Popen[str]) -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            self.log(line.rstrip())

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def status(self) -> dict[str, object]:
        ip = "127.0.0.1"
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(("1.1.1.1", 53))
                ip = sock.getsockname()[0]
        except OSError:
            pass
        with self.lock:
            profile = next((p for p in self.profiles if p["name"] == self.active), self.profiles[0])
            return {"running": self.running(), "ip": ip, "port": profile["port"] if self.running() else None,
                    "payload": PAYLOAD.is_file(), "certificate": {"exists": CERTIFICATE.is_file()},
                    "active": self.active}

    def start(self) -> str:
        with self.lock:
            if self.running():
                raise ValueError("O proxy já está em execução.")
            if not PAYLOAD.is_file():
                raise ValueError("Payload ausente. Reconstrua-o antes de iniciar.")
            profile = next((p for p in self.profiles if p["name"] == self.active), self.profiles[0])
            host, port = str(profile["host"]), int(profile["port"])
            args = [sys.executable, str(RUN_SCRIPT), "--host", host, "--port", str(port)]
            self.proc = subprocess.Popen(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         text=True, bufsize=1, start_new_session=(os.name != "nt"))
            threading.Thread(target=self.read_process, args=(self.proc,), daemon=True).start()
            self.log(f"Iniciando proxy no bind {host}:{port}.")
            return f"Proxy iniciado em {host}:{port}. O IP de bind não garante acesso público."

    def stop(self) -> str:
        with self.lock:
            proc = self.proc
            if proc is None or proc.poll() is not None:
                self.proc = None
                return "O proxy já está parado."
            try:
                if os.name == "nt":
                    proc.terminate()
                else:
                    os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                if os.name == "nt":
                    proc.kill()
                else:
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
            except ProcessLookupError:
                pass
            self.proc = None
            self.log("Proxy parado.")
            return "Proxy parado."

    def close(self) -> None:
        try:
            self.stop()
        except (OSError, subprocess.SubprocessError):
            pass


def validate_profile(raw: object) -> dict[str, object]:
    if not isinstance(raw, dict):
        raise ValueError("Perfil inválido.")
    name = raw.get("name")
    host = raw.get("host")
    port = raw.get("port")
    if not isinstance(name, str) or not name.strip() or len(name) > 40:
        raise ValueError("Informe um nome de perfil (até 40 caracteres).")
    if not isinstance(host, str):
        raise ValueError("IP de escuta inválido.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("Informe um IP IPv4 para escuta, por exemplo 127.0.0.1 ou 0.0.0.0.") from exc
    if address.version != 4:
        raise ValueError("Somente IP IPv4 é aceito pelo launcher atual.")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("A porta deve estar entre 1 e 65535.")
    return {"name": name.strip(), "host": str(address), "port": port}


class Handler(BaseHTTPRequestHandler):
    server_version = "FakherPanel/1.0"

    @property
    def state(self) -> PanelState:
        return self.server.state  # type: ignore[attr-defined,no-any-return]

    def log_message(self, fmt: str, *args: object) -> None:
        self.state.log(fmt % args)

    def send_json(self, status: int, data: object) -> None:
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def authorized(self) -> bool:
        supplied = self.headers.get("X-Panel-Token", "")
        if hmac.compare_digest(supplied, self.server.token):  # type: ignore[attr-defined]
            return True
        self.send_json(401, {"error": "Token inválido ou ausente."})
        return False

    def body_json(self) -> dict[str, object]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Content-Length inválido.") from exc
        if length < 1 or length > MAX_BODY:
            raise ValueError("Corpo da requisição inválido ou grande demais.")
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise ValueError("JSON deve ser um objeto.")
        return data

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            body = PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)
            return
        if not self.authorized():
            return
        if path == "/api/status":
            self.send_json(200, self.state.status())
        elif path == "/api/log":
            with self.state.lock:
                self.send_json(200, {"lines": list(self.state.lines)})
        elif path == "/api/profiles":
            with self.state.lock:
                self.send_json(200, {"profiles": self.state.profiles, "active": self.state.active})
        elif path == "/api/certificate":
            if not CERTIFICATE.is_file():
                self.send_json(404, {"error": "Certificado ainda não criado. Inicie mitmproxy primeiro."})
                return
            try:
                data = CERTIFICATE.read_bytes()
            except OSError as exc:
                self.send_json(500, {"error": f"Não foi possível ler o certificado: {exc}"})
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/x-pem-file")
            self.send_header("Content-Disposition", 'attachment; filename="mitmproxy-ca-cert.pem"')
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_json(404, {"error": "Rota não encontrada."})

    def do_POST(self) -> None:
        if not self.authorized():
            return
        path = urlparse(self.path).path
        try:
            if path == "/api/start":
                msg = self.state.start()
            elif path == "/api/stop":
                msg = self.state.stop()
            elif path == "/api/clear-log":
                with self.state.lock:
                    self.state.lines.clear()
                msg = "Log limpo."
            elif path in ("/api/rebuild", "/api/verify"):
                if self.state.running():
                    raise ValueError("Pare o proxy antes de executar build ou verificação.")
                script = "build_assembly.py" if path.endswith("rebuild") else "verify.py"
                result = subprocess.run([sys.executable, str(ROOT / script)], cwd=ROOT, capture_output=True,
                                        text=True, timeout=120 if script.startswith("build") else 30, check=False)
                output = (result.stdout or "") + (result.stderr or "")
                for line in output.splitlines():
                    self.state.log(line)
                if result.returncode:
                    raise ValueError(f"{script} falhou (código {result.returncode}); veja o log.")
                msg = f"{script} concluído com sucesso."
            else:
                self.send_json(404, {"error": "Rota não encontrada."})
                return
            self.send_json(200, {"message": msg})
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            self.send_json(400, {"error": str(exc)})

    def do_PUT(self) -> None:
        if not self.authorized():
            return
        if urlparse(self.path).path != "/api/profiles":
            self.send_json(404, {"error": "Rota não encontrada."})
            return
        try:
            profile = validate_profile(self.body_json())
            with self.state.lock:
                updated = False
                for index, current in enumerate(self.state.profiles):
                    if current["name"] == profile["name"]:
                        self.state.profiles[index] = profile
                        updated = True
                        break
                if not updated:
                    self.state.profiles.append(profile)
                self.state.active = str(profile["name"])
                self.state.save_profiles()
            self.send_json(200, {"active": self.state.active})
        except (ValueError, OSError) as exc:
            self.send_json(400, {"error": str(exc)})

    def do_DELETE(self) -> None:
        if not self.authorized():
            return
        parsed = urlparse(self.path)
        if parsed.path != "/api/profiles":
            self.send_json(404, {"error": "Rota não encontrada."})
            return
        from urllib.parse import parse_qs
        name = parse_qs(parsed.query).get("name", [""])[0]
        try:
            with self.state.lock:
                if len(self.state.profiles) == 1:
                    raise ValueError("Mantenha pelo menos um perfil.")
                if self.state.running() and self.state.active == name:
                    raise ValueError("Pare o proxy antes de excluir o perfil ativo.")
                original = len(self.state.profiles)
                self.state.profiles = [p for p in self.state.profiles if p["name"] != name]
                if len(self.state.profiles) == original:
                    raise ValueError("Perfil não encontrado.")
                if self.state.active == name:
                    self.state.active = str(self.state.profiles[0]["name"])
                self.state.save_profiles()
            self.send_json(200, {"active": self.state.active})
        except (ValueError, OSError) as exc:
            self.send_json(400, {"error": str(exc)})


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description="Painel web local para controlar o proxy de assembly.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind do painel; em Codespaces use 0.0.0.0")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port precisa estar entre 1 e 65535")
    token = os.environ.get("WEB_PANEL_TOKEN") or secrets.token_urlsafe(24)
    state = PanelState()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    server.state = state  # type: ignore[attr-defined]
    server.token = token  # type: ignore[attr-defined]
    print(f"Painel web: http://{args.host}:{args.port}/", flush=True)
    print(f"Token do painel (não compartilhe): {token}", flush=True)
    print("A porta do painel deve permanecer privada. Em Codespaces, use encaminhamento Private.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        state.close()


if __name__ == "__main__":
    main()
