"""Authenticated web control panel for the assembly proxy."""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import plistlib
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
PAYLOAD = ROOT / "payload" / "assembly-csharp-patch.gz"
CERTIFICATE = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
PROFILE_FILE = Path.home() / ".config" / "fakher-assembly-proxy" / "profiles.json"
MAX_BODY = 2 * 1024 * 1024
MAX_UPLOAD = 20 * 1024 * 1024

PAGE = r'''<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Fakher Proxy | Linux</title><style>
:root{color-scheme:dark;--bg:#090d14;--card:#111a27;--line:#25364b;--text:#dbe7f5;--muted:#90a4bb;--green:#4ade80}*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at top,#14243a,var(--bg) 55%);color:var(--text);font:15px system-ui,sans-serif}main{max-width:1000px;margin:36px auto;padding:0 18px}h1{font-size:25px;margin:0}header{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px}header p,.muted{color:var(--muted);font-size:13px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:14px}.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px}.card h2{font-size:16px;margin:0 0 14px}.actions{display:flex;gap:9px;align-items:center;flex-wrap:wrap}label{display:block;color:var(--muted);font-size:12px;margin:10px 0 5px}input,select{width:100%;padding:10px;background:#0a111c;color:var(--text);border:1px solid var(--line);border-radius:8px}button,.button{background:#13364a;color:#a7f3ff;border:1px solid #23617a;border-radius:8px;padding:9px 12px;cursor:pointer;text-decoration:none;font:inherit}button.danger{background:#421f2b;border-color:#713342;color:#fecdd3}.status{font-weight:700}.led{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--muted);margin-right:8px}.led.on{background:var(--green);box-shadow:0 0 12px var(--green)}.wide{grid-column:1/-1}pre{height:240px;overflow:auto;white-space:pre-wrap;word-break:break-word;background:#070b11;padding:12px;border-radius:8px;color:#bed0e5;font-size:12px}.notice{border-color:#6b5324;color:#fde68a}.hidden{display:none!important}.tag{font-size:12px;color:var(--muted)}#login{max-width:420px;margin:12vh auto}.split{display:flex;gap:9px}.split>*{flex:1}@media(max-width:600px){main{margin:18px auto}.split{display:block}}
</style></head><body><section id="login" class="card"><h1>Acesso ao painel</h1><p class="muted">Informe o token exibido no terminal ao iniciar.</p><label>Token</label><input id="token" type="password" autocomplete="current-password"><div class="actions" style="margin-top:12px"><button onclick="login()">Entrar</button></div><p id="loginError" class="muted"></p></section><main id="app" class="hidden"><header><div><h1>FAKHER ASSEMBLY PROXY</h1><p>Painel de controle Linux · mitmproxy</p></div><button onclick="logout()">Sair</button></header><div class="grid">
<section class="card"><h2>Status do proxy</h2><p class="status"><span id="led" class="led"></span><span id="proxyStatus">Parado</span></p><div class="tag">IP local: <b id="ip">—</b></div><div class="tag" style="margin-top:6px">Porta: <b id="activePort">—</b></div><div class="actions" style="margin-top:14px"><button onclick="action('/api/start')">Iniciar</button><button class="danger" onclick="action('/api/stop')">Parar</button></div></section>
<section class="card"><h2>Perfil mitmproxy</h2><label>Perfil</label><select id="profiles" onchange="activateProfile()"></select><div class="split"><div><label>Nome</label><input id="profileName" placeholder="Casa"></div><div><label>IP de escuta</label><input id="profileHost" value="127.0.0.1"></div></div><label>Porta</label><input id="profilePort" type="number" min="1" max="65535" value="7777"><div class="actions" style="margin-top:12px"><button onclick="saveProfile()">Salvar/ativar</button><button class="danger" onclick="deleteProfile()">Excluir</button></div><p class="muted">127.0.0.1 limita ao host. 0.0.0.0 escuta em todas as interfaces; restrinja a porta no firewall.</p></section>
<section class="card"><h2>Certificado CA</h2><p id="certStatus" class="tag">Verificando…</p><button id="certDownload" disabled onclick="downloadCertificate()">Baixar certificado PEM</button><p class="muted">A CA só existe depois de iniciar o proxy no host que vai usá-la. O download usa autenticação e oferece somente o certificado público. Depois de instalar no iPhone, habilite confiança total em Ajustes → Geral → Sobre → Ajustes de Confiança de Certificados.</p></section>
<section class="card"><h2>Perfil iPhone (Wi-Fi + proxy)</h2><label>Nome da rede Wi-Fi (SSID)</label><input id="wifiSsid" maxlength="32" placeholder="Nome exato da rede Wi-Fi"><label>IP do proxy alcançável pelo iPhone</label><input id="proxyAddress" inputmode="decimal" placeholder="Ex.: 192.168.1.10"><label>Porta do proxy</label><input id="mobilePort" type="number" min="1" max="65535" value="7777"><div class="actions" style="margin-top:12px"><button onclick="downloadIOSProfile()">Baixar perfil .mobileconfig</button></div><p class="muted">Inclui a CA pública e configura proxy manual para esta rede Wi-Fi. O proxy mitmproxy aceita HTTP e HTTPS (HTTPS via CONNECT); a inspeção TLS continua limitada aos domínios CDN definidos em run.py.</p></section>
<section class="card"><h2>Arquivo base</h2><label>Assembly-CSharp-patch-BASE.bytes</label><input id="sourceFile" type="file" accept=".bytes,application/octet-stream"><div class="actions" style="margin-top:12px"><button onclick="uploadSource()">Enviar arquivo base</button><button onclick="action('/api/rebuild')">Reconstruir payload</button><button onclick="action('/api/verify')">Verificar</button></div><p id="payloadStatus" class="tag">Verificando…</p><p class="muted">Pare o proxy antes de trocar o arquivo; reconstrua o payload depois.</p></section>
<section class="card"><h2>Firewall Linux (UFW)</h2><label>IP do dispositivo autorizado</label><input id="clientIp" inputmode="decimal" placeholder="Ex.: 192.168.1.25"><div class="actions" style="margin-top:12px"><button onclick="firewallCommand()">Gerar comando seguro</button></div><pre id="firewallCommand">O painel não altera regras do firewall; revise e execute o comando manualmente.</pre></section>
<section class="card notice wide"><b>Limite do Codespaces:</b> a porta encaminhada abre o painel no navegador, mas não fornece ao iPhone um endpoint TCP direto para usar como proxy Wi-Fi. Para encaminhar o tráfego do telefone, use um computador Linux na mesma rede ou uma VPS com IP público. Não deixe a porta do proxy aberta para todos.</section>
<section class="card wide"><h2>Log</h2><pre id="log">Carregando…</pre><div class="actions"><button onclick="refreshLog()">Atualizar</button><button onclick="action('/api/clear-log')">Limpar</button></div></section>
</div></main><script>
const $=id=>document.getElementById(id);let auth=sessionStorage.getItem('panelToken')||'',profiles=[];
async function api(path,options={}){options.headers={...(options.headers||{}),'X-Panel-Token':auth};let r=await fetch(path,options),d=await r.json().catch(()=>({error:'Resposta inválida'}));if(!r.ok)throw Error(d.error||`HTTP ${r.status}`);return d}
async function login(){auth=$('token').value.trim();try{await api('/api/status');sessionStorage.setItem('panelToken',auth);$('login').classList.add('hidden');$('app').classList.remove('hidden');await refreshAll()}catch(e){auth='';$('loginError').textContent=e.message}}
function logout(){sessionStorage.removeItem('panelToken');location.reload()}async function action(path){try{let d=await api(path,{method:'POST'});if(d.message)alert(d.message);await refreshAll()}catch(e){alert(e.message)}}
function selected(){return profiles.find(p=>p.name===$('profiles').value)}
async function loadProfiles(){let d=await api('/api/profiles');profiles=d.profiles;let s=$('profiles');s.innerHTML='';profiles.forEach(p=>{let o=document.createElement('option');o.value=p.name;o.textContent=p.name;s.append(o)});s.value=d.active;activateProfile()}
async function saveProfile(){try{let d=await api('/api/profiles',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:$('profileName').value,host:$('profileHost').value,port:Number($('profilePort').value)})});await loadProfiles();$('profiles').value=d.active;activateProfile()}catch(e){alert(e.message)}}
async function deleteProfile(){try{let p=selected();if(p)await api('/api/profiles?name='+encodeURIComponent(p.name),{method:'DELETE'});await loadProfiles()}catch(e){alert(e.message)}}
async function refreshLog(){try{let d=await api('/api/log');$('log').textContent=d.lines.join('')||'Sem registros.';$('log').scrollTop=$('log').scrollHeight}catch(e){$('log').textContent=e.message}}
async function fileDownload(path,filename,method='GET',body=null){let options={method,headers:{'X-Panel-Token':auth}};if(body!==null){options.headers['Content-Type']='application/json';options.body=JSON.stringify(body)}let r=await fetch(path,options);if(!r.ok){let d=await r.json().catch(()=>({error:`HTTP ${r.status}`}));throw Error(d.error||`HTTP ${r.status}`)}let url=URL.createObjectURL(await r.blob()),a=document.createElement('a');a.href=url;a.download=filename;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000)}
async function downloadCertificate(){try{await fileDownload('/api/certificate','mitmproxy-ca-cert.pem')}catch(e){alert(e.message)}}
async function downloadIOSProfile(){try{await fileDownload('/api/profile/ios.mobileconfig','fakher-proxy.mobileconfig','POST',{ssid:$('wifiSsid').value,proxy_server:$('proxyAddress').value,port:Number($('mobilePort').value)});alert('Perfil baixado. Instale-o no iPhone e habilite a confiança da CA.')}catch(e){alert(e.message)}}
async function uploadSource(){let f=$('sourceFile').files[0];if(!f){alert('Selecione um arquivo .bytes primeiro.');return}try{let r=await fetch('/api/source',{method:'POST',headers:{'X-Panel-Token':auth,'Content-Type':'application/octet-stream','X-File-Name':f.name},body:f}),d=await r.json().catch(()=>({error:'Resposta inválida'}));if(!r.ok)throw Error(d.error||`HTTP ${r.status}`);alert(d.message);$('sourceFile').value=''}catch(e){alert(e.message)}}
async function firewallCommand(){try{let d=await api('/api/firewall-command',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({client_ip:$('clientIp').value})});$('firewallCommand').textContent=d.command}catch(e){alert(e.message)}}
function activateProfile(){let p=selected();if(p){$('profileName').value=p.name;$('profileHost').value=p.host;$('profilePort').value=p.port;$('mobilePort').value=p.port}}
async function refreshAll(){try{let d=await api('/api/status');$('proxyStatus').textContent=d.running?'Em execução':'Parado';$('led').classList.toggle('on',d.running);$('ip').textContent=d.ip;$('activePort').textContent=d.port||'—';$('certStatus').textContent=d.certificate.exists?'Certificado público disponível':'CA ausente; inicie o proxy para gerá-la';$('certDownload').disabled=!d.certificate.exists;$('payloadStatus').textContent=d.payload?'Payload encontrado':'Payload ausente; reconstrua-o';await loadProfiles();await refreshLog()}catch(e){$('loginError').textContent=e.message}}
$('token').addEventListener('keydown',e=>{if(e.key==='Enter')login()});if(auth){$('token').value=auth;login()}setInterval(()=>{if(auth&&!$('app').classList.contains('hidden'))refreshAll()},5000);
</script></body></html>'''


def validate_profile(raw: object) -> dict[str, object]:
    if not isinstance(raw, dict):
        raise ValueError("Perfil inválido.")
    name, host, port = raw.get("name"), raw.get("host"), raw.get("port")
    if not isinstance(name, str) or not name.strip() or len(name) > 40:
        raise ValueError("Informe um nome de perfil (até 40 caracteres).")
    if not isinstance(host, str):
        raise ValueError("IP de escuta inválido.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("Informe um IP IPv4, por exemplo 127.0.0.1 ou 0.0.0.0.") from exc
    if address.version != 4:
        raise ValueError("O launcher atual aceita somente IPv4.")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("A porta deve estar entre 1 e 65535.")
    return {"name": name.strip(), "host": str(address), "port": port}


def build_ios_mobileconfig(ssid: object, proxy_server: object, port: object, certificate_der: bytes) -> bytes:
    if not isinstance(ssid, str) or not ssid.strip() or len(ssid.encode("utf-8")) > 32:
        raise ValueError("Informe o SSID exato da rede Wi-Fi (até 32 bytes).")
    if any(ord(char) < 32 or ord(char) == 127 for char in ssid):
        raise ValueError("O SSID não pode conter caracteres de controle.")
    if not isinstance(proxy_server, str):
        raise ValueError("Informe o IPv4 do proxy que o iPhone consegue alcançar.")
    try:
        address = ipaddress.ip_address(proxy_server)
    except ValueError as exc:
        raise ValueError("O endereço do proxy deve ser um IPv4 alcançável pelo iPhone.") from exc
    if address.version != 4 or address.is_unspecified or address.is_loopback or address.is_multicast:
        raise ValueError("Use o IPv4 alcançável do computador/VPS, não 0.0.0.0 nem 127.0.0.1.")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("A porta deve estar entre 1 e 65535.")
    if not certificate_der:
        raise ValueError("O certificado CA está vazio.")

    identifier = f"com.fakher.assemblyproxy.{uuid.uuid4()}"
    ca_payload = {
        "PayloadType": "com.apple.security.root",
        "PayloadVersion": 1,
        "PayloadIdentifier": f"{identifier}.ca",
        "PayloadUUID": str(uuid.uuid4()).upper(),
        "PayloadDisplayName": "Fakher mitmproxy CA",
        "PayloadContent": certificate_der,
    }
    wifi_payload = {
        "PayloadType": "com.apple.wifi.managed",
        "PayloadVersion": 1,
        "PayloadIdentifier": f"{identifier}.wifi",
        "PayloadUUID": str(uuid.uuid4()).upper(),
        "PayloadDisplayName": f"Proxy Wi-Fi ({ssid.strip()})",
        "SSID_STR": ssid.strip(),
        "AutoJoin": True,
        "ProxyType": "Manual",
        "ProxyServer": str(address),
        "ProxyServerPort": port,
    }
    configuration = {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": identifier,
        "PayloadUUID": str(uuid.uuid4()).upper(),
        "PayloadDisplayName": "Fakher Proxy Wi-Fi + CA",
        "PayloadOrganization": "Fakher Assembly Proxy",
        "PayloadRemovalDisallowed": False,
        "PayloadScope": "User",
        "PayloadContent": [ca_payload, wifi_payload],
    }
    return plistlib.dumps(configuration, fmt=plistlib.FMT_XML, sort_keys=False)


class PanelState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.proc: subprocess.Popen[str] | None = None
        self.lines: deque[str] = deque(maxlen=500)
        self.profiles, self.active = self.load_profiles()

    @staticmethod
    def load_profiles() -> tuple[list[dict[str, object]], str]:
        try:
            data = json.loads(PROFILE_FILE.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return [{"name": "Local", "host": "127.0.0.1", "port": 7777}], "Local"
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Não foi possível ler {PROFILE_FILE}: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("profiles"), list):
            raise RuntimeError(f"Arquivo de perfis inválido: {PROFILE_FILE}")
        profiles = [validate_profile(item) for item in data["profiles"]]
        active = data.get("active")
        if not profiles or not isinstance(active, str) or not any(p["name"] == active for p in profiles):
            raise RuntimeError(f"Perfil ativo inválido em {PROFILE_FILE}")
        return profiles, active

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
            profile = next(p for p in self.profiles if p["name"] == self.active)
            return {"running": self.running(), "ip": ip, "port": profile["port"] if self.running() else None,
                    "payload": PAYLOAD.is_file(), "certificate": {"exists": CERTIFICATE.is_file()}, "active": self.active}

    def start(self) -> str:
        with self.lock:
            if self.running():
                raise ValueError("O proxy já está em execução.")
            if not PAYLOAD.is_file():
                raise ValueError("Payload ausente. Reconstrua-o antes de iniciar.")
            profile = next(p for p in self.profiles if p["name"] == self.active)
            args = [sys.executable, str(ROOT / "run.py"), "--host", str(profile["host"]), "--port", str(profile["port"])]
            self.proc = subprocess.Popen(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         text=True, bufsize=1, start_new_session=(os.name != "nt"))
            threading.Thread(target=self.read_process, args=(self.proc,), daemon=True).start()
            self.log(f"Iniciando proxy em {profile['host']}:{profile['port']}.")
            return f"Proxy solicitado em {profile['host']}:{profile['port']}. O bind não garante acesso público."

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
        self.stop()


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

    def send_attachment(self, status: int, filename: str, content_type: str, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def authorized(self) -> bool:
        if hmac.compare_digest(self.headers.get("X-Panel-Token", ""), self.server.token):  # type: ignore[attr-defined]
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
            self.send_attachment(200, "mitmproxy-ca-cert.pem", "application/x-pem-file", data)
        else:
            self.send_json(404, {"error": "Rota não encontrada."})

    def do_POST(self) -> None:
        if not self.authorized():
            return
        path = urlparse(self.path).path
        try:
            if path == "/api/start":
                message = self.state.start()
            elif path == "/api/stop":
                message = self.state.stop()
            elif path == "/api/clear-log":
                with self.state.lock:
                    self.state.lines.clear()
                message = "Log limpo."
            elif path in ("/api/rebuild", "/api/verify"):
                if self.state.running():
                    raise ValueError("Pare o proxy antes de executar build ou verificação.")
                script = "build_assembly.py" if path.endswith("rebuild") else "verify.py"
                result = subprocess.run([sys.executable, str(ROOT / script)], cwd=ROOT, capture_output=True,
                                        text=True, timeout=120 if script.startswith("build") else 30, check=False)
                for line in ((result.stdout or "") + (result.stderr or "")).splitlines():
                    self.state.log(line)
                if result.returncode:
                    raise ValueError(f"{script} falhou (código {result.returncode}); veja o log.")
                message = f"{script} concluído com sucesso."
            elif path == "/api/source":
                if self.state.running():
                    raise ValueError("Pare o proxy antes de trocar o arquivo base.")
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError as exc:
                    raise ValueError("Tamanho do upload inválido.") from exc
                if length < 1 or length > MAX_UPLOAD:
                    raise ValueError("O arquivo deve ter entre 1 byte e 20 MB.")
                data = self.rfile.read(length)
                if len(data) != length:
                    raise ValueError("Upload incompleto.")
                target = ROOT / "source" / "Assembly-CSharp-patch-BASE.bytes"
                temp = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
                try:
                    temp.write_bytes(data)
                    os.replace(temp, target)
                finally:
                    temp.unlink(missing_ok=True)
                message = f"Arquivo base atualizado ({len(data)} bytes). Reconstrua o payload antes de iniciar."
            elif path == "/api/profile/ios.mobileconfig":
                profile = self.body_json()
                try:
                    pem = CERTIFICATE.read_text(encoding="ascii")
                    der = ssl.PEM_cert_to_DER_cert(pem)
                except FileNotFoundError as exc:
                    raise ValueError("Certificado CA ausente. Inicie mitmproxy primeiro.") from exc
                except (OSError, UnicodeError, ValueError) as exc:
                    raise ValueError(f"Não foi possível ler o certificado CA: {exc}") from exc
                content = build_ios_mobileconfig(
                    profile.get("ssid"), profile.get("proxy_server"), profile.get("port"), der
                )
                self.send_attachment(200, "fakher-proxy.mobileconfig", "application/x-apple-aspen-config", content)
                return
            elif path == "/api/firewall-command":
                request = self.body_json()
                raw_client_ip = request.get("client_ip", "")
                if not isinstance(raw_client_ip, str):
                    raise ValueError("Informe o IPv4 do dispositivo autorizado.")
                try:
                    client_ip = ipaddress.ip_address(raw_client_ip)
                except ValueError as exc:
                    raise ValueError("Informe o IPv4 do dispositivo autorizado.") from exc
                if client_ip.version != 4 or client_ip.is_unspecified or client_ip.is_loopback or client_ip.is_multicast:
                    raise ValueError("Informe um IPv4 válido do dispositivo, não um endereço local especial.")
                with self.state.lock:
                    active = next(p for p in self.state.profiles if p["name"] == self.state.active)
                message = f"sudo ufw allow from {client_ip} to any port {active['port']} proto tcp"
                self.send_json(200, {"command": message})
                return
            else:
                self.send_json(404, {"error": "Rota não encontrada."})
                return
            self.send_json(200, {"message": message})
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
                for index, old in enumerate(self.state.profiles):
                    if old["name"] == profile["name"]:
                        self.state.profiles[index] = profile
                        break
                else:
                    self.state.profiles.append(profile)
                self.state.active = str(profile["name"])
                self.state.save_profiles()
            self.send_json(200, {"active": self.state.active})
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})

    def do_DELETE(self) -> None:
        if not self.authorized():
            return
        parsed = urlparse(self.path)
        if parsed.path != "/api/profiles":
            self.send_json(404, {"error": "Rota não encontrada."})
            return
        name = parse_qs(parsed.query).get("name", [""])[0]
        try:
            with self.state.lock:
                if len(self.state.profiles) == 1:
                    raise ValueError("Mantenha pelo menos um perfil.")
                if self.state.running() and self.state.active == name:
                    raise ValueError("Pare o proxy antes de excluir o perfil ativo.")
                remaining = [p for p in self.state.profiles if p["name"] != name]
                if len(remaining) == len(self.state.profiles):
                    raise ValueError("Perfil não encontrado.")
                self.state.profiles = remaining
                if self.state.active == name:
                    self.state.active = str(remaining[0]["name"])
                self.state.save_profiles()
            self.send_json(200, {"active": self.state.active})
        except (ValueError, OSError) as exc:
            self.send_json(400, {"error": str(exc)})


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description="Painel web para controlar o proxy de assembly.")
    parser.add_argument("--host", default="127.0.0.1", help="Em Codespaces, use 0.0.0.0")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port precisa estar entre 1 e 65535")
    state = PanelState()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    server.state = state  # type: ignore[attr-defined]
    server.token = os.environ.get("WEB_PANEL_TOKEN") or secrets.token_urlsafe(24)  # type: ignore[attr-defined]
    print(f"Painel web: http://{args.host}:{args.port}/", flush=True)
    print(f"Token do painel (não compartilhe): {server.token}", flush=True)
    print("Mantenha a porta do painel privada. Use encaminhamento Private no Codespaces.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        state.close()


if __name__ == "__main__":
    main()
