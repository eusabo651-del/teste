# Linux e GitHub Codespaces

O projeto tem um painel web Linux que não precisa de Tkinter nem de dependências web extras. O proxy continua usando os pacotes de `requirements.txt`.

## Instalação e execução

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python verify.py
python web_panel.py
```

Abra `http://127.0.0.1:8080` e informe o token impresso no terminal. O token é aleatório em cada execução. Se definir `WEB_PANEL_TOKEN`, mantenha-o secreto. Perfis ficam em `~/.config/fakher-assembly-proxy/profiles.json`.

No Codespaces, execute:

```bash
python web_panel.py --host 0.0.0.0 --port 8080
```

Na aba **Ports**, mantenha a porta `8080` como **Private** e abra o URL encaminhado. O painel mostra status, IP local, inicia/para o proxy, gerencia perfis IPv4 e portas, apresenta logs, permite enviar o arquivo base, reconstrói/verifica o payload, baixa o certificado CA público e gera um perfil `.mobileconfig` para uma rede Wi-Fi.

O perfil `.mobileconfig` inclui o certificado raiz público do mitmproxy e configura proxy manual para o SSID e IPv4 indicados no painel. Inicie o proxy antes de baixar o perfil, informe o IP que o iPhone consegue alcançar (não `0.0.0.0` nem `127.0.0.1`) e o nome exato da rede Wi-Fi. O proxy usa HTTP CONNECT para conexões HTTPS; conforme `run.py`, a inspeção TLS continua limitada aos domínios CDN configurados. Depois da instalação do perfil, habilite a confiança total da CA em **Ajustes → Geral → Sobre → Ajustes de Confiança de Certificados**. A chave privada da CA nunca é servida.

O painel também gera o comando UFW para liberar a porta somente para o IPv4 informado; ele não executa comandos administrativos nem altera o firewall automaticamente.

## Limite do Codespaces

O encaminhamento de porta do Codespaces serve para abrir o painel no navegador; **não fornece ao iPhone um endpoint TCP direto para usar como proxy Wi-Fi**. Para encaminhar o tráfego do telefone, execute o projeto em um computador Linux na mesma rede local ou numa VPS com IP público. Configure o perfil do proxy para `0.0.0.0` somente quando precisar aceitar conexão pela rede, e restrinja essa porta no firewall: o proxy não autentica clientes.

## Certificado e firewall

O mitmproxy cria a CA em `~/.mitmproxy/mitmproxy-ca-cert.pem` após iniciar pela primeira vez. Instale uma CA apenas em dispositivos que você controla e para tráfego autorizado. Nunca compartilhe nem publique a chave privada `mitmproxy-ca.pem`.

Em rede local, limite a porta do proxy ao IP do seu telefone (substitua `IP_DO_TELEFONE`):

```bash
sudo ufw allow from IP_DO_TELEFONE to any port 7777 proto tcp
```

O painel não altera regras do firewall e não requer privilégios de root.

Também é possível iniciar diretamente, sem painel:

```bash
python run.py --host 0.0.0.0 --port 7777
```

`APP.py` continua sendo a interface desktop; `web_panel.py` é o painel web.
