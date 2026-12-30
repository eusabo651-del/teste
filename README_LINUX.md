# Linux e GitHub Codespaces

O projeto pode ser controlado por um painel web Linux sem instalar Tkinter. O painel usa somente a biblioteca padrão do Python; o proxy continua usando as dependências de `requirements.txt`.

## Instalação e execução

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python verify.py
python web_panel.py
```

Abra `http://127.0.0.1:8080` e cole o token impresso no terminal. A porta do painel deve ficar privada. O token muda a cada inicialização; defina `WEB_PANEL_TOKEN` se precisar usar um valor persistente e mantenha-o em segredo. O painel não tem dependências web adicionais.

Para abrir o painel no Codespaces, execute:

```bash
python web_panel.py --host 0.0.0.0 --port 8080
```

No separador **Ports** do Codespaces, mantenha a porta `8080` como **Private** e abra o URL encaminhado. O painel oferece estado, início/paragem do processo proxy, perfis IPv4 com host/porta, logs, reconstrução/verificação do payload e download do certificado CA público. Os perfis ficam em `~/.config/fakher-assembly-proxy/profiles.json`. A chave privada da CA nunca é servida pelo painel.

## Limite importante do Codespaces

O encaminhamento HTTP de portas do Codespaces serve para abrir o painel no navegador; **não é um endpoint TCP de proxy para configurar no Wi-Fi do iPhone**. Assim, iniciar o proxy no Codespaces não faz o tráfego do telefone passar por ele. Para isso, execute o projeto em um computador Linux na mesma rede local (e configure o perfil para `0.0.0.0`) ou em uma VPS com IP público e firewall configurado. Não publique a porta do proxy sem restrição de origem/autenticação: o proxy não fornece autenticação para clientes.

## Certificado e exposição de rede

O mitmproxy gera a CA em `~/.mitmproxy/mitmproxy-ca-cert.pem` após iniciar pela primeira vez. O painel permite baixar somente esse certificado público. Instale uma CA apenas em dispositivos que você controla e para tráfego autorizado. Mantenha a chave `mitmproxy-ca.pem` privada; não a envie nem a publique.

Em rede local, limite no firewall a porta de proxy ao endereço do dispositivo cliente. Exemplo com UFW, substituindo o IP pelo endereço do seu telefone:

```bash
sudo ufw allow from IP_DO_TELEFONE to any port 7777 proto tcp
```

O painel não altera regras do firewall do sistema e não precisa de privilégios de root.

## Inicialização manual do proxy

O painel inicia o mesmo `run.py` usado no projeto. Também é possível executar diretamente:

```bash
python run.py --host 0.0.0.0 --port 7777
```

O `APP.py` continua sendo a interface desktop; o painel web é `web_panel.py`.
