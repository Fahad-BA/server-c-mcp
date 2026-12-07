# server-c-mcp

A Python MCP server for home Server C. It exposes server management tools over SSE, protected by a bearer token, so it can be reached through a Cloudflare Tunnel and added to Poke.

Tools:
- run_command(command): run a bash command, returns stdout, stderr, exit_code
- read_file(path): read a text file
- write_file(path, content): create or overwrite a text file
- docker_status(): list Docker containers and their status
- system_metrics(): CPU, RAM, disk, load, uptime

WARNING: run_command gives full shell access as the user running the service. Use a strong AUTH_TOKEN and a least-privileged service user where possible.

## 1. Clone

```bash
git clone https://github.com/Fahad-BA/server-c-mcp.git
cd server-c-mcp
```

## 2. Virtualenv and dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 3. Configure

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
# paste the output as AUTH_TOKEN in .env
```

## 4. Test locally

```bash
python server.py
# in another terminal:
curl -i http://localhost:8000/sse -H "Authorization: Bearer YOUR_TOKEN" --max-time 3
```

A request without the token returns 401.

## 5. Run 24/7 with systemd

Create `/etc/systemd/system/server-c-mcp.service` (replace `YOUR_USER` and the path):

```ini
[Unit]
Description=Server C MCP server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=YOUR_USER
WorkingDirectory=/home/YOUR_USER/server-c-mcp
EnvironmentFile=/home/YOUR_USER/server-c-mcp/.env
ExecStart=/home/YOUR_USER/server-c-mcp/.venv/bin/python server.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Then enable it:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now server-c-mcp
sudo systemctl status server-c-mcp
journalctl -u server-c-mcp -f
```

If you use docker_status, the service user must be in the `docker` group.

## 6. Cloudflare Tunnel

In Cloudflare Zero Trust, create or reuse a tunnel and add a public hostname, for example `mcp.yourdomain.com`, with service type `HTTP` and URL `http://localhost:8000`. Your public URL is then `https://mcp.yourdomain.com`.

## 7. Add to Poke

1. Go to https://poke.com/integrations/new
2. Choose a custom MCP integration.
3. Server URL: `https://mcp.yourdomain.com/sse`
4. Authentication: Bearer token, value = your AUTH_TOKEN from .env.
5. Save and confirm the five tools appear.
