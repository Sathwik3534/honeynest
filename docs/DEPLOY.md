# Deploying HoneyNest

Two kinds of hosts, kept strictly apart:

1. **Platform host** — API, worker, dashboard, Postgres/Timescale, Redis, behind Caddy with
   automatic HTTPS. Holds all tenant data and secrets.
2. **Sensor hosts** — cheap, disposable VMs that attackers are *meant* to reach. They hold
   nothing but one sensor key each and can only talk to the platform's HTTPS endpoint.

Never run sensors on the platform host.

---

## 1. Platform on a small VPS (Caddy + HTTPS)

A 2 vCPU / 4 GB VPS (Ubuntu 24.04 or Debian 12) comfortably handles thousands of events per
second (see [loadtest/RESULTS.md](../loadtest/RESULTS.md)).

### 1.1 Prepare the host

```bash
# Docker Engine + compose plugin (https://docs.docker.com/engine/install/)
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker "$USER"   # re-login afterwards

# Firewall: only SSH (for you) and HTTP/HTTPS (for Caddy)
sudo ufw default deny incoming && sudo ufw allow 22/tcp && sudo ufw allow 80,443/tcp && sudo ufw enable
```

> Docker publishes ports by writing iptables rules that bypass ufw. The production override
> publishes **only Caddy**; Postgres, Redis, the API and the web app stay on Docker's internal
> networks.

Point a DNS record (e.g. `honeynest.example.com`) at the VPS.

### 1.2 Configure

```bash
git clone https://github.com/<you>/honeynest.git && cd honeynest
cp .env.example .env
python3 - <<'EOF' >> .env
import secrets
for k in ("HN_JWT_SECRET", "HN_SENSOR_SECRET_KEY", "POSTGRES_PASSWORD", "REDIS_PASSWORD"):
    print(f"{k}={secrets.token_urlsafe(48)}")
EOF
echo "HN_DOMAIN=honeynest.example.com" >> .env
```

Then edit `.env`: remove the earlier dev values of those four keys, set SMTP
(`HN_SMTP_HOST/PORT/USER/PASSWORD/FROM`, `HN_SMTP_STARTTLS=true`), and optionally
`HN_TELEGRAM_BOT_TOKEN`, `HN_ABUSEIPDB_API_KEY`, Stripe test keys, and `HN_DEMO_MODE=true` if you
want a public demo. The API **refuses to start** with development secrets or insecure cookies
when `HN_ENV=prod`.

Optional GeoIP: put `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` (free MaxMind account) or the
DB-IP Lite equivalents in `./data/geoip/`. Without them events simply have no geo.

### 1.3 Start

```bash
docker compose -f docker-compose.yml -f deploy/docker-compose.prod.yml up -d --build
docker compose -f docker-compose.yml -f deploy/docker-compose.prod.yml ps
```

Caddy obtains a Let's Encrypt certificate on first request
([deploy/Caddyfile](../deploy/Caddyfile)). It routes `/api/*` (including sensor ingestion and the
SSE feed, with buffering disabled) to the API and everything else to the dashboard, and adds HSTS.

Optional demo data: `docker compose … exec api python -m scripts.seed`.

### 1.4 Operations

- **Backups:** `docker compose … exec db pg_dump -U honeynest -Fc honeynest > backup.dump`
  (nightly, copied off-host, restore-tested). Redis holds no durable state.
- **Upgrades:** `git pull && docker compose … up -d --build` (migrations run automatically via the
  `migrate` service before the API starts).
- **Scaling:** raise `WEB_CONCURRENCY` (API processes) and `WORKER_CONCURRENCY` (Celery).
- **Stripe webhooks (test mode):** endpoint `https://<domain>/api/v1/billing/webhook`, events
  `checkout.session.completed`, `customer.subscription.updated`, `customer.subscription.deleted`.
- **Secret rotation:** rotating `HN_JWT_SECRET` signs everyone out; rotating
  `HN_SENSOR_SECRET_KEY` invalidates every sensor key (re-issue from the dashboard).

---

## 2. Sensor hosts

Use a separate cheap VM per sensor (or per small group), in a different account/project from the
platform if your provider allows. Treat it as compromised-by-design.

### 2.1 Move your real SSH off port 22 first

The SSH sensor wants port 22. Move administration elsewhere *before* deploying:

```bash
sudo sed -i 's/^#\?Port .*/Port 22222/' /etc/ssh/sshd_config && sudo systemctl restart ssh
sudo ufw allow 22222/tcp   # then reconnect on 22222 before closing your session
```

### 2.2 Run the sensor

In the dashboard: **Sensors → New sensor**. Copy either the `docker run` one-liner or the compose
snippet (shown once). Both run the sensor as uid 10001 on a read-only filesystem with all
capabilities dropped, `no-new-privileges`, and pid/memory/CPU limits. Prefer the **compose
snippet**: it puts the sensor on a dedicated bridge network with a fixed subnet
(`172.31.250.0/24`, bridge `hn-sensor0`) that the rules below lock down.

```bash
mkdir -p ~/honeynest && cd ~/honeynest && nano docker-compose.yml   # paste the snippet
docker compose up -d && docker compose logs -f
```

Open the honeypot ports in the host firewall (e.g. `sudo ufw allow 22,80,102,502/tcp`). The
sensor shows **online** in the dashboard within 30 seconds.

### 2.3 Lock down sensor egress

Sensors only ever need to reach your platform's HTTPS endpoint. Enforce that at the host so even
a hypothetical escape from the emulation can't be used to attack anyone else. Docker's
`DOCKER-USER` chain is evaluated before Docker's own forwarding rules:

```bash
API_IP=$(dig +short honeynest.example.com | head -n1)
SUBNET=172.31.250.0/24

sudo iptables -I DOCKER-USER 1 -s "$SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
sudo iptables -I DOCKER-USER 2 -s "$SUBNET" -p tcp -d "$API_IP" --dport 443 -j RETURN
sudo iptables -I DOCKER-USER 3 -s "$SUBNET" -p udp --dport 53 -j RETURN   # DNS for the API name
sudo iptables -I DOCKER-USER 4 -s "$SUBNET" -j DROP

# persist across reboots
sudo apt-get install -y iptables-persistent && sudo netfilter-persistent save
```

Verify from inside the container that everything but the API is unreachable:

```bash
docker exec <sensor-container> python -c "import urllib.request as u; u.urlopen('https://example.org', timeout=5)"
# -> fails (timeout). Ingestion keeps working: the sensor stays "online".
```

If the platform's IP changes, update rule 2. (We evaluated isolating sensors on a Docker
`internal` network with an egress relay instead; Docker cannot publish ports from internal
networks, so honeypots would be unreachable. See [DECISIONS.md](DECISIONS.md) D-026.)

### 2.4 Hygiene

- Keep the host patched (`unattended-upgrades`) and the image current
  (`docker compose pull && docker compose up -d`).
- Don't co-locate anything else on sensor hosts; don't reuse their SSH keys elsewhere.
- Set `HN_SSH_HOST_KEY` to a fixed key (PEM) if you want a stable SSH fingerprint across
  restarts.
- If a host misbehaves, destroy it and rotate its sensor key in the dashboard.
- Only expose honeypots on infrastructure you own and are allowed to operate; check your
  provider's acceptable-use policy.
