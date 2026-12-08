# JWT Viewer

> This project is meant as a working example and diagnostic tool for teams building web apps that trust the Twingate Gateway Access Token. Fork it, adapt it, and make it fit your environment. Please use the [issue tracker](../../issues) for bug reports and questions.
>
> This software is provided under the [Apache License 2.0](LICENSE) — without warranty of any kind, express or implied. Use in production environments is at your own discretion and risk. See the license for the full disclaimer of warranties and limitation of liability.
>
> This project was developed with assistance from AI language model tools.

JWT Viewer is a small demo app for [Twingate web-app access](https://www.twingate.com/docs/web-app-access).
Put it behind the Twingate Gateway and open it through the Twingate Client: the page shows
exactly what an upstream app receives.

- The Gateway Access Token (GAT), verified against your tenant's public keys, with every check
  (signature, issuer, audience, expiry, resource id and so on) reported on its own row.
- The decoded JOSE header and claims, with timestamps and clock skew.
- The identity and geo headers the gateway adds (`X-Twingate-User`, `X-Twingate-Groups`,
  `X-Twingate-Geo-*`).
- The full request headers, with the token and other credentials masked.

The raw token is never logged or displayed. The app is stateless and makes one outbound call:
it fetches the signing keys from `https://<network>.<shard>.twingate.com/api/v1/jwk/ec`
(`https://<network>.twingate.com/...` for older tenants without a shard).

## Quickstart

You need a Twingate network with web-app access, a Docker host, and a TLS-terminating reverse
proxy (nginx, Caddy, Traefik or similar) with a certificate the gateway trusts.

1. **Run the container.** On the Docker host:

   ```bash
   curl -O https://raw.githubusercontent.com/bcameron-twingate/webapps-demo-jwt-viewer/main/docker-compose.yml
   # For acme.us1.twingate.com. Older tenants without a shard use TWINGATE_HOST=twingate.com.
   printf 'TWINGATE_NETWORK=acme\nTWINGATE_HOST=us1.twingate.com\n' > .env
   docker compose up -d
   curl http://localhost:8484/healthz
   ```

   `/healthz` reports how many signing keys were loaded.

2. **Put a reverse proxy in front of it.** Proxy `https://jwt.example.com` to
   `http://<docker-host>:8484`, forwarding the `Authorization` and `X-Twingate-*` headers
   unchanged. Firewall port 8484 so only the proxy can reach it.

3. **Publish it through the Twingate Gateway.** Add `jwt.example.com:443` as a web app behind
   the gateway, with upstream TLS verification on, and inject the token as a request header:

   ```text
   Authorization: Bearer {{jwt}}
   ```

   Turn on the identity and geo headers if you want to see them.

4. **Open `https://jwt.example.com` through the Twingate Client.** The page should show
   **VERIFIED**. Copy `resource.id` from the decoded claims, set
   `GAT_EXPECTED_RESOURCE_ID` in `.env` and run `docker compose up -d` again. The `resource_id`
   check then passes only for tokens issued for this app.

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `TWINGATE_NETWORK` | required | Network name: the expected `aud` and the first label of the key URL host |
| `TWINGATE_HOST` | `twingate.com` | Tenant URL after the network name, e.g. `us1.twingate.com`. The expected `iss` is `twingate` either way |
| `GAT_EXPECTED_RESOURCE_ID` | unset | Resource id the token must carry; unset skips the check with a warning |
| `VIEWER_MODE` | `show` | `strict` returns 401 for any request whose token is not verified |
| `JWT_HEADER` | `Authorization` | Header that carries the token |
| `USER_HEADER` / `GROUPS_HEADER` / `GEO_HEADER_PREFIX` | `X-Twingate-User` / `X-Twingate-Groups` / `X-Twingate-Geo-` | Identity and geo headers |
| `PORT` / `BIND` | `8080` / `0.0.0.0` | Listener inside the container |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warning` or `error` |

### Run from source

```bash
python3.12 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
TWINGATE_NETWORK=acme python -m app.server   # http://localhost:8080/
ruff check . && mypy app && pytest
```

Without the gateway in front, the page shows **NOT VERIFIED** at the first check, because no
token is present.

## License

Licensed under the [Apache License 2.0](LICENSE).
