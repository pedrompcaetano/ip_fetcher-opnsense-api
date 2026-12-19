# AGENTS.md

Single-file C service (`main.c`) exposing OPNsense interface IPs as JSON. Built and shipped only as a container (`Containerfile`); there is no `Makefile`, package manifest, or test suite.

## Build & Verify

- Build the container: `podman build -t opnsense-api:latest .`
- Compile `main.c` directly (same as `Containerfile`): `gcc main.c -o opnsense_api $(pkg-config --cflags --libs libcurl libcjson libmicrohttpd) -pthread`
- Deps on Alpine: `build-base pkgconf curl-dev cjson-dev libmicrohttpd-dev`; runtime needs `libcurl cjson libmicrohttpd ca-certificates`.
- CI (`.github/workflows/ci.yml`) only builds the image, runs a non-asserting `podman run ... /opnsense_api --help || true`, then runs Syft SBOM + Grype scan. The `Containerfile` `ENTRYPOINT` is `/usr/local/bin/opnsense_api`, which ignores argv (no `--help`/CLI parsing) and exits if `API_TOKEN` is unset, so this step proves nothing about the app. Don't rely on it to verify behavior.
- To smoke-test manually, set `API_TOKEN` (optionally plus a host triple) before running the binary or container; with no hosts configured it still starts and returns `{}` for a valid request.

## Runtime Configuration

- `API_TOKEN` is required at startup; it must be non-empty and shorter than 256 bytes, otherwise the process exits.
- Hosts are discovered at startup by scanning `OPNSENSE<N>_*` for `N = 1..64`. A host is loaded only when all of `OPNSENSE<N>_IP`, `OPNSENSE<N>_KEY`, `OPNSENSE<N>_SECRET` are set; `OPNSENSE<N>_INT` is optional and defaults to `vmx0`. Output keys are `fw<N>_public_ip`.
- Port `8000` is hardcoded (`PORT`).
- `.env` is gitignored; deployment expects it via `EnvironmentFile=./.env` next to `quadlet/ip-fetcher.container` (see `quadlet/ip-fetcher.env.example`). Never commit tokens/secrets.

## API Behavior (`main.c`)

- Only `GET /api/ips` is routed; anything else returns 404, non-GET returns 405.
- Auth accepts `?apikey=<API_TOKEN>` or `Authorization: Bearer <API_TOKEN>` (scheme compared case-insensitively, token in constant time); otherwise 401.
- Each request synchronously fetches every configured host's OPNSense API (`/api/interfaces/overview/getInterface/<iface>`) with a 5s timeout, Basic auth, and TLS verification disabled. Upstream fetches run serially on MHD's single event loop.
- Host values are extracted from `message.ipv4.value[0].ipaddr`, stripping `/CIDR`. Non-2xx upstream responses become `HTTP <code>`; transport failures become `Unreachable`; missing fields or JSON parse failures become `Not Found` (`Unconfigured` exists in `fetch_opnsense_ip` but startup filtering makes it unreachable via env config).

## Deployment / CI Notes

- Quadlet files in `quadlet/` are WIP production deployment for Podman + Traefik (`ip-fetcher.container` pulls `ghcr.io/pedrompcaetano/ip-fetcher:latest`, while CI builds locally as `opnsense-api` and push workflow publishes `ip-fetcher`). Treat `quadlet/` as deployment config, not app source; install instructions and placeholders are documented in `README.md`.
- Registry push happens on `main` via `.github/workflows/build-and-push.yml`; Dependabot (`.github/dependabot.yml`) is configured for weekly GitHub Actions updates and repo-root Docker base images (`alpine:3.25`, though the build file is named `Containerfile`). `.github/workflows/dependabot.yml` is a stray duplicate Dependabot config under `workflows/`, not an active Actions workflow.
