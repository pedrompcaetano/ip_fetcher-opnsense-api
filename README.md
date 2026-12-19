# OPNsense API

![CI Build](https://github.com/pedrompcaetano/ip_fetcher-opnsense-api/actions/workflows/ci.yml/badge.svg)
[![SBOM Dependency Graph](https://img.shields.io/badge/SBOM-Dependency%20Graph-blue)](https://github.com/pedrompcaetano/ip_fetcher-opnsense-api/network/dependencies)
[![Vulnerability Scanning](https://img.shields.io/badge/Security-Grype%20Scanned-green)](https://github.com/pedrompcaetano/ip_fetcher-opnsense-api/security/code-scanning)

An abstract, highly lightweight microservice interface designed to communicate with OPNsense firewall and network appliances. Built with C for maximum performance and efficiency, packaged using containerization best practices, and backed by automated Software Supply Chain Security pipelines.

> 🤖 **AI Collaboration Disclosure**  
> This project's container architecture, multi-stage build optimization, static/dynamic linkage strategies, and automated CI/CD pipeline (incorporating Syft SBOM generation and Grype vulnerability scanning) were designed and refined with the assistance of **AI**.

---

## 📐 Project Abstract

The **OPNsense API** service acts as a lightweight bridge for programmatic interactions with OPNsense network management features. The project prioritizes:

1. **Minimal Attack Surface:** Built on Alpine Linux multi-stage builds to produce a clean runtime (~10 MB) stripped of non-essential shell utilities and OS bloat.
2. **Software Supply Chain Integrity:** Automated generation of machine-readable Software Bill of Materials (SBOM) compliant with the CycloneDX specification.
3. **Continuous Security Verification:** Shift-left security model featuring automated vulnerability scanning (CVE checks) on every push and pull request.

---

## 🏗️ Container Architecture

The container workflow uses a multi-stage approach to separate compilation dependencies from runtime execution:

* **Builder Stage (`alpine:3.25`):** Compiles the C binary against headers (`curl-dev`, `cjson-dev`, `libmicrohttpd-dev`) and links required system shared objects.
* **Runtime Stage (`alpine:3.25`):** Installs only essential dynamic runtime libraries (`libcurl`, `cjson`, `libmicrohttpd`, `ca-certificates`) and executes the application binary directly.

---

## 🛡️ CI/CD & Supply Chain Security

The continuous integration pipeline is driven by GitHub Actions and Podman:

1. **Container Build & Test:** Builds the container image via Podman and executes health check verification.
2. **SBOM Generation:** Syft (`anchore/sbom-action`) scans the container image archive and produces a `cyclonedx-json` formatted `sbom.json`.
3. **Vulnerability Scanning:** Grype (`anchore/scan-action`) analyzes the SBOM against up-to-date CVE databases.
4. **Security Reporting:** Results are converted into SARIF format and uploaded directly to GitHub Code Scanning.

---

## 🔍 Verifying SBOM & Security Reports

### 1. Repository Main Page & Native Views
* **Dependency Graph:** View detected components directly under the repository's [Insights → Dependency graph](https://github.com/pedrompcaetano/ip_fetcher-opnsense-api/network/dependencies) tab.
* **Security Findings:** Review identified CVEs and remediation status under the repository's [Security → Code scanning](https://github.com/pedrompcaetano/ip_fetcher-opnsense-api/security/code-scanning) tab.


---

## 🚀 Getting Started

### Local Build with Podman
```bash
# Build the container image
podman build -t opnsense-api:latest .

# Run the application
podman run --rm opnsense-api:latest --help
```

### API & Runtime Notes

- The service listens on port `8000` and exposes only `GET /api/ips`.
- `API_TOKEN` is required at startup (non-empty, up to 255 bytes). Authenticate requests with `?apikey=<API_TOKEN>` or `Authorization: Bearer <API_TOKEN>`.
- Requests are handled serially on a single event loop. Each configured OPNsense host is queried sequentially with a 5 second timeout per host, so one slow or unreachable host delays every request.
- Values in the JSON response are the extracted interface IPs, or error markers such as `Unreachable`, `Not Found`, or `HTTP <code>` for non-2xx upstream responses.

This is meant to be run behind a reverse proxy, using the WIP deployment files in [/quadlet](/quadlet).

## Reverse Proxy / Quadlet Deployment (WIP)

Replace the placeholders before deploying: `your-domain.com` in `quadlet/ip-fetcher.container`, `admin@example.com` in `quadlet/traefik.container`, and `192.0.2.1` in `quadlet/dynamic_configuration.yml`. Copy `quadlet/ip-fetcher.env.example` to `.env` and set real `API_TOKEN` and `OPNSENSE<N>_*` values (`.env` is gitignored).

The units target rootless Podman Quadlet with a user-level `podman.socket`:

```bash
cd quadlet
cp ip-fetcher.env.example .env
chmod 600 .env
# edit .env and the placeholders above

mkdir -p ~/.config/containers/systemd ~/.config/systemd/user
cp *.container *.network *.volume dynamic_configuration.yml .env ~/.config/containers/systemd/
cp *.socket ~/.config/systemd/user/

loginctl enable-linger "$USER"   # keep user units running without a login session
systemctl --user daemon-reload
systemctl --user enable --now podman.socket
systemctl --user enable --now http.socket https.socket
systemctl --user start ip-fetcher.service traefik.service
```

For rootful deployment, install the same files under `/etc/containers/systemd/` (including `.env` and `dynamic_configuration.yml`) and the `.socket` files under `/etc/systemd/system/`, then run the same commands without `--user`.

The API container is only reachable through the shared `public.network`; it does not publish port 8000 on the host. Ports 80/443 are opened by `http.socket`/`https.socket` via Traefik socket activation. If inherited sockets are not supported by your Traefik/Podman setup, replace that wiring with `PublishPort=80:80`, `PublishPort=443:443`, and `PublishPort=443:443/udp` on `traefik.container` and remove the `.socket` files.
