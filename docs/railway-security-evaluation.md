# OpenSandbox on Railway.com — Security & Feasibility Evaluation

## 1. Can OpenSandbox Run on Railway?

**Short answer: Partially — with significant caveats around sandbox isolation.**

Railway.com is a container-based PaaS. OpenSandbox's server (FastAPI) and
ingress gateway can run on Railway as ordinary services. However, the core
value of OpenSandbox — dynamically creating and managing *nested* sandbox
containers — conflicts with Railway's execution model in several ways:

| Concern | Detail |
|---|---|
| **Docker socket** | OpenSandbox's Docker runtime requires `/var/run/docker.sock` bind-mounted into the server container. Railway does **not** expose the host Docker socket to user containers. |
| **Privileged capabilities** | The egress sidecar needs `CAP_NET_ADMIN` for iptables/nftables. Railway containers run with a restricted capability set and do not allow `--cap-add`. |
| **Firecracker isolation** | Railway runs containers inside Firecracker microVMs. Nesting Docker-in-Docker or running privileged operations inside a microVM is not supported. |
| **Kubernetes runtime** | OpenSandbox's Kubernetes operator expects direct access to the K8s API server. Railway does not expose its underlying Kubernetes control plane. |

### What *can* work

- **OpenSandbox server as an API frontend** deployed on Railway, talking to
  a *remote* Docker host or Kubernetes cluster that actually runs the
  sandboxes. The `DOCKER_HOST` env var can point to a remote Docker API
  over TLS.
- **SDKs and code-interpreter clients** running on Railway, connecting to
  an OpenSandbox server hosted elsewhere.
- **Railway as the "outer shell"** hosting your application, with
  OpenSandbox sandboxes running on dedicated infrastructure (a VM, bare-metal
  server, or managed Kubernetes cluster) that the Railway service calls into.

---

## 2. Network Isolation: Railway's Model

Railway provides project-and-environment-scoped private networking via a
**WireGuard mesh**:

- Every service gets an internal DNS name (`<service>.railway.internal`).
- All inter-service traffic is encrypted (ChaCha20 / Curve25519 / BLAKE2s).
- Services in **different projects** or **different environments** within the
  same project **cannot** communicate over the private network.
- IPv4 + IPv6 dual-stack for new environments; legacy environments are
  IPv6-only.

### What Railway does *not* provide

| Missing capability | Impact |
|---|---|
| **Per-service firewall rules** | You cannot restrict *which* services inside a project/environment can talk to each other. All services in the same env can reach all other services. |
| **Egress filtering** | Railway has no built-in outbound firewall. A compromised service can make arbitrary outbound connections. |
| **WAF / L7 firewall** | No native WAF. Must front with Cloudflare or similar. |
| **Network policies** | No Kubernetes-style `NetworkPolicy` objects. |
| **Service-level RBAC** | No way to say "service A may connect to service B but not service C." |

---

## 3. Lateral Movement Risk Assessment

**Lateral movement** = an attacker who compromises one service using that
foothold to reach other services, databases, or internal APIs.

### 3.1 Railway-only (no OpenSandbox)

| Vector | Risk | Mitigation |
|---|---|---|
| **Flat private network** | HIGH — any service can reach any other service's ports within the same environment. | Separate sensitive services (databases) into different Railway projects. Use auth on every internal endpoint. |
| **Shared env vars** | MEDIUM — Railway Variables are scoped per service, but a compromised service can leak its own credentials. | Use distinct credentials per service. Rotate secrets. |
| **Outbound exfiltration** | HIGH — no egress controls. A compromised service can call out to attacker infrastructure. | Front with Cloudflare; implement application-level egress monitoring. |
| **Container escape** | LOW — Firecracker microVM isolation provides strong boundaries. | Railway's infrastructure handles this. |

### 3.2 OpenSandbox on external infra, called from Railway

| Vector | Risk | Mitigation |
|---|---|---|
| **Sandbox-to-sandbox** | LOW — OpenSandbox uses Docker bridge networks (isolated per sandbox) + egress sidecar with default-deny. | Enable `dns+nft` egress mode. Restrict allowed domains. |
| **Sandbox-to-host** | LOW-MEDIUM — Capabilities are dropped (`NET_ADMIN`, `SYS_ADMIN`, `SYS_PTRACE`, etc.), `no_new_privileges=true`, optional AppArmor/seccomp. | Use full seccomp profile + AppArmor. Restrict Docker socket access. |
| **Sandbox-to-other-services** | LOW — Bridge networking isolates each sandbox. The egress sidecar can deny `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` to block RFC 1918 access entirely. | Add private IP ranges to egress deny rules. |
| **Railway-to-sandbox API** | MEDIUM — The OpenSandbox API needs to be reachable. | Use API key auth (`OPEN-SANDBOX-API-KEY`), TLS, and IP allowlisting on the sandbox host. |

---

## 4. Recommended Architecture

```
┌─────────────────────────────────────────────────────┐
│                   Railway.com                        │
│                                                      │
│  ┌──────────┐   WireGuard   ┌──────────────────┐   │
│  │ Your App │◄─────────────►│ OpenSandbox SDK   │   │
│  │ (API)    │               │ (client library)  │   │
│  └──────────┘               └────────┬─────────┘   │
│                                      │ HTTPS        │
└──────────────────────────────────────┼──────────────┘
                                       │
                              ┌────────▼──────────┐
                              │ OpenSandbox Server │
                              │  (external VM/K8s) │
                              │                    │
                              │  ┌──────────────┐  │
                              │  │ Sandbox A    │  │
                              │  │ ┌──────────┐ │  │
                              │  │ │ egress   │ │  │
                              │  │ │ sidecar  │ │  │
                              │  │ └──────────┘ │  │
                              │  └──────────────┘  │
                              │  ┌──────────────┐  │
                              │  │ Sandbox B    │  │
                              │  └──────────────┘  │
                              └────────────────────┘
```

### Key design decisions

1. **Do not run sandbox containers on Railway.** Railway's isolation model
   (Firecracker microVMs) does not permit the privileged operations
   OpenSandbox needs.

2. **Host OpenSandbox on dedicated infrastructure** — a VM with Docker, or a
   Kubernetes cluster. This gives you full control over networking,
   capabilities, and kernel features (nftables, iptables, seccomp).

3. **Use the egress sidecar in `dns+nft` mode** for every sandbox:
   - Default deny all outbound.
   - Allowlist only the domains the sandbox needs (e.g., `*.pypi.org`,
     `*.npmjs.org`).
   - Explicitly deny private IP ranges to prevent lateral access to
     co-located services.

4. **Harden each sandbox container**:
   - `drop_capabilities` (already configured in `example.config.toml`).
   - `no_new_privileges = true`.
   - `pids_limit = 512` (fork bomb protection).
   - Apply a restrictive seccomp profile.
   - Consider read-only root filesystem.

5. **Authenticate the Railway→OpenSandbox link**:
   - Enable `api_key` in `server/example.config.toml`.
   - Use TLS between Railway and the OpenSandbox server.
   - If possible, restrict source IPs to Railway's egress ranges.

6. **Isolate the database**: If you have a database on Railway, put it in a
   separate Railway project so sandbox infrastructure has no path to it via
   the private network.

---

## 5. OpenSandbox's Built-in Lateral Movement Prevention

OpenSandbox provides multiple layers that directly address lateral access:

| Layer | Mechanism | Config |
|---|---|---|
| **Network namespace** | Each sandbox gets its own network namespace via Docker bridge mode. Sandboxes cannot see each other's traffic. | `network_mode = "bridge"` |
| **Egress sidecar (DNS)** | DNS proxy returns NXDOMAIN for non-allowlisted domains, preventing resolution of internal hostnames. | `OPENSANDBOX_EGRESS_MODE=dns` |
| **Egress sidecar (nftables)** | IP-level default-deny with dynamic allowlists. Even if an attacker hardcodes IPs, packets are dropped. | `OPENSANDBOX_EGRESS_MODE=dns+nft` |
| **Private IP deny** | Egress rules can explicitly deny `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` — blocking all RFC 1918 lateral access. | Egress policy rules |
| **DoH/DoT blocking** | Prevents sandboxes from bypassing the DNS proxy via DNS-over-HTTPS or DNS-over-TLS. | `OPENSANDBOX_EGRESS_BLOCK_DOH_443=true` |
| **Capability dropping** | Removes `NET_ADMIN`, `NET_RAW`, `SYS_ADMIN`, `SYS_PTRACE`, etc. from sandbox containers. | `drop_capabilities` in config |
| **No privilege escalation** | `no_new_privileges=true` prevents setuid binaries from elevating. | Config default |
| **Process limits** | `pids_limit=512` prevents resource exhaustion via fork bombs. | Config default |

---

## 6. Summary

| Question | Answer |
|---|---|
| Can OpenSandbox run entirely on Railway? | **No** — Railway lacks Docker socket access, privileged capabilities, and nested container support. |
| Can OpenSandbox's API/SDK run on Railway? | **Yes** — as a client calling an external OpenSandbox server. |
| Does Railway prevent lateral movement between services? | **Partially** — project/environment isolation is strong, but within an environment all services can reach each other. No egress filtering. |
| Does OpenSandbox prevent lateral movement between sandboxes? | **Yes** — via network namespace isolation, egress sidecar (DNS+nftables), capability dropping, and private IP deny rules. |
| Best architecture? | Railway for your app + SDK; dedicated VM/K8s for OpenSandbox server and sandbox containers, with egress sidecar in `dns+nft` mode and private IP ranges denied. |
