# Snort3 + Ops Layer (IDS with Self-Healing Firewall & Optional Local LLM Advisor)

## Overview

This project is an **ops-focused fork of Snort3**, enhanced with a dedicated **Operations (Ops) Layer**. It transforms Snort3 from a standalone detection engine into a complete, self-healing intrusion detection and response system for small-scale environments.

By combining the high-performance detection of Snort3 with a modern, deterministic enforcement agent and an optional Local LLM advisor, this project provides a "boxed" security solution that is easier to install, operate, and maintain.

### Key Components

- **Snort3 Core**: High-performance **IDS/IPS engine** (this project starts in **passive IDS/SPAN mode**).
- **Ops Layer (`ops/`)**:
  - **Self-Healing Agent**: A deterministic policy engine and `nftables` enforcer.
  - **Automated Installer**: A scripted setup for Snort3 and dependencies (golden path: Ubuntu LTS).
  - **Management Scripts**: Simplified operations, log handling, and safe tuning workflows.
- **Optional Local LLM Advisor**: Provides human-readable insights and tuning recommendations **without sitting in the packet path**.

> Execution authority lives only in `ops/agent` (deterministic policy). The Local LLM never triggers enforcement directly.

---

## Core Design Philosophy (Safe by Design)

1. **Deterministic Enforcement**: All blocking actions are handled by a strict, rule-based policy engine.
2. **Air-Gapped Reasoning**: Local LLMs are advisors only. They recommend; the Ops Layer executes safely.
3. **Low Latency**: Reasoning stays out of the packet path. Packet inspection remains deterministic.
4. **Reversible Actions**: All firewall blocks are temporary and use TTL-based escalation.

---

## Architecture (Snort3 + Ops Layer)

```mermaid
graph TD
  subgraph Network
    Switch[Switch / Router]
  end

  subgraph Snort3_Core
    SPAN[SPAN or Mirror]
    Snort[Snort3]
  end

  subgraph Ops_Layer_Control_Plane
    Collector[Event Collector]
    Policy[Policy Engine]
    Enforcer[Firewall Enforcer]
    nftables[nftables set]
  end

  subgraph Local_LLM_Advisor_Optional
    LLM[Local LLM]
  end

  Switch -->|SPAN| SPAN
  SPAN --> Snort
  Snort -->|alert_json| Collector
  Collector --> Policy
  Policy --> Enforcer
  Enforcer --> nftables

  Collector -.->|Events and optional metrics| LLM
  LLM -.->|Recommendations only| Policy
```

---

## Project Structure

```text
snort3/
├── src/, lua/, cmake/ ... (Original Snort3 Core)
└── ops/
    ├── installer/          # Simple setup & dependency management (Ubuntu LTS golden path)
    ├── agent/              # Deterministic self-healing agent (collector/policy/enforcer)
    ├── config/             # snort.lua templates + profiles
    ├── system/             # systemd units, logrotate, capability guidance
    ├── rules/              # Rule management tooling (profiles, enable/disable lists)
    └── scripts/            # Health checks, validation, ops tools
```

> [!NOTE]
> This repo does not redistribute restricted/commercial rulesets; users fetch them via scripts if required.

---

## Branching Model
- `upstream-master`: tracks upstream Snort3 (no Ops changes).
- `snortops-main`: product branch that adds the `ops/` layer (installer + self-healing agent + optional local LLM advisor).

---

## Roadmap

*   **Phase 1 — The Foundation**: Snort3 + `ops/agent` (deterministic) + `ops/installer`.
*   **Phase 2 — Advisor Integration**: `ops/agent` consumes Local LLM recommendations for safer tuning workflows.
*   **Phase 3 — Management UI**: A lightweight web interface for the Ops layer.

---

## Explicit Non-Goals

- **No inline packet inspection by Local LLM** (never in the packet path).
- **No autonomous permanent blocking** (requires human approval).
- **No redistribution of restricted/commercial rulesets**.
- **No attack traffic generation.**

---

## Status
🚧 **Restructuring phase**: Integrating the `ops/` layer into the Snort3 fork.
