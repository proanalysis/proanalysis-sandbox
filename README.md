# ProAnalysis — Open-Source Interactive Malware Analysis Sandbox

[![License: MIT](https://img.shields.io/badge/License-MIT-38bdf8.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-34d399.svg)](#)
[![Hypervisor: QEMU/KVM](https://img.shields.io/badge/Hypervisor-QEMU%2FKVM-f87171.svg)](#)

**ProAnalysis** (`proanalysis.bond`) is a free, community-driven automated and interactive malware detonation platform built on **QEMU/KVM**, **libvirt**, **FastAPI**, and **noVNC**. Security researchers, students, and incident responders can detonate suspicious binaries in ephemeral virtual machines and interact with the guest OS directly in their browser.

---

## Key Features & Safety Architecture

- **Up to 8 Concurrent Interactive Sandboxes:** Spin up isolated Windows/Linux QEMU/KVM guest sessions (`2 vCPU`, `4 GB RAM` per slot) with live **noVNC** browser control and USB tablet pointer synchronization.
- **100% Air-Gapped Host-Only Network:** Every VM attaches to an isolated `libvirt` host-only bridge (`proanalysis-airgap`) with strict host-level `nftables` WAN egress drops and local **INetSim** protocol simulation—zero outbound C2, spam, or abuse traffic ever leaves the server.
- **Ephemeral QCOW2 Copy-on-Write Overlays:** Sub-second disk provisioning from clean golden images; overlays and uploaded samples are permanently destroyed on session expiration or manual reset.
- **Bare-Metal KVM Execution:** Direct `host-passthrough` CPU virtualization without nested-VPS overhead or disk I/O bottlenecks.

---

## Quick Start

```bash
# Install dependencies
pip install fastapi uvicorn libvirt-python python-multipart

# Ensure isolated host-only libvirt network 'proanalysis-airgap' is active
virsh net-start proanalysis-airgap

# Run the orchestrator API
uvicorn sandbox_runner:app --host 127.0.0.1 --port 8080

API Endpoints

    POST /api/v1/sessions — Allocate an interactive VM slot, attach an optional sample, and return VNC/session metadata.

    GET /api/v1/sessions — List active sandbox sessions and current slot capacity (X/8).

    DELETE /api/v1/sessions/{session_id} — Force-terminate a guest domain and wipe its ephemeral QCOW2 overlay.

Infrastructure Partners

    BlueServers — Official Bare-Metal Infrastructure Partner (Sponsor Slot)

    High-performance dedicated bare-metal hosting powering ProAnalysis's Germany KVM sandbox node.

License

Released under the MIT License. Built strictly for defensive security research, malware triage, and educational use.
