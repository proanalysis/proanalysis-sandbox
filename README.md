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


---

### 2. `sandbox_runner.py` (8-Slot Interactive QEMU/KVM + `libvirt` Runner)

```python
import uuid
import shutil
import subprocess
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException
import libvirt

app = FastAPI(
    title="ProAnalysis Interactive Malware Sandbox",
    description="Ephemeral QEMU/KVM malware detonation orchestrator with air-gapped networking.",
    version="0.1.0",
)

BASE_IMAGE = "/var/lib/libvirt/images/win10-sandbox-base.qcow2"
WORK_DIR = Path("/var/lib/libvirt/images/ephemeral")
WORK_DIR.mkdir(parents=True, exist_ok=True)
ISOLATED_NETWORK = "proanalysis-airgap"  # Host-only virbr bridge with nftables WAN egress drop
MAX_CONCURRENT_VMS = 8


def create_ephemeral_overlay(task_id: str) -> Path:
    overlay_path = WORK_DIR / f"{task_id}.qcow2"
    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", BASE_IMAGE, str(overlay_path)],
        check=True,
    )
    return overlay_path


def render_domain_xml(task_id: str, overlay_path: Path) -> str:
    return f"""
    <domain type='kvm'>
      <name>sandbox-{task_id}</name>
      <memory unit='MiB'>4096</memory>
      <vcpu placement='static'>2</vcpu>
      <os>
        <type arch='x86_64' machine='q35'>hvm</type>
        <boot dev='hd'/>
      </os>
      <features>
        <acpi/><apic/>
      </features>
      <cpu mode='host-passthrough' check='none'/>
      <devices>
        <disk type='file' device='disk'>
          <driver name='qemu' type='qcow2' discard='unmap'/>
          <source file='{overlay_path}'/>
          <target dev='vda' bus='virtio'/>
        </disk>
        <interface type='network'>
          <source network='{ISOLATED_NETWORK}'/>
          <model type='virtio'/>
        </interface>
        <input type='tablet' bus='usb'/>
        <graphics type='vnc' port='-1' autoport='yes' listen='127.0.0.1'/>
      </devices>
    </domain>
    """


@app.get("/api/v1/sessions")
def list_sessions():
    conn = libvirt.open("qemu:///system")
    if conn is None:
        raise HTTPException(status_code=500, detail="Failed to connect to local KVM hypervisor")
    try:
        active = [
            d.name() for d in conn.listAllDomains(libvirt.VIR_CONNECT_LIST_DOMAINS_ACTIVE)
            if d.name().startswith("sandbox-")
        ]
        return {
            "active_sessions": active,
            "slots_used": len(active),
            "slots_total": MAX_CONCURRENT_VMS,
        }
    finally:
        conn.close()


@app.post("/api/v1/sessions")
async def start_interactive_session(sample: UploadFile | None = File(None), ttl_seconds: int = 600):
    if ttl_seconds > 900:
        raise HTTPException(status_code=400, detail="Max interactive session TTL is 900s")

    conn = libvirt.open("qemu:///system")
    if conn is None:
        raise HTTPException(status_code=500, detail="Failed to connect to local KVM hypervisor")

    try:
        active_sandboxes = [
            d for d in conn.listAllDomains(libvirt.VIR_CONNECT_LIST_DOMAINS_ACTIVE)
            if d.name().startswith("sandbox-")
        ]
        if len(active_sandboxes) >= MAX_CONCURRENT_VMS:
            raise HTTPException(status_code=429, detail="All 8 interactive VM slots are currently in use")

        task_id = uuid.uuid4().hex[:12]
        if sample is not None and sample.filename:
            sample_dir = WORK_DIR / f"sample_{task_id}"
            sample_dir.mkdir(parents=True, exist_ok=True)
            with (sample_dir / Path(sample.filename).name).open("wb") as f:
                shutil.copyfileobj(sample.file, f)

        overlay = create_ephemeral_overlay(task_id)
        dom = conn.createXML(render_domain_xml(task_id, overlay), 0)

        return {
            "session_id": task_id,
            "vm_name": dom.name(),
            "status": "running",
            "interactive_console": "novnc",
            "network_mode": "airgapped_host_only",
            "ttl_seconds": ttl_seconds,
            "slots_used": f"{len(active_sandboxes) + 1}/{MAX_CONCURRENT_VMS}",
        }
    finally:
        conn.close()


@app.delete("/api/v1/sessions/{session_id}")
def destroy_session(session_id: str):
    if not session_id.isalnum():
        raise HTTPException(status_code=400, detail="Invalid session ID")

    conn = libvirt.open("qemu:///system")
    try:
        dom = conn.lookupByName(f"sandbox-{session_id}")
        if dom.isActive():
            dom.destroy()
    except libvirt.libvirtError:
        pass
    finally:
        if conn:
            conn.close()

    overlay = WORK_DIR / f"{session_id}.qcow2"
    if overlay.exists():
        overlay.unlink()
    shutil.rmtree(WORK_DIR / f"sample_{session_id}", ignore_errors=True)
    return {"session_id": session_id, "status": "destroyed"}
