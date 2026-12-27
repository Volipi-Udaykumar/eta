# Phase 4 — VM processor Stage B plan

**Status:** Read-only Stage B complete; Stage C not started.
**Branch:** `eta-hunt-fixes`.
**Target VM:** `10.115.202.208` (`ubuntu`), existing host.
**Observation:** 2026-12-27 UTC.

## Background commands and logs

| Process | PID | Role | Elapsed / CPU at check | State |
|---|---:|---|---|---|
| **MEASURED** laptop API | 102 | `uvicorn main:app --host 127.0.0.1 --port 8001` | 24h55m / 3:41:15 CPU | Running; untouched |
| **MEASURED** laptop processor | 144 | `amx_processor.py --no-triage` | 24h55m / 3:51:97 CPU | Running; untouched |
| **MEASURED** Ollama | 2494 | `ollama serve` | 6d1h / 1:08:91 CPU | Running; untouched |
| **MEASURED** Pylance PET | 78363 | Python environment server | 17h32m / 0:55:22 CPU | Running; editor support |
| **MEASURED** Pylance helper | 78673 | Pylance language server | 17h32m / 1:36:84 CPU | Running; editor support |

No pytest or `sync_from_vm.py` process was visible. No test, processor, API or Ollama process was stopped.

Recent laptop processor log samples showed successful 30-second polls with zero records. The API log showed normal health and dashboard requests plus no processor restart evidence.

## VM read-only measurements

- **MEASURED:** `python3 --version` returned `Python 3.10.12`.
- **MEASURED:** Memory: 1963 MiB total, 162 MiB used, 530 MiB immediately free, 1620 MiB available. No swap was configured.
- **MEASURED:** Root filesystem: 20 GB, 2.2 GB used, 17 GB available (12% used).
- **MEASURED:** `timedatectl` reported `NTP=yes` and `NTPSynchronized=no`; VM clock observed at `2026-12-27T12:21:19Z`. Clock synchronization is a Stage C blocker until resolved.
- **MEASURED:** VM address was `192.168.89.128/24` on `ens3`. Route to `10.115.202.208` used this VM's `ens3` interface and gateway `192.168.89.1`.
- **MEASURED:** TCP port 22 reached `192.168.89.148` and TCP 8443 reached `192.168.89.148`. The VM can reach the collector over the private network.
- **MEASURED:** The VM also had a public-route address context through `10.115.202.208`; it is the existing jump/VM host, not a newly requested VM.
- **ASSUMED:** “reach the SSH jump host” is satisfied by the VM itself when using an SSH key to `10.115.202.208`; no second jump host role was measured. The VM is not a new public instance in this check.
- **MEASURED:** DNS lookup for `pypi.org` returned no result, and HTTPS to PyPI timed out resolving. External package access is blocked; offline wheels may be required.
- **MEASURED:** `dpkg-query` reported an installed `uctv` 6.15.00 package. No UCT-V unit, process or mirror list was visible, and `/etc/uctv/uctv.conf` was absent. This is package residue/stopped or unconfigured state, not a running agent.
- **MEASURED:** No active UCT-V CLI mirror or mirror process was visible. The VM can be treated as not currently mirrored unless a control-plane refresh contradicts host state.

## Separate Python 3.11+

- **MEASURED:** No `uv`, `python3.11`, `python3.12`, `python3.13` or `python3.14` executable was found.
- **MEASURED:** No deadsnakes source was configured. Ubuntu's package cache has no Python 3.11/3.12 candidates from the configured sources.
- **ASSUMED:** Preferred path is `uv` installed outside the system Python, followed by `uv python install 3.11` and `uv venv --python 3.11 /opt/eta-processor/.venv`. Do not replace `/usr/bin/python3` or remove Ubuntu system Python packages.
- **ASSUMED:** If external HTTPS/DNS remains blocked, copy an already-built wheelhouse from the laptop or use approved internal package mirrors. The exact Python 3.11 source or wheelhouse must be verified before Stage C.

Read-only package-source commands:

```bash
ssh -i "$HOME/Documents/keys/openstack-230.pem" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes ubuntu@10.115.202.208
command -v uv
apt-cache policy python3.11 python3.12
curl -I --max-time 8 https://pypi.org/simple/
getent ahostsv4 pypi.org
```

## Processor runtime dependency subset

The full [requirements.txt](../requirements.txt) is not required to run `amx_processor.py --no-triage`. The proposed laptop-clean-test subset is:

```text
pydantic>=2.10,<3
openai>=1.54,<4
httpx>=0.27,<1
langchain-core>=1.0,<2
langchain-openai>=1.0,<2
langchain-community>=0.4,<1
langsmith>=0.2,<1
faiss-cpu>=1.9,<2
numpy>=1.26,<3
requests>=2.32,<3
```

**MEASURED:** `amx_processor.py` imports `pydantic`, `openai`, `langchain_core`, `eta_prediction`, `eta_service`, `eta_live_store`, `eta_processor_runtime`, `eta_live_session`, and `amx_receiver`. The imported service/prediction/rag closure can pull `httpx`, `langchain-openai`, `langchain-community`, `langsmith`, FAISS and NumPy even when triage is disabled.

**ASSUMED:** Some packages can be pruned further after a laptop clean-environment import test. Do not install `fastapi`, `uvicorn`, `mcp`, `scapy`, `scikit-learn`, or the dashboard UI stack on the processor VM unless another approved service needs them.

## Stage C exact plan: execute only after explicit yes

### 1. Swap file

```bash
sudo -n fallocate -l 2G /swapfile
sudo -n chmod 600 /swapfile
sudo -n mkswap /swapfile
sudo -n swapon /swapfile
printf '/swapfile none swap sw 0 0\n' | sudo -n tee -a /etc/fstab >/dev/null
free -m
swapon --show
```

Rollback:

```bash
sudo -n swapoff /swapfile
sudo -n sed -i '\|/swapfile none swap sw 0 0|d' /etc/fstab
sudo -n rm -f /swapfile
```

### 2. Clock and Python

```bash
sudo -n timedatectl set-ntp true
timedatectl show -p NTP -p NTPSynchronized -p TimeUSec --no-pager
```

If a separate Python 3.11+ installer is permitted and the internet/package source is reachable:

```bash
curl -fsSL https://astral.sh/uv/install.sh | sh
$HOME/.local/bin/uv python install 3.11
$HOME/.local/bin/uv venv --python 3.11 /opt/eta-processor/.venv
/opt/eta-processor/.venv/bin/python --version
```

Do not use `sudo apt remove python3`, `apt remove python3.10`, `update-alternatives` for the system interpreter, or replace `/usr/bin/python3`.

Rollback: stop the processor first, remove only `/opt/eta-processor/.venv` and the opt-in UV binary, and leave system Python unchanged.

### 3. Project and virtual environment

After a laptop clean-environment import/test pass:

```bash
sudo -n install -d -o eta-processor -g eta-processor /opt/eta-processor
sudo -n runuser -u eta-processor -- /opt/eta-processor/.venv/bin/python -m pip install -r /opt/eta-processor/requirements-vm.txt
```

The proposed VM requirements file should contain only the verified runtime subset and a hash-pinned wheelhouse. Until package access or offline wheels are verified, do not run this step.

### 4. Processor service

Use the existing service plan with `--no-triage --interval 10`, a dedicated `eta-processor` non-root user, `Restart=always`, start at boot and a one-hour log rotation policy.

```bash
sudo -n systemctl daemon-reload
sudo -n systemctl enable --now eta-vm-processor.service
systemctl status eta-vm-processor.service --no-pager
sudo -n systemctl is-active eta-vm-processor.service
```

Rollback:

```bash
sudo -n systemctl disable --now eta-vm-processor.service
sudo -n rm -f /etc/systemd/system/eta-vm-processor.service
sudo -n systemctl daemon-reload
```

### 5. 15-minute validation

Record at least:

- CPU percentage
- available memory
- swap used and whether it grows
- poll median/p95/max
- poll errors and interval overruns
- only one processor PID

Start with 10 seconds. Continue only if available memory stays at least 400 MiB, swap use does not grow, and p95 poll time is below 7.5 seconds. If 10 seconds fails, retry with 15 seconds. If 15 seconds fails, stop and resize the VM.

## Stage B gate

**PASS:** VM capacity, disk, private collector ports, no active UCT-V process/mirror and SSH key access.

**FAIL/BLOCKED:** External package/DNS access, clock synchronization, system Python 3.10, no Python 3.11+ or uv, no 2 GB swap until Stage C, and no clean-environment package test yet.

**Stage C:** WAITING FOR EXPLICIT YES. No Stage C command was run.
