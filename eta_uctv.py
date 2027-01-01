"""Runs eta_uctv_agent.py on the Docker VM that owns a container, over the existing SSH keys."""
import base64, ipaddress, json, os, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VMS = {"172.20.0.0/22": "10.0.1.87", "172.21.0.0/22": "10.0.1.254"}  # container network: its VM


def vm_of(ip):
    try:
        return next((vm for net, vm in VMS.items() if ipaddress.ip_address(ip) in ipaddress.ip_network(net)), None)
    except ValueError:
        return None


class UctvAgent:
    def __init__(self):
        self.key = Path(os.environ.get("ETA_SSH_KEY", "~/Documents/keys/openstack-230.pem")).expanduser()
        self.apps = os.environ.get("ETA_PRECRYPTION_APPS", "all")  # programs in the container: all, or curl only
        self.jump = os.environ.get("ETA_SSH_JUMP", "ubuntu@10.115.202.208")

    def problem(self, ip=None):
        """Why this cannot run, or None."""
        if not self.key.is_file():
            return "The SSH key was not found on this Mac."
        if ip and not vm_of(ip):
            return "This host is not a lab container, so it cannot be collected."
        return None

    def command(self, vm):
        options = ["-i", str(self.key), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                   "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", "-o",
                   f"UserKnownHostsFile={Path.home()}/.ssh/known_hosts {ROOT}/deploy/docker-demo-current-known-hosts"]
        quoted = " ".join("'" + o.replace("'", "'\\''") + "'" for o in options)
        return ["ssh", *options, "-o", f"ProxyCommand=ssh {quoted} -W %h:%p {self.jump}", "ubuntu@" + vm,
                "sudo -n python3 -"]

    def call(self, vm, code):
        try:
            done = subprocess.run(self.command(vm), input=code, capture_output=True, text=True, timeout=200)
            return json.loads(done.stdout.strip().splitlines()[-1])
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"The VM {vm} did not answer in time.") from None
        except (IndexError, ValueError):
            why = (done.stderr.strip().splitlines() or ["no answer"])[-1][:200]
            raise RuntimeError(f"The VM {vm} could not be used: {why}") from None

    def agent(self, ip, action, job=None):
        source = (ROOT / "eta_uctv_agent.py").read_text()
        return self.call(vm_of(ip), f"SOURCE = {base64.b64encode(source.encode()).decode()!r}\n"
                         "import base64\n"
                         "space = {'__name__': 'eta_uctv_agent', 'SOURCE': SOURCE}\n"
                         "exec(compile(base64.b64decode(SOURCE), 'eta_uctv_agent.py', 'exec'), space)\n"
                         f"space['main']({action!r}, {job!r})\n")

    def start(self, rule, seconds, ident, enough=0, client=0):
        """Returns the VM's answer: {'error', 'off'} when it did not start."""
        return self.agent(rule["src_ip"], "start", {"src": rule["src_ip"], "dst": rule["dst_ip"],
                                                    "port": rule["dst_port"], "seconds": seconds, "ident": ident, "apps": self.apps,
                                                    "enough": enough, "client": client})

    def finished(self, ip):
        """True when the VM already stopped it, because there was enough evidence or the connection ended."""
        return self.agent(ip, "status").get("finished") is True

    def stop(self, ip):
        answer = self.agent(ip, "stop")
        if "error" in answer:
            raise RuntimeError(answer["error"])
        return answer
