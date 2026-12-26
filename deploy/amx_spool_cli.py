"""Return a bounded active-window spool snapshot over authenticated SSH."""
import json
import sys

from amx_receiver import FlowSpooler


def main():
    request = json.load(sys.stdin)
    spool = FlowSpooler("/var/lib/eta-amx/spool.sqlite", exporter="192.168.89.199")
    if request["operation"] == "snapshot":
        now, rows = spool.active_window()
        result = {"now": now, "records": [[key, generation, revision, seen, body.decode("utf-8")]
                                          for key, generation, revision, seen, body in rows]}
    elif request["operation"] == "mark":
        spool.mark_llm_processed(request["sessions"])
        result = {"marked": True}
    else:
        raise ValueError("unsupported operation")
    json.dump(result, sys.stdout, separators=(",", ":"), allow_nan=False)


if __name__ == "__main__":
    main()
