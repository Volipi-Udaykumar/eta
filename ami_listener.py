"""Receive TCP JSON Lines from a normalized AMI exporter."""
import argparse
import asyncio
import hashlib
import json
import logging
from collections import defaultdict
from datetime import timedelta
from importlib import import_module
from ipaddress import ip_address

from pydantic import AwareDatetime, BaseModel, Field, ValidationError, field_validator

from eta_engine import MetadataBatch, MetadataRecord, analyze
from eta_prediction import assess_window
from eta_service import get_service

log = logging.getLogger("ami-listener")


class Flow(BaseModel):
    src_ip: str
    dest_ip: str
    src_port: int = Field(strict=True, ge=0, le=65535)
    dest_port: int = Field(strict=True, ge=0, le=65535)
    protocol: str = Field(min_length=1, max_length=64)
    byte_count: int = Field(strict=True, ge=0)
    timestamp: AwareDatetime
    started_at: AwareDatetime | None = None
    tx_bytes: int | None = Field(default=None, strict=True, ge=0)
    rx_bytes: int | None = Field(default=None, strict=True, ge=0)
    timing_std_dev: float | None = None
    interval_mean: float | None = None
    interval_samples: int | None = None
    record_id: str | None = None

    @field_validator("src_ip", "dest_ip")
    @classmethod
    def normalize_ip(cls, value):
        return str(ip_address(value))


def evaluate_flows(flow_batch: list[dict]) -> None:
    """Bridge enriched delta records into the existing live store and Math/LLM engine."""
    records = []
    windows = defaultdict(set)
    for flow in flow_batch:
        if not {"started_at", "tx_bytes", "rx_bytes"} <= flow.keys():
            log.warning("Skipping assessment: aggregate byte_count cannot supply duration or directional counters")
            continue
        try:
            record = MetadataRecord(
                record_id=flow.get("record_id") or hashlib.sha256(json.dumps(flow, sort_keys=True).encode()).hexdigest(),
                src_ip=flow["src_ip"], dst_ip=flow["dest_ip"], dst_port=flow["dest_port"],
                protocol=flow["protocol"], started_at=flow["started_at"], ended_at=flow["timestamp"],
                tx_bytes=flow["tx_bytes"], rx_bytes=flow["rx_bytes"],
                **{k: flow[k] for k in ("timing_std_dev", "interval_mean", "interval_samples") if k in flow},
            )
        except ValidationError:
            log.warning("Dropped flow with invalid engine metadata")
            continue
        if not record.eta_eligible:
            log.info("Ignored: Unencrypted")
            continue
        records.append(record)
        hour = record.ended_at.replace(minute=0, second=0, microsecond=0)
        windows[record.src_ip, hour].add(record.record_id)
    if not records:
        return
    store = get_service().store
    exporter = "ami-tcp"
    store.ingest(MetadataBatch(exporter_id=exporter, source_kind="live", counter_mode="delta", records=records))
    for (host, hour), ids in windows.items():
        result = analyze(store, host, "live", hour, hour + timedelta(hours=1))
        facts = [fact for row, fact in zip(result.evidence, result.combined_facts[:len(result.evidence)], strict=True)
                 if row.exporter_id == exporter and row.record.record_id in ids]
        log.info("Assessment %s: %s", host, assess_window(facts)["reply"])


class Listener:
    def __init__(self, handler=evaluate_flows):
        self.handler = handler
        self.buffer = []
        self.queue = asyncio.Queue(maxsize=32)
        self.timer = None
        self.closing = False

    def flush(self):
        if self.timer:
            self.timer.cancel()
            self.timer = None
        batch, self.buffer = self.buffer, []
        if batch:
            try:
                self.queue.put_nowait(batch)
            except asyncio.QueueFull:
                log.error("Assessment backlog full: dropped %d flows", len(batch))

    async def receive(self, reader, writer):
        try:
            while line := await reader.readline():
                if self.closing:
                    break
                try:
                    flow = Flow.model_validate_json(line)
                except ValidationError:
                    log.warning("Dropped malformed AMI JSON record")
                    continue
                if not self.buffer:
                    self.timer = asyncio.get_running_loop().call_later(10, self.flush)
                self.buffer.append(flow.model_dump(mode="json", exclude_none=True))
                if len(self.buffer) == 50:
                    self.flush()
        except (ConnectionError, ValueError) as exc:
            log.warning("Closing disconnected or oversized input stream: %s", exc)
        finally:
            writer.close()

    async def work(self):
        while True:
            batch = await self.queue.get()
            try:
                await asyncio.to_thread(self.handler, batch)
            except Exception:
                # Isolate callbacks; failures are reported, not silently retried.
                log.exception("Assessment failed for %d flows (not retried)", len(batch))
            finally:
                self.queue.task_done()


async def serve(host, port, handler):
    listener = Listener(handler)
    async with await asyncio.start_server(listener.receive, host, port, limit=65536) as server:
        log.info("Listening for TCP JSON Lines on %s:%d", host, port)
        worker = asyncio.create_task(listener.work())
        try:
            await server.serve_forever()
        finally:
            server.close()
            listener.closing = True
            listener.flush()
            await listener.queue.join()
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--handler", help="Optional synchronous batch callback: module:function")
    args = parser.parse_args()
    handler = evaluate_flows
    if args.handler:
        module, name = args.handler.split(":", 1)
        handler = getattr(import_module(module), name)
    logging.basicConfig(level=logging.INFO)
    asyncio.run(serve(args.host, args.port, handler))
