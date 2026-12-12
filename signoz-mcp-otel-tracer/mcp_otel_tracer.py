#!/usr/bin/env python3
"""
mcp_otel_tracer.py

Zero-dependency Python 3 OpenTelemetry (OTLP/JSON) tracer and latency histogram
instrumentation layer for Model Context Protocol (MCP) JSON-RPC 2.0 servers.

Companion code for the SigNoz Technical Writer Program pitch:
"Instrumenting Model Context Protocol (MCP) Servers with OpenTelemetry Traces
and Latency Histograms"

Capabilities:
  1. Spec-compliant OTLP/HTTP JSON (`v1/traces` resourceSpans & `v1/metrics`
     resourceMetrics) serializer compatible with SigNoz / OpenTelemetry Collector.
  2. W3C Trace Context (`traceparent`) extraction from MCP `params._meta.traceparent`
     for end-to-end parent/child span propagation from LLM host -> MCP server -> tool.
  3. Per-tool latency histograms with explicit OTel bucket boundaries and p50/p95/p99
     calculation, plus structured error attributes and exception span events.
  4. Built-in `--selftest` that spins up an in-process loopback OTLP HTTP receiver,
     drives a realistic 60-request MCP workload, verifies wire transmission and schema
     invariants, and prints a reproducible Markdown latency table.

Usage:
  python3 mcp_otel_tracer.py --selftest
  python3 mcp_otel_tracer.py --selftest --json
  python3 mcp_otel_tracer.py --otlp-endpoint http://localhost:4318
"""

from __future__ import annotations

import argparse
import http.server
import json
import math
import random
import re
import secrets
import socketserver
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

TRACEPARENT_RE = re.compile(
    r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$"
)

# Standard OTLP StatusCode enum integers (opentelemetry.proto.trace.v1.Status)
STATUS_CODE_UNSET = 0
STATUS_CODE_OK = 1
STATUS_CODE_ERROR = 2

# Standard OTLP SpanKind enum integers
SPAN_KIND_INTERNAL = 1
SPAN_KIND_SERVER = 2
SPAN_KIND_CLIENT = 3

# Explicit latency histogram buckets in milliseconds
LATENCY_BUCKETS_MS = [2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0]


def _otlp_any_value(val: Any) -> Dict[str, Any]:
    """Encode a Python scalar into OTLP JSON AnyValue."""
    if isinstance(val, bool):
        return {"boolValue": val}
    if isinstance(val, int):
        return {"intValue": str(val)}
    if isinstance(val, float):
        return {"doubleValue": val}
    return {"stringValue": str(val)}


def _encode_attributes(attrs: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [{"key": k, "value": _otlp_any_value(v)} for k, v in attrs.items() if v is not None]


def parse_traceparent(header: Optional[str]) -> Optional[Tuple[str, str]]:
    """Extract (trace_id, parent_span_id) from a W3C traceparent string."""
    if not header or not isinstance(header, str):
        return None
    m = TRACEPARENT_RE.match(header.strip().lower())
    if not m:
        return None
    _version, trace_id, parent_span_id, _flags = m.groups()
    if trace_id == "0" * 32 or parent_span_id == "0" * 16:
        return None
    return trace_id, parent_span_id


@dataclass
class SpanRecord:
    trace_id: str
    span_id: str
    parent_span_id: Optional[str]
    name: str
    kind: int
    start_time_ns: int
    end_time_ns: int = 0
    attributes: Dict[str, Any] = field(default_factory=dict)
    events: List[Dict[str, Any]] = field(default_factory=list)
    status_code: int = STATUS_CODE_OK
    status_message: str = ""

    @property
    def duration_ms(self) -> float:
        return max(0.0, (self.end_time_ns - self.start_time_ns) / 1_000_000.0)

    def add_event(self, name: str, attributes: Optional[Dict[str, Any]] = None) -> None:
        self.events.append(
            {
                "timeUnixNano": str(time.time_ns()),
                "name": name,
                "attributes": _encode_attributes(attributes or {}),
            }
        )

    def to_otlp_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "name": self.name,
            "kind": self.kind,
            "startTimeUnixNano": str(self.start_time_ns),
            "endTimeUnixNano": str(self.end_time_ns),
            "attributes": _encode_attributes(self.attributes),
            "events": self.events,
            "status": {
                "code": self.status_code,
                **({"message": self.status_message} if self.status_message else {}),
            },
        }
        if self.parent_span_id:
            payload["parentSpanId"] = self.parent_span_id
        return payload


class LatencyHistogram:
    """Thread-safe explicit-bucket latency histogram emitting OTLP HistogramDataPoint."""

    def __init__(self, bounds_ms: List[float] = LATENCY_BUCKETS_MS) -> None:
        self.bounds = list(bounds_ms)
        self.samples: List[float] = []
        self.bucket_counts: List[int] = [0] * (len(self.bounds) + 1)
        self.error_count: int = 0
        self.start_time_ns: int = time.time_ns()

    def observe(self, duration_ms: float, is_error: bool = False) -> None:
        self.samples.append(duration_ms)
        if is_error:
            self.error_count += 1
        placed = False
        for idx, bound in enumerate(self.bounds):
            if duration_ms <= bound:
                self.bucket_counts[idx] += 1
                placed = True
                break
        if not placed:
            self.bucket_counts[-1] += 1

    def percentile(self, p: float) -> float:
        if not self.samples:
            return 0.0
        ordered = sorted(self.samples)
        if len(ordered) == 1:
            return ordered[0]
        rank = (p / 100.0) * (len(ordered) - 1)
        lo = math.floor(rank)
        hi = math.ceil(rank)
        frac = rank - lo
        return ordered[lo] * (1.0 - frac) + ordered[hi] * frac

    def summary(self) -> Dict[str, Any]:
        count = len(self.samples)
        return {
            "count": count,
            "errors": self.error_count,
            "errorRatePct": round((self.error_count / count) * 100.0, 2) if count else 0.0,
            "minMs": round(min(self.samples), 3) if count else 0.0,
            "p50Ms": round(self.percentile(50), 3),
            "p95Ms": round(self.percentile(95), 3),
            "p99Ms": round(self.percentile(99), 3),
            "maxMs": round(max(self.samples), 3) if count else 0.0,
            "sumMs": round(sum(self.samples), 3),
            "bucketCounts": list(self.bucket_counts),
        }

    def to_otlp_datapoint(self, attributes: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "attributes": _encode_attributes(attributes),
            "startTimeUnixNano": str(self.start_time_ns),
            "timeUnixNano": str(time.time_ns()),
            "count": str(len(self.samples)),
            "sum": round(sum(self.samples), 4),
            "min": round(min(self.samples), 4) if self.samples else 0.0,
            "max": round(max(self.samples), 4) if self.samples else 0.0,
            "explicitBounds": list(self.bounds),
            "bucketCounts": [str(c) for c in self.bucket_counts],
        }


class OtlpJsonTracer:
    """Lightweight OTLP/HTTP JSON tracer & metrics exporter for SigNoz / OTel Collector."""

    def __init__(
        self,
        service_name: str = "mcp-analytics-server",
        service_version: str = "1.2.0",
        environment: str = "production",
        otlp_base_url: Optional[str] = None,
    ) -> None:
        self.service_name = service_name
        self.service_version = service_version
        self.environment = environment
        self.otlp_base_url = otlp_base_url.rstrip("/") if otlp_base_url else None
        self.spans: List[SpanRecord] = []
        self.histograms: Dict[str, LatencyHistogram] = {}
        self._lock = threading.Lock()

    def resource_attributes(self) -> Dict[str, Any]:
        return {
            "service.name": self.service_name,
            "service.version": self.service_version,
            "deployment.environment.name": self.environment,
            "telemetry.sdk.name": "mcp-otel-tracer",
            "telemetry.sdk.language": "python",
            "telemetry.sdk.version": "1.0.0",
        }

    def start_span(
        self,
        name: str,
        *,
        kind: int = SPAN_KIND_SERVER,
        trace_id: Optional[str] = None,
        parent_span_id: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> SpanRecord:
        return SpanRecord(
            trace_id=trace_id or secrets.token_hex(16),
            span_id=secrets.token_hex(8),
            parent_span_id=parent_span_id,
            name=name,
            kind=kind,
            start_time_ns=time.time_ns(),
            attributes=dict(attributes or {}),
        )

    def end_span(self, span: SpanRecord, metric_key: Optional[str] = None) -> None:
        span.end_time_ns = max(span.start_time_ns + 1, time.time_ns())
        with self._lock:
            self.spans.append(span)
            if metric_key:
                hist = self.histograms.setdefault(metric_key, LatencyHistogram())
                hist.observe(span.duration_ms, is_error=(span.status_code == STATUS_CODE_ERROR))

    def build_resource_spans_payload(self) -> Dict[str, Any]:
        with self._lock:
            encoded_spans = [s.to_otlp_dict() for s in self.spans]
        return {
            "resourceSpans": [
                {
                    "resource": {"attributes": _encode_attributes(self.resource_attributes())},
                    "scopeSpans": [
                        {
                            "scope": {"name": "mcp.otel.tracer", "version": "1.0.0"},
                            "spans": encoded_spans,
                        }
                    ],
                }
            ]
        }

    def build_resource_metrics_payload(self) -> Dict[str, Any]:
        with self._lock:
            datapoints = [
                hist.to_otlp_datapoint({"mcp.tool.name": key, "rpc.system": "jsonrpc"})
                for key, hist in sorted(self.histograms.items())
            ]
        return {
            "resourceMetrics": [
                {
                    "resource": {"attributes": _encode_attributes(self.resource_attributes())},
                    "scopeMetrics": [
                        {
                            "scope": {"name": "mcp.otel.tracer", "version": "1.0.0"},
                            "metrics": [
                                {
                                    "name": "mcp.server.tool.duration",
                                    "description": "Duration of MCP JSON-RPC tool invocations",
                                    "unit": "ms",
                                    "histogram": {
                                        "aggregationTemporality": 2,  # CUMULATIVE
                                        "dataPoints": datapoints,
                                    },
                                }
                            ],
                        }
                    ],
                }
            ]
        }

    def flush_http(self, timeout_sec: float = 3.0) -> Dict[str, Any]:
        if not self.otlp_base_url:
            return {"exported": False, "reason": "no_endpoint"}
        results: Dict[str, Any] = {"exported": True}
        for path_suffix, payload in (
            ("/v1/traces", self.build_resource_spans_payload()),
            ("/v1/metrics", self.build_resource_metrics_payload()),
        ):
            url = f"{self.otlp_base_url}{path_suffix}"
            body = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                results[path_suffix] = {"status": resp.status, "bytesSent": len(body)}
        return results


class InstrumentedMcpServer:
    """Minimal in-process MCP JSON-RPC 2.0 server wrapped with OTLP trace + histogram spans."""

    def __init__(self, tracer: OtlpJsonTracer, session_id: str = "sess-demo-001") -> None:
        self.tracer = tracer
        self.session_id = session_id
        self._tools: Dict[str, Tuple[str, Callable[[Dict[str, Any]], Dict[str, Any]]]] = {}

    def register_tool(
        self, name: str, description: str, handler: Callable[[Dict[str, Any]], Dict[str, Any]]
    ) -> None:
        self._tools[name] = (description, handler)

    def handle_jsonrpc(self, raw_request: Dict[str, Any]) -> Dict[str, Any]:
        req_id = raw_request.get("id")
        method = str(raw_request.get("method", "unknown"))
        params = raw_request.get("params") or {}
        meta = params.get("_meta") if isinstance(params, dict) else {}
        traceparent = meta.get("traceparent") if isinstance(meta, dict) else None
        parsed_ctx = parse_traceparent(traceparent)

        trace_id = parsed_ctx[0] if parsed_ctx else None
        parent_span_id = parsed_ctx[1] if parsed_ctx else None
        payload_bytes = len(json.dumps(raw_request).encode("utf-8"))

        tool_name = params.get("name") if method == "tools/call" and isinstance(params, dict) else None
        span_name = f"mcp.tools/call {tool_name}" if tool_name else f"mcp.{method}"

        root_span = self.tracer.start_span(
            span_name,
            kind=SPAN_KIND_SERVER,
            trace_id=trace_id,
            parent_span_id=parent_span_id,
            attributes={
                "rpc.system": "jsonrpc",
                "rpc.jsonrpc.version": "2.0",
                "rpc.method": method,
                "mcp.method.name": method,
                "mcp.session.id": self.session_id,
                "mcp.request.id": str(req_id),
                "mcp.payload.bytes": payload_bytes,
                "mcp.tool.name": tool_name,
                "mcp.traceparent.propagated": parsed_ctx is not None,
            },
        )

        metric_key = tool_name if tool_name else f"__rpc__.{method}"
        try:
            if method == "initialize":
                result = {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": {"name": self.tracer.service_name, "version": self.tracer.service_version},
                    "capabilities": {"tools": {"listChanged": False}},
                }
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "tools/list":
                result = {
                    "tools": [
                        {"name": n, "description": desc} for n, (desc, _) in sorted(self._tools.items())
                    ]
                }
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "tools/call":
                if not tool_name or tool_name not in self._tools:
                    root_span.status_code = STATUS_CODE_ERROR
                    root_span.status_message = f"Unknown tool: {tool_name}"
                    root_span.attributes["error.type"] = "ToolNotFoundError"
                    root_span.attributes["rpc.jsonrpc.error_code"] = -32602
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
                    }

                _, handler = self._tools[tool_name]
                arguments = params.get("arguments") or {}

                # Child internal span isolates actual handler execution from JSON-RPC framing
                exec_span = self.tracer.start_span(
                    f"tool.exec {tool_name}",
                    kind=SPAN_KIND_INTERNAL,
                    trace_id=root_span.trace_id,
                    parent_span_id=root_span.span_id,
                    attributes={"mcp.tool.name": tool_name, "mcp.arg.keys": ",".join(sorted(arguments.keys()))},
                )
                try:
                    output = handler(arguments)
                    exec_span.attributes["mcp.tool.is_error"] = False
                    root_span.attributes["mcp.tool.is_error"] = False
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(output)}],
                            "isError": False,
                        },
                    }
                except Exception as exc:  # noqa: BLE001 - intentional tool error capture
                    err_type = type(exc).__name__
                    exec_span.status_code = STATUS_CODE_ERROR
                    exec_span.status_message = str(exc)
                    exec_span.attributes["error.type"] = err_type
                    exec_span.attributes["mcp.tool.is_error"] = True
                    exec_span.add_event(
                        "exception",
                        {"exception.type": err_type, "exception.message": str(exc)},
                    )
                    root_span.status_code = STATUS_CODE_ERROR
                    root_span.status_message = str(exc)
                    root_span.attributes["error.type"] = err_type
                    root_span.attributes["mcp.tool.is_error"] = True
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": f"Error: {exc}"}],
                            "isError": True,
                        },
                    }
                finally:
                    self.tracer.end_span(exec_span)

            root_span.status_code = STATUS_CODE_ERROR
            root_span.status_message = f"Method not found: {method}"
            root_span.attributes["error.type"] = "MethodNotFoundError"
            root_span.attributes["rpc.jsonrpc.error_code"] = -32601
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        finally:
            self.tracer.end_span(root_span, metric_key=metric_key)


def _start_mock_otlp_collector() -> Tuple[socketserver.TCPServer, List[Tuple[str, Dict[str, Any]]]]:
    received: List[Tuple[str, Dict[str, Any]]] = []

    class OtlpHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received.append((self.path, json.loads(raw.decode("utf-8"))))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = socketserver.TCPServer(("127.0.0.1", 0), OtlpHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, received


def build_demo_workload(server: InstrumentedMcpServer, seed: int = 42) -> List[Dict[str, Any]]:
    """Register 4 representative MCP tools and run a reproducible 60-call workload."""
    rng = random.Random(seed)

    def sql_query_readonly(args: Dict[str, Any]) -> Dict[str, Any]:
        query = str(args.get("sql", ""))
        time.sleep(rng.uniform(0.004, 0.014))
        if "DROP" in query.upper():
            raise PermissionError("Write/DDL statement blocked by read-only SQL guardrail")
        return {"rows": 42, "scannedKb": 128}

    def vector_semantic_search(args: Dict[str, Any]) -> Dict[str, Any]:
        # Occasional tail latency spike simulating cold HNSW index segment
        delay = rng.uniform(0.028, 0.048) if rng.random() < 0.15 else rng.uniform(0.008, 0.018)
        time.sleep(delay)
        return {"hits": [{"id": "doc-17", "score": 0.91}], "topK": args.get("topK", 5)}

    def http_doc_fetch(args: Dict[str, Any]) -> Dict[str, Any]:
        time.sleep(rng.uniform(0.015, 0.036))
        if args.get("simulate503"):
            raise ConnectionError("Upstream docs origin returned HTTP 503 Service Unavailable")
        return {"url": args.get("url"), "bytes": 8420, "cached": False}

    def schema_validator(args: Dict[str, Any]) -> Dict[str, Any]:
        time.sleep(rng.uniform(0.001, 0.004))
        if not args.get("payload"):
            raise ValueError("Missing required field: payload")
        return {"valid": True, "checkedFields": 6}

    server.register_tool("sql_query_readonly", "Execute read-only SQL against analytics replica", sql_query_readonly)
    server.register_tool("vector_semantic_search", "Query dense vector index for top-k chunks", vector_semantic_search)
    server.register_tool("http_doc_fetch", "Fetch and extract Markdown from allowlisted docs URL", http_doc_fetch)
    server.register_tool("schema_validator", "Validate JSON payload against registered schema", schema_validator)

    responses: List[Dict[str, Any]] = []
    # 1. MCP lifecycle handshake
    responses.append(server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
    responses.append(server.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}))

    # 2. Propagated W3C traceparent test call
    upstream_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    upstream_parent_id = "00f067aa0ba902b7"
    responses.append(
        server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "sql_query_readonly",
                    "arguments": {"sql": "SELECT count(*) FROM events"},
                    "_meta": {"traceparent": f"00-{upstream_trace_id}-{upstream_parent_id}-01"},
                },
            }
        )
    )

    # 3. 57 tool invocations across 4 tools including intentional error paths
    plan: List[Tuple[str, Dict[str, Any]]] = []
    for i in range(15):
        sql = "DROP TABLE users" if i == 14 else f"SELECT * FROM orders LIMIT {i + 1}"
        plan.append(("sql_query_readonly", {"sql": sql}))
    for i in range(16):
        plan.append(("vector_semantic_search", {"query": f"otel collector pipeline #{i}", "topK": 5}))
    for i in range(12):
        plan.append(("http_doc_fetch", {"url": f"https://docs.example.dev/p/{i}", "simulate503": i in (5, 11)}))
    for i in range(14):
        plan.append(("schema_validator", {"payload": {} if i == 13 else {"event": "trace", "n": i}}))

    for req_num, (tool_name, arguments) in enumerate(plan, start=4):
        responses.append(
            server.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": req_num,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": arguments},
                }
            )
        )
    return responses


def validate_otlp_invariants(
    traces_payload: Dict[str, Any], metrics_payload: Dict[str, Any]
) -> Dict[str, bool]:
    rs = traces_payload.get("resourceSpans", [])
    spans = rs[0]["scopeSpans"][0]["spans"] if rs else []
    hex32 = re.compile(r"^[0-9a-f]{32}$")
    hex16 = re.compile(r"^[0-9a-f]{16}$")

    valid_ids = bool(spans) and all(
        hex32.match(s["traceId"]) and hex16.match(s["spanId"]) for s in spans
    )
    monotonic_ts = bool(spans) and all(
        int(s["endTimeUnixNano"]) >= int(s["startTimeUnixNano"]) for s in spans
    )
    propagated_ok = any(
        s["traceId"] == "4bf92f3577b34da6a3ce929d0e0e4736"
        and s.get("parentSpanId") == "00f067aa0ba902b7"
        for s in spans
    )
    span_id_set = {s["spanId"] for s in spans}
    parent_child_linked = any(
        s["name"].startswith("tool.exec ") and s.get("parentSpanId") in span_id_set
        for s in spans
    )
    error_spans = [s for s in spans if s["status"]["code"] == STATUS_CODE_ERROR]
    error_attrs_ok = len(error_spans) >= 4 and all(
        any(a["key"] == "error.type" for a in s["attributes"]) for s in error_spans
    )

    rm = metrics_payload.get("resourceMetrics", [])
    dps = rm[0]["scopeMetrics"][0]["metrics"][0]["histogram"]["dataPoints"] if rm else []
    metrics_ok = len(dps) >= 4 and all(int(dp["count"]) > 0 for dp in dps)

    return {
        "valid_otlp_hex_ids": valid_ids,
        "monotonic_nanosecond_timestamps": monotonic_ts,
        "w3c_traceparent_propagated": propagated_ok,
        "parent_child_tool_spans_linked": parent_child_linked,
        "error_spans_have_status_and_error_type": error_attrs_ok,
        "otlp_histogram_metrics_populated": metrics_ok,
    }


def format_markdown_table(tool_summaries: Dict[str, Dict[str, Any]]) -> str:
    lines = [
        "| MCP Tool / Method | Calls | Errors | Error Rate | Min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, s in sorted(tool_summaries.items()):
        lines.append(
            f"| `{name}` | {s['count']} | {s['errors']} | {s['errorRatePct']}% | {s['minMs']} | {s['p50Ms']} | {s['p95Ms']} | {s['p99Ms']} | {s['maxMs']} |"
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="OTLP/JSON OpenTelemetry tracer for MCP servers")
    parser.add_argument("--selftest", action="store_true", help="Run loopback OTLP self-test and benchmark")
    parser.add_argument("--json", action="store_true", help="Print full JSON verification summary")
    parser.add_argument("--otlp-endpoint", type=str, default=None, help="Live OTLP HTTP base URL (e.g. http://localhost:4318)")
    args = parser.parse_args()

    mock_server = None
    received_batches: List[Tuple[str, Dict[str, Any]]] = []
    endpoint = args.otlp_endpoint

    if args.selftest and not endpoint:
        mock_server, received_batches = _start_mock_otlp_collector()
        port = mock_server.server_address[1]
        endpoint = f"http://127.0.0.1:{port}"

    try:
        tracer = OtlpJsonTracer(otlp_base_url=endpoint)
        mcp_server = InstrumentedMcpServer(tracer)
        t0 = time.perf_counter()
        responses = build_demo_workload(mcp_server)
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        export_result = tracer.flush_http()
        traces_payload = tracer.build_resource_spans_payload()
        metrics_payload = tracer.build_resource_metrics_payload()
        invariants = validate_otlp_invariants(traces_payload, metrics_payload)

        if mock_server is not None:
            received_paths = [p for p, _ in received_batches]
            invariants["loopback_otlp_http_post_received"] = (
                "/v1/traces" in received_paths and "/v1/metrics" in received_paths
            )

        tool_summaries = {k: h.summary() for k, h in tracer.histograms.items()}
        total_spans = len(tracer.spans)
        passed = all(invariants.values())

        report = {
            "pythonVersion": sys.version.split()[0],
            "mcpRequestsExecuted": len(responses),
            "otlpSpansEmitted": total_spans,
            "workloadWallMs": wall_ms,
            "exportResult": export_result,
            "toolMetrics": tool_summaries,
            "invariants": invariants,
            "passed": passed,
            "sampleSpan": traces_payload["resourceSpans"][0]["scopeSpans"][0]["spans"][2],
        }

        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print("=== MCP OpenTelemetry (OTLP/JSON) Instrumentation Benchmark ===")
            print(f"Python Runtime   : {report['pythonVersion']} (zero external dependencies)")
            print(f"MCP Calls / Spans: {report['mcpRequestsExecuted']} JSON-RPC calls -> {total_spans} OTLP spans in {wall_ms} ms")
            print(f"OTLP Export      : {json.dumps(export_result)}")
            print("")
            print(format_markdown_table(tool_summaries))
            print("")
            print(f"Invariants       : {json.dumps(invariants)}")
            print(f"SELFTEST RESULT  : {'PASS' if passed else 'FAIL'}")

        return 0 if passed else 1
    finally:
        if mock_server is not None:
            mock_server.shutdown()
            mock_server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
