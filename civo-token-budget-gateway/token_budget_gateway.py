#!/usr/bin/env python3
"""
Token-Aware Rate Limiting & Runaway-Loop Circuit Breaker Gateway for AI Agents.

Zero-dependency Python 3 implementation demonstrating:
  1. Dual-bucket enforcement (RPM + TPM) per tenant / agent ID
  2. Pre-flight token reservation + post-response actual usage reconciliation
  3. Sliding-window runaway agent loop circuit breaker (SHA-256 prompt/tool signature)
  4. Prometheus-compatible /metrics endpoint
  5. Built-in reproducible benchmark suite (--benchmark) and unit self-test (--selftest)

Companion code for Civo Kubernetes technical tutorial pitch.
License: MIT
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import http.client
import http.server
import json
import math
import socketserver
import statistics
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Token estimation & Dual-Bucket Rate Limiter with Reservation Reconciliation
# ---------------------------------------------------------------------------


def estimate_prompt_tokens(payload: dict) -> int:
    """Fast heuristic (~4 chars/token + message framing overhead) for pre-flight budgeting."""
    total_chars = 0
    messages = payload.get("messages", [])
    if isinstance(messages, list):
        for msg in messages:
            if isinstance(msg, dict):
                content = msg.get("content", "")
                if isinstance(content, str):
                    total_chars += len(content)
                elif isinstance(content, list):
                    for part in content:
                        if isinstance(part, dict):
                            total_chars += len(str(part.get("text", "")))
                total_chars += 16  # role & framing overhead
    prompt = payload.get("prompt", "")
    if isinstance(prompt, str):
        total_chars += len(prompt)
    return max(1, math.ceil(total_chars / 4))


def prompt_signature(agent_id: str, payload: dict) -> str:
    """Stable hash of the agent's latest prompt/tool context to catch retry loops."""
    messages = payload.get("messages", [])
    tail = messages[-2:] if isinstance(messages, list) else payload.get("prompt", "")
    canonical = json.dumps(
        {"agent": agent_id, "model": payload.get("model", ""), "tail": tail},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


@dataclass
class AgentBucket:
    rpm_tokens: float
    tpm_tokens: float
    last_refill: float
    # Loop detection: signature -> deque of timestamps
    sig_history: Dict[str, Deque[float]] = field(default_factory=dict)
    circuit_open_until: float = 0.0
    circuit_reason: str = ""


class TokenBudgetLimiter:
    """Thread-safe dual token bucket (RPM + TPM) + runaway-loop circuit breaker."""

    def __init__(
        self,
        rpm_limit: int = 20,
        tpm_limit: int = 8000,
        default_max_completion: int = 1024,
        loop_window_s: float = 60.0,
        loop_threshold: int = 4,
        circuit_cooldown_s: float = 30.0,
        enforce_tpm: bool = True,
        enforce_loop_breaker: bool = True,
    ) -> None:
        self.rpm_limit = float(rpm_limit)
        self.tpm_limit = float(tpm_limit)
        self.default_max_completion = default_max_completion
        self.loop_window_s = loop_window_s
        self.loop_threshold = loop_threshold
        self.circuit_cooldown_s = circuit_cooldown_s
        self.enforce_tpm = enforce_tpm
        self.enforce_loop_breaker = enforce_loop_breaker

        self._lock = threading.Lock()
        self._buckets: Dict[str, AgentBucket] = {}

        # Prometheus-ready telemetry counters
        self.metrics: Dict[str, float] = collections.Counter()
        self.overhead_ms: List[float] = []

    def _get_or_refill(self, agent_id: str, now: float) -> AgentBucket:
        bucket = self._buckets.get(agent_id)
        if bucket is None:
            bucket = AgentBucket(
                rpm_tokens=self.rpm_limit,
                tpm_tokens=self.tpm_limit,
                last_refill=now,
            )
            self._buckets[agent_id] = bucket
            return bucket

        elapsed = max(0.0, now - bucket.last_refill)
        if elapsed > 0:
            bucket.rpm_tokens = min(
                self.rpm_limit, bucket.rpm_tokens + elapsed * (self.rpm_limit / 60.0)
            )
            bucket.tpm_tokens = min(
                self.tpm_limit, bucket.tpm_tokens + elapsed * (self.tpm_limit / 60.0)
            )
            bucket.last_refill = now
        return bucket

    def acquire(self, agent_id: str, payload: dict) -> Tuple[bool, dict]:
        """Pre-flight check & token reservation before calling upstream LLM."""
        t0 = time.perf_counter()
        now = time.monotonic()
        est_prompt = estimate_prompt_tokens(payload)
        max_comp = int(payload.get("max_tokens") or self.default_max_completion)
        reserved = est_prompt + max_comp
        sig = prompt_signature(agent_id, payload)

        with self._lock:
            bucket = self._get_or_refill(agent_id, now)

            # 1. Check active circuit breaker
            if self.enforce_loop_breaker and now < bucket.circuit_open_until:
                retry_after = max(1, math.ceil(bucket.circuit_open_until - now))
                self.metrics["blocked_loop_circuit"] += 1
                self.overhead_ms.append((time.perf_counter() - t0) * 1000.0)
                return False, {
                    "reason": "runaway-agent-loop",
                    "circuit_state": "OPEN",
                    "retry_after": retry_after,
                    "remaining_tokens": int(max(0.0, bucket.tpm_tokens)),
                    "remaining_requests": int(max(0.0, bucket.rpm_tokens)),
                    "reserved_tokens": reserved,
                }

            # 2. Sliding-window loop detector
            if self.enforce_loop_breaker:
                dq = bucket.sig_history.setdefault(sig, collections.deque())
                cutoff = now - self.loop_window_s
                while dq and dq[0] < cutoff:
                    dq.popleft()
                dq.append(now)
                if len(dq) >= self.loop_threshold:
                    bucket.circuit_open_until = now + self.circuit_cooldown_s
                    bucket.circuit_reason = f"identical-prompt-signature:{sig}"
                    self.metrics["circuit_trips"] += 1
                    self.metrics["blocked_loop_circuit"] += 1
                    self.overhead_ms.append((time.perf_counter() - t0) * 1000.0)
                    return False, {
                        "reason": "runaway-agent-loop",
                        "circuit_state": "OPEN",
                        "retry_after": int(self.circuit_cooldown_s),
                        "remaining_tokens": int(max(0.0, bucket.tpm_tokens)),
                        "remaining_requests": int(max(0.0, bucket.rpm_tokens)),
                        "reserved_tokens": reserved,
                    }

            # 3. RPM check
            if bucket.rpm_tokens < 1.0:
                retry_after = max(1, math.ceil((1.0 - bucket.rpm_tokens) / (self.rpm_limit / 60.0)))
                self.metrics["blocked_rpm"] += 1
                self.overhead_ms.append((time.perf_counter() - t0) * 1000.0)
                return False, {
                    "reason": "rpm-limit-exceeded",
                    "circuit_state": "CLOSED",
                    "retry_after": retry_after,
                    "remaining_tokens": int(max(0.0, bucket.tpm_tokens)),
                    "remaining_requests": 0,
                    "reserved_tokens": reserved,
                }

            # 4. TPM check (pre-flight reservation)
            if self.enforce_tpm:
                if reserved > self.tpm_limit:
                    self.metrics["blocked_tpm"] += 1
                    self.overhead_ms.append((time.perf_counter() - t0) * 1000.0)
                    return False, {
                        "reason": "request-exceeds-tpm-ceiling",
                        "circuit_state": "CLOSED",
                        "retry_after": 60,
                        "remaining_tokens": int(max(0.0, bucket.tpm_tokens)),
                        "remaining_requests": int(max(0.0, bucket.rpm_tokens)),
                        "reserved_tokens": reserved,
                    }
                if bucket.tpm_tokens < reserved:
                    deficit = reserved - bucket.tpm_tokens
                    retry_after = max(1, math.ceil(deficit / (self.tpm_limit / 60.0)))
                    self.metrics["blocked_tpm"] += 1
                    self.overhead_ms.append((time.perf_counter() - t0) * 1000.0)
                    return False, {
                        "reason": "tpm-budget-exhausted",
                        "circuit_state": "CLOSED",
                        "retry_after": retry_after,
                        "remaining_tokens": int(max(0.0, bucket.tpm_tokens)),
                        "remaining_requests": int(max(0.0, bucket.rpm_tokens)),
                        "reserved_tokens": reserved,
                    }
                bucket.tpm_tokens -= reserved

            bucket.rpm_tokens -= 1.0
            self.metrics["allowed_requests"] += 1
            self.metrics["reserved_tokens_total"] += reserved
            self.overhead_ms.append((time.perf_counter() - t0) * 1000.0)
            return True, {
                "reason": "ok",
                "circuit_state": "CLOSED",
                "reserved_tokens": reserved,
                "remaining_tokens": int(max(0.0, bucket.tpm_tokens)),
                "remaining_requests": int(max(0.0, bucket.rpm_tokens)),
            }

    def reconcile(self, agent_id: str, reserved: int, actual_total: int) -> int:
        """Refund unused reserved tokens (or debit overage) once upstream reports actual usage."""
        delta = reserved - actual_total
        with self._lock:
            now = time.monotonic()
            bucket = self._get_or_refill(agent_id, now)
            if self.enforce_tpm:
                bucket.tpm_tokens = min(self.tpm_limit, bucket.tpm_tokens + delta)
            self.metrics["actual_tokens_total"] += actual_total
            if delta > 0:
                self.metrics["refunded_tokens_total"] += delta
            return int(max(0.0, bucket.tpm_tokens))

    def render_prometheus(self) -> str:
        with self._lock:
            p95 = (
                statistics.quantiles(self.overhead_ms, n=20)[18]
                if len(self.overhead_ms) >= 20
                else (max(self.overhead_ms) if self.overhead_ms else 0.0)
            )
            lines = [
                "# HELP llm_gateway_requests_total Requests processed by outcome.",
                "# TYPE llm_gateway_requests_total counter",
                f'llm_gateway_requests_total{{outcome="allowed"}} {int(self.metrics["allowed_requests"])}',
                f'llm_gateway_requests_total{{outcome="blocked_rpm"}} {int(self.metrics["blocked_rpm"])}',
                f'llm_gateway_requests_total{{outcome="blocked_tpm"}} {int(self.metrics["blocked_tpm"])}',
                f'llm_gateway_requests_total{{outcome="blocked_loop_circuit"}} {int(self.metrics["blocked_loop_circuit"])}',
                "# HELP llm_gateway_tokens_actual_total Actual LLM tokens billed through gateway.",
                "# TYPE llm_gateway_tokens_actual_total counter",
                f'llm_gateway_tokens_actual_total {int(self.metrics["actual_tokens_total"])}',
                "# HELP llm_gateway_tokens_refunded_total Reserved tokens refunded after completion.",
                "# TYPE llm_gateway_tokens_refunded_total counter",
                f'llm_gateway_tokens_refunded_total {int(self.metrics["refunded_tokens_total"])}',
                "# HELP llm_gateway_circuit_trips_total Runaway agent loop circuit breaker trips.",
                "# TYPE llm_gateway_circuit_trips_total counter",
                f'llm_gateway_circuit_trips_total {int(self.metrics["circuit_trips"])}',
                "# HELP llm_gateway_limiter_overhead_p95_ms Pre-flight decision p95 latency in ms.",
                "# TYPE llm_gateway_limiter_overhead_p95_ms gauge",
                f"llm_gateway_limiter_overhead_p95_ms {p95:.4f}",
            ]
            return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Threaded HTTP Reverse Proxy + Mock Upstream LLM Server for Local Testing
# ---------------------------------------------------------------------------


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_gateway_handler(limiter: TokenBudgetLimiter, upstream_host: str, upstream_port: int):
    class GatewayHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:
            return  # quiet during benchmarks

        def do_GET(self) -> None:
            if self.path == "/healthz":
                body = b'{"status":"ok"}\n'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/metrics":
                body = limiter.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_error(404, "Not Found")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except json.JSONDecodeError:
                self.send_error(400, "Invalid JSON payload")
                return

            agent_id = self.headers.get("X-Agent-ID") or self.headers.get("X-Tenant-ID") or "anonymous"
            allowed, meta = limiter.acquire(agent_id, payload)
            if not allowed:
                err = json.dumps({"error": meta["reason"], "details": meta}).encode("utf-8")
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.send_header("Retry-After", str(meta["retry_after"]))
                self.send_header("X-Block-Reason", meta["reason"])
                self.send_header("X-Circuit-State", meta["circuit_state"])
                self.send_header("X-RateLimit-Remaining-Tokens", str(meta["remaining_tokens"]))
                self.end_headers()
                self.wfile.write(err)
                return

            # Proxy request to upstream inference backend
            conn = http.client.HTTPConnection(upstream_host, upstream_port, timeout=15)
            try:
                conn.request(
                    "POST",
                    self.path,
                    body=raw_body,
                    headers={"Content-Type": "application/json", "X-Agent-ID": agent_id},
                )
                upstream_resp = conn.getresponse()
                resp_body = upstream_resp.read()
                ctype = upstream_resp.getheader("Content-Type", "application/json")
                status = upstream_resp.status
            finally:
                conn.close()

            # Parse actual token usage from JSON or SSE final usage chunk
            actual_total = meta["reserved_tokens"]
            if "text/event-stream" in ctype:
                for line in resp_body.decode("utf-8", errors="ignore").splitlines():
                    if line.startswith("data: ") and '"usage"' in line:
                        try:
                            chunk = json.loads(line[6:])
                            actual_total = int(chunk["usage"]["total_tokens"])
                        except Exception:
                            pass
            else:
                try:
                    parsed = json.loads(resp_body.decode("utf-8"))
                    if "usage" in parsed and "total_tokens" in parsed["usage"]:
                        actual_total = int(parsed["usage"]["total_tokens"])
                except Exception:
                    pass

            remaining_after = limiter.reconcile(agent_id, meta["reserved_tokens"], actual_total)

            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("X-Circuit-State", meta["circuit_state"])
            self.send_header("X-Token-Reserved", str(meta["reserved_tokens"]))
            self.send_header("X-Token-Actual", str(actual_total))
            self.send_header("X-RateLimit-Remaining-Tokens", str(remaining_after))
            self.end_headers()
            self.wfile.write(resp_body)

    return GatewayHandler


def make_mock_llm_handler(stats: dict):
    """Simulates a local vLLM/OpenAI-compatible backend for deterministic benchmarks."""

    class MockLLMHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            prompt_toks = estimate_prompt_tokens(payload)
            comp_toks = int(payload.get("sim_completion_tokens", 120))
            total_toks = prompt_toks + comp_toks

            stats["upstream_hits"] += 1
            stats["upstream_tokens"] += total_toks

            # Simulate tiny GPU prefill latency proportional to prompt size
            time.sleep(0.001)

            if payload.get("stream"):
                chunks = [
                    f'data: {json.dumps({"choices": [{"delta": {"content": "chunk-1 "}}]})}\n\n',
                    f'data: {json.dumps({"choices": [{"delta": {"content": "done"}}], "usage": {"prompt_tokens": prompt_toks, "completion_tokens": comp_toks, "total_tokens": total_toks}})}\n\n',
                    "data: [DONE]\n\n",
                ]
                body = "".join(chunks).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = json.dumps(
                    {
                        "id": "chatcmpl-mock",
                        "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                        "usage": {
                            "prompt_tokens": prompt_toks,
                            "completion_tokens": comp_toks,
                            "total_tokens": total_toks,
                        },
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    return MockLLMHandler


# ---------------------------------------------------------------------------
# Reproducible Benchmark & Self-Test Harness
# ---------------------------------------------------------------------------


def post_json(port: int, agent_id: str, payload: dict) -> Tuple[int, dict, float]:
    t0 = time.perf_counter()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    raw = json.dumps(payload).encode("utf-8")
    conn.request(
        "POST",
        "/v1/chat/completions",
        body=raw,
        headers={"Content-Type": "application/json", "X-Agent-ID": agent_id},
    )
    resp = conn.getresponse()
    resp.read()
    headers = {k.lower(): v for k, v in resp.getheaders()}
    status = resp.status
    conn.close()
    return status, headers, (time.perf_counter() - t0) * 1000.0


def run_scenario(
    name: str,
    gateway_port: int,
    upstream_stats: dict,
    requests_spec: List[Tuple[str, dict]],
) -> dict:
    before_hits = upstream_stats["upstream_hits"]
    before_toks = upstream_stats["upstream_tokens"]
    allowed = 0
    blocked = 0
    reasons: Dict[str, int] = collections.Counter()
    latencies: List[float] = []

    for agent_id, payload in requests_spec:
        status, hdrs, ms = post_json(gateway_port, agent_id, payload)
        latencies.append(ms)
        if status == 200:
            allowed += 1
        else:
            blocked += 1
            reasons[hdrs.get("x-block-reason", f"http-{status}")] += 1

    return {
        "scenario": name,
        "sent": len(requests_spec),
        "allowed": allowed,
        "blocked": blocked,
        "upstream_hits": upstream_stats["upstream_hits"] - before_hits,
        "upstream_tokens": upstream_stats["upstream_tokens"] - before_toks,
        "reasons": dict(reasons),
        "p50_ms": statistics.median(latencies),
        "p95_ms": (
            statistics.quantiles(latencies, n=20)[18]
            if len(latencies) >= 20
            else max(latencies)
        ),
    }


def run_benchmark(selftest: bool = False) -> int:
    # Start mock LLM upstream on ephemeral localhost port
    naive_upstream_stats = {"upstream_hits": 0, "upstream_tokens": 0}
    smart_upstream_stats = {"upstream_hits": 0, "upstream_tokens": 0}

    mock_naive = ThreadingHTTPServer(("127.0.0.1", 0), make_mock_llm_handler(naive_upstream_stats))
    mock_smart = ThreadingHTTPServer(("127.0.0.1", 0), make_mock_llm_handler(smart_upstream_stats))

    naive_limiter = TokenBudgetLimiter(
        rpm_limit=20, tpm_limit=8000, enforce_tpm=False, enforce_loop_breaker=False
    )
    smart_limiter = TokenBudgetLimiter(
        rpm_limit=20,
        tpm_limit=8000,
        loop_threshold=4,
        circuit_cooldown_s=30.0,
        enforce_tpm=True,
        enforce_loop_breaker=True,
    )

    gw_naive = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        make_gateway_handler(naive_limiter, "127.0.0.1", mock_naive.server_address[1]),
    )
    gw_smart = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        make_gateway_handler(smart_limiter, "127.0.0.1", mock_smart.server_address[1]),
    )

    servers = [mock_naive, mock_smart, gw_naive, gw_smart]
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        # Build 4 realistic cloud-native AI workloads
        # A. Normal interactive users (10 unique short prompts, ~180 tokens each)
        scen_a = [
            (
                "agent-interactive",
                {
                    "model": "qwen2.5-7b",
                    "messages": [{"role": "user", "content": f"Explain Kubernetes probe #{i} concisely."}],
                    "max_tokens": 200,
                    "sim_completion_tokens": 120,
                    "stream": True,
                },
            )
            for i in range(10)
        ]

        # B. Long-context whale burst (5 requests x ~5,880 prompt + 120 comp = ~6,000 tokens each, well under 20 RPM!)
        big_context = "kubectl_log_line_0001 " * 1000  # ~22,000 chars -> ~5,500 prompt tokens
        scen_b = [
            (
                "agent-whale",
                {
                    "model": "qwen2.5-7b",
                    "messages": [{"role": "user", "content": f"Analyze incident #{i}:\n{big_context}"}],
                    "max_tokens": 500,
                    "sim_completion_tokens": 120,
                },
            )
            for i in range(5)
        ]

        # C. Runaway coding agent retry loop (12 identical failing tool-call prompts, ~600 tokens each)
        loop_prompt = "Tool call failed: ExitCode 1 on pytest test_auth.py. Retry fixing import.\n" + ("traceback " * 180)
        scen_c = [
            (
                "agent-loop",
                {
                    "model": "qwen2.5-7b",
                    "messages": [{"role": "user", "content": loop_prompt}],
                    "max_tokens": 200,
                    "sim_completion_tokens": 120,
                },
            )
            for _ in range(12)
        ]

        # D. Reservation reconciliation test: agent asks max_tokens=2500 on 6 short prompts
        #    (6 * 2550 = 15,300 reserved > 8,000 TPM if no refund; actual is 6 * ~150 = ~900 tokens!)
        scen_d = [
            (
                "agent-overreserve",
                {
                    "model": "qwen2.5-7b",
                    "messages": [{"role": "user", "content": f"Summarize PR #{i} in one sentence."}],
                    "max_tokens": 2500,
                    "sim_completion_tokens": 100,
                    "stream": True,
                },
            )
            for i in range(6)
        ]

        scenarios = [
            ("A. Normal Interactive (SSE)", scen_a),
            ("B. Whale Context Burst (5x6k tok)", scen_b),
            ("C. Runaway Retry Loop (12x identical)", scen_c),
            ("D. Over-Reserved max_tokens Refund", scen_d),
        ]

        print("=== Token-Aware Gateway vs. Naive RPM Limiter Benchmark ===")
        print(f"Policy: 20 RPM | 8,000 TPM | Loop Breaker >= 4 identical prompts/60s\n")
        print(
            f"{'Scenario':38s} | {'Naive Allowed':13s} | {'Naive Tok':9s} | "
            f"{'Smart Allowed':13s} | {'Smart Tok':9s} | {'Tokens Saved':12s}"
        )
        print("-" * 108)

        results = {}
        for title, spec in scenarios:
            r_naive = run_scenario(title, gw_naive.server_address[1], naive_upstream_stats, spec)
            r_smart = run_scenario(title, gw_smart.server_address[1], smart_upstream_stats, spec)
            saved = r_naive["upstream_tokens"] - r_smart["upstream_tokens"]
            saved_pct = (saved / r_naive["upstream_tokens"] * 100.0) if r_naive["upstream_tokens"] else 0.0
            results[title] = (r_naive, r_smart)
            print(
                f"{title:38s} | {r_naive['allowed']:2d}/{r_naive['sent']:<10d} | {r_naive['upstream_tokens']:9d} | "
                f"{r_smart['allowed']:2d}/{r_smart['sent']:<10d} | {r_smart['upstream_tokens']:9d} | "
                f"{saved:6d} ({saved_pct:4.1f}%)"
            )

        # Measure pure limiter decision overhead over 1,000 iterations
        micro_limiter = TokenBudgetLimiter(rpm_limit=100000, tpm_limit=100000000, loop_threshold=999999)
        sample_payload = {"model": "qwen2.5-7b", "messages": [{"role": "user", "content": "Hello Kubernetes!" * 20}], "max_tokens": 256}
        times_us = []
        for idx in range(1000):
            sample_payload["messages"][0]["content"] = f"Request {idx} " + ("x" * 200)
            t0 = time.perf_counter()
            ok, meta = micro_limiter.acquire("bench-agent", sample_payload)
            if ok:
                micro_limiter.reconcile("bench-agent", meta["reserved_tokens"], 120)
            times_us.append((time.perf_counter() - t0) * 1_000_000.0)

        p50_us = statistics.median(times_us)
        p95_us = statistics.quantiles(times_us, n=20)[18]
        p99_us = statistics.quantiles(times_us, n=100)[98]
        print(f"\nLimiter acquire+reconcile overhead (1,000 ops): p50={p50_us:.1f} us | p95={p95_us:.1f} us | p99={p99_us:.1f} us")

        # Scrape Prometheus /metrics endpoint to verify exposition format
        conn = http.client.HTTPConnection("127.0.0.1", gw_smart.server_address[1], timeout=5)
        conn.request("GET", "/metrics")
        metrics_resp = conn.getresponse()
        metrics_text = metrics_resp.read().decode("utf-8")
        conn.close()
        print("\n--- Sample /metrics output ---")
        print(metrics_text.strip())

        if selftest:
            # Strict invariant assertions
            assert results["A. Normal Interactive (SSE)"][1]["allowed"] == 10, "Normal traffic must not be throttled"
            assert results["B. Whale Context Burst (5x6k tok)"][0]["allowed"] == 5, "Naive RPM fails to stop whale burst"
            assert results["B. Whale Context Burst (5x6k tok)"][1]["allowed"] == 1, "Smart TPM must allow 1st whale & block rest"
            assert results["C. Runaway Retry Loop (12x identical)"][0]["allowed"] == 12, "Naive RPM fails to stop retry loop"
            assert results["C. Runaway Retry Loop (12x identical)"][1]["allowed"] == 3, "Loop breaker must trip on 4th identical attempt"
            assert results["D. Over-Reserved max_tokens Refund"][1]["allowed"] == 6, "Reconciliation must refund unused max_tokens so all 6 succeed"
            assert metrics_resp.status == 200 and "llm_gateway_circuit_trips_total 1" in metrics_text
            print("\n[SELFTEST PASSED] All 7 invariants verified cleanly.")

        return 0
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Token-aware LLM rate limiter & loop circuit breaker")
    parser.add_argument("--benchmark", action="store_true", help="Run reproducible benchmark against local mock LLM")
    parser.add_argument("--selftest", action="store_true", help="Run benchmark + strict assertion checks")
    parser.add_argument("--listen-port", type=int, default=8080, help="Gateway listen port in serve mode")
    parser.add_argument("--upstream", default="http://127.0.0.1:8000", help="Upstream vLLM/OpenAI-compatible URL")
    parser.add_argument("--rpm", type=int, default=20)
    parser.add_argument("--tpm", type=int, default=8000)
    parser.add_argument("--loop-threshold", type=int, default=4)
    args = parser.parse_args()

    if args.benchmark or args.selftest:
        return run_benchmark(selftest=args.selftest)

    parsed = urllib.parse.urlparse(args.upstream)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    limiter = TokenBudgetLimiter(rpm_limit=args.rpm, tpm_limit=args.tpm, loop_threshold=args.loop_threshold)
    server = ThreadingHTTPServer(("0.0.0.0", args.listen_port), make_gateway_handler(limiter, host, port))
    print(f"Token-aware gateway listening on :{args.listen_port} -> {host}:{port} (RPM={args.rpm}, TPM={args.tpm})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
