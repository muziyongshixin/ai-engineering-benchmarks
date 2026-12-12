# AI Systems & Agent Engineering Benchmarks (Companion Code)

Zero-dependency, reproducible companion benchmarks authored by **leonx** (`muziyongshixin`) for technical architecture deep dives:

1. **`civo-token-budget-gateway/`** — Kubernetes per-tenant LLM token-budget & runaway-loop circuit breaker (`python3 token_budget_gateway.py --selftest`, 7/7 PASS, p50 4.4 µs) + K8s manifest (`civo-token-gateway-k8s.yaml`).
2. **`simpletalk-postgres-agent-guardrails/`** — Defense-in-depth PostgreSQL read-only guardrail benchmark for LLM SQL agents (`python3 agent_sql_guardrail_bench.py --selftest`, 10/10 PASS, 0/9 bypasses at Tier 3) + Postgres hardening DDL (`postgres_agent_hardening.sql`).
3. **`smashing-webgl-ci-determinism/`** — Deterministic headless ANGLE/SwiftShader WebGL2 visual regression benchmark (`node webgl_ci_bench.mjs --selftest`, 3/3 bit-identical PNG & raw RGBA SHA-256 vs 3/3 flaky naive rAF).
4. **`signoz-mcp-otel-tracer/`** — Zero-dependency Python OpenTelemetry OTLP/JSON tracer & latency histogram wrapper for MCP JSON-RPC 2.0 servers (`python3 mcp_otel_tracer.py --selftest`, 118 OTLP spans, 7/7 invariants PASS).

License: MIT.
