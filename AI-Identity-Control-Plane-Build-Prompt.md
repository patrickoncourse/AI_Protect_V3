# CyberArmor → AI Identity Control Plane
## Master Build Prompt: "Okta for AI Agents"

---

## CONTEXT & MISSION

You are working with the **CyberArmor / AIShields** codebase — an enterprise-grade, zero-trust AI security platform. The existing codebase already has:

- **9 RASP (Runtime Application Self-Protection) agents** for: Python, Java, Go, Node.js, .NET (C#), Ruby, PHP, Rust, and C/C++
- **11 backend microservices** in Python/FastAPI: Control Plane, Policy Engine, Detection, Response, Identity Provider, SIEM Connector, Compliance Engine, Runtime (AISR), Proxy Agent, Transparent Proxy, and an Admin Dashboard
- **Post-quantum cryptography** (ML-KEM-1024 Kyber + ML-DSA-87 Dilithium), FIPS 140-3 compliant
- **14 compliance frameworks** (NIST CSF 2.0, NIST AI RMF, CMMC, ISO 27001, SOC 2, GDPR, PCI-DSS, OWASP LLM Top 10, etc.)
- **Multi-tenant SaaS architecture** with Docker/Kubernetes infrastructure
- **9 browser/IDE extensions** (Chrome, Firefox, Safari, VS Code, Visual Studio, Cursor, Kiro, Office365, Edge)
- An **existing Identity Provider service** (port 8004) with SSO integration (Entra ID, Okta, Ping Identity, AWS IAM)

**Your mission**: Pivot and extend this codebase into a **full enterprise AI Identity Control Plane** — the definitive "Okta for AI Agents." The system must make every AI agent a first-class identity, enforce fine-grained authorization on every AI action, and provide complete auditability across all AI providers and frameworks.

---

## TARGET ARCHITECTURE

Build the following architecture on top of and integrated with the existing CyberArmor services:

```
┌──────────────────────────── Enterprise Identity ──────────────────────────────┐
│  Okta / Entra ID / Google Workspace / AWS IAM / Ping                          │
│  - Human SSO (existing: /services/identity/)                                  │
│  - Human → AI Agent delegation chains                                         │
└─────────────────────────────────┬─────────────────────────────────────────────┘
                                  │ OIDC / SAML / mTLS
                                  ▼
┌─────────────────────────────────────────────────────────────────────────────────┐
│              CyberArmor AI Identity Control Plane (SaaS / Self-Hosted)          │
│                                                                                 │
│  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────┐  ┌────────────┐  │
│  │ Agent Identity   │  │ Policy / AuthZ   │  │ AI Provider  │  │ Audit &    │  │
│  │ Service (AIS)    │  │ Engine (PDP)     │  │ Router       │  │ Graph      │  │
│  │ - Agent Registry │  │ - Cedar/OPA DSL  │  │ - Multi-LLM  │  │ - Immutable│  │
│  │ - mTLS/JWT creds │  │ - Risk scoring   │  │ - Credential │  │   log      │  │
│  │ - Delegation     │  │ - ALLOW/DENY/    │  │   vault      │  │ - Action   │  │
│  │ - Secret mgmt    │  │   REDACT/APPROVE │  │ - Quota mgmt │  │   graph    │  │
│  └──────────────────┘  └──────────────────┘  └──────────────┘  └────────────┘  │
└─────────────────────────────────────────────────────────────────────────────────┘
                                  │
┌─────────────────────────────────────────────────────────────────────────────────┐
│              CyberArmor Data Plane (Customer-Deployed)                           │
│                                                                                 │
│  ┌────────────────────────────────────────────────────────────────┐             │
│  │  Runtime Gateway / PEP (Policy Enforcement Point)              │             │
│  │  - Intercepts every tool call + LLM call                       │             │
│  │  - Attaches agent identity context                             │             │
│  │  - Enforces PDP decisions in <5ms p99                          │             │
│  │  - Emits signed, tamper-proof telemetry                        │             │
│  └────────────────────────────────────────────────────────────────┘             │
│                                                                                 │
│  ┌─────────────────────────────────────────────────────────────────┐            │
│  │  Language SDKs + Framework Integrations (PEP in-process)        │            │
│  │  Python │ Java │ Go │ Node.js │ .NET │ Ruby │ PHP │ Rust │ C/C++ │           │
│  │  LangChain │ LlamaIndex │ OpenAI SDK │ Anthropic SDK │ Vercel AI │           │
│  └─────────────────────────────────────────────────────────────────┘            │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## PART 1: CORE CONTROL PLANE SERVICES

### 1.1 — Agent Identity Service (NEW: `/services/agent-identity/`)

Extend the existing `/services/identity/` service (currently focused on human SSO) with a parallel **Agent Identity Service** dedicated to non-human AI agent identities.

**Build the following:**

#### Agent Registry API (`/services/agent-identity/main.py`)
```
POST   /agents/register          — register a new agent identity
GET    /agents/{agent_id}        — get agent profile
PUT    /agents/{agent_id}        — update agent metadata
DELETE /agents/{agent_id}        — decommission agent
GET    /agents                   — list agents (tenant-scoped)
POST   /agents/{agent_id}/rotate — rotate agent credentials
GET    /agents/{agent_id}/lineage — human → agent delegation chain

POST   /agents/{agent_id}/tokens/issue    — issue short-lived JWT (max 1h TTL)
POST   /agents/{agent_id}/tokens/validate — validate & introspect token
POST   /agents/{agent_id}/tokens/revoke   — revoke token (CRL / revocation list)

POST   /workloads/attest         — workload identity attestation (SPIFFE/SPIRE compatible)
GET    /workloads/{workload_id}  — get workload identity

POST   /delegations              — create human→agent delegation
GET    /delegations/{chain_id}   — get delegation chain
DELETE /delegations/{chain_id}   — revoke delegation
```

**Agent Identity Schema:**
```json
{
  "agent_id": "agt_<ulid>",
  "display_name": "Sales Research Agent",
  "agent_type": "autonomous | copilot | workflow | tool",
  "owner_team": "sales-engineering",
  "owner_human_id": "usr_<id>",
  "application": "salesforce-ai-assistant",
  "environment": "production | staging | development",
  "ai_provider": "openai | anthropic | google | amazon | microsoft | xai | meta | perplexity",
  "model": "gpt-4o | claude-3-5-sonnet | gemini-2-0-flash | ...",
  "framework": "langchain | llamaindex | openai-sdk | anthropic-sdk | vercel-ai | custom",
  "allowed_tools": ["web_search", "read_db:sales-*", "send_email:internal-only"],
  "denied_tools": ["delete_db", "send_email:external"],
  "sensitivity_tier": "public | internal | confidential | restricted",
  "credential_type": "jwt | mtls | api_key_wrapped",
  "credential_ttl_seconds": 3600,
  "tags": {"cost_center": "eng-123", "compliance": "soc2"},
  "created_at": "<iso8601>",
  "last_seen_at": "<iso8601>",
  "status": "active | suspended | decommissioned",
  "tenant_id": "<tenant_ulid>"
}
```

**Credential issuance:**
- Short-lived signed JWTs (HS256 for PoC, RS256/ES256 for production) with agent claims
- mTLS certificate provisioning via embedded CA (or plug into enterprise CA via ACME)
- SPIFFE-compatible SVID format for workload attestation
- Wrapped API keys: encrypt the real AI provider key with agent-specific KEK (Key Encryption Key) using the existing PQC key transport in `/libs/aishields-core/`
- Automatic rotation scheduler with overlap window to prevent downtime
- Revocation via short-lived TTL + revocation list (Redis-backed, checked at enforcement)

**Delegation chains:**
- Allow humans to delegate scoped authority to agents
- Allow agents to spawn sub-agents with reduced scope (principle of least privilege)
- Store full lineage: `human_id → agent_id → sub_agent_id → tool_call`
- Delegation tokens carry parent chain claims for audit reconstruction

---

### 1.2 — Policy Engine Enhancements (`/services/policy/`)

Extend the existing AND/OR policy engine to support **AI-specific authorization semantics**:

#### New Policy Primitives:
```yaml
# Example Cedar-style policy (render as YAML for readability)
policy:
  id: "pol_sales_agent_prod"
  name: "Sales Agent Production Constraints"
  effect: ALLOW
  conditions:
    agent:
      identity_verified: true
      sensitivity_tier: ["internal", "confidential"]
      environment: "production"
    action:
      type: ["llm_call", "tool_call"]
      provider: ["openai", "anthropic"]
    resource:
      classification: ["internal", "public"]
      NOT: ["restricted", "secret"]
    context:
      human_initiator_present: true
      business_hours_only: false
      risk_score_max: 0.7
  response_modifiers:
    - type: REDACT
      targets: ["PII", "PHI", "PCI"]
    - type: RATE_LIMIT
      calls_per_minute: 60
      tokens_per_day: 500000
```

#### Decision Outputs:
```
ALLOW                    — proceed as-is
DENY                     — hard block with reason code
ALLOW_WITH_REDACTION     — strip flagged data before sending to LLM
ALLOW_WITH_LIMITS        — enforce rate/token/scope limits
REQUIRE_APPROVAL         — pause, notify human approver, await decision
ALLOW_WITH_AUDIT_ONLY    — allow but flag for review
QUARANTINE               — suspend agent pending investigation
```

#### New Endpoints:
```
POST /policies/evaluate          — synchronous PDP evaluation (<5ms)
POST /policies/evaluate/batch    — batch evaluation for pre-flight checks
GET  /policies/simulate          — what-if simulation for policy changes
POST /policies/import            — import OPA Rego or Cedar policies
GET  /policies/explain/{req_id}  — explain why a decision was made (CISO-friendly)
```

---

### 1.3 — AI Provider Router (NEW: `/services/ai-router/`)

Build a unified AI Provider Router that acts as the **credential vault and request normalizer** for all AI providers. This decouples agent code from provider-specific credentials and enables centralized governance.

**Supported Providers:**

| Provider | Models | Auth Method | Special Handling |
|----------|--------|-------------|-----------------|
| **OpenAI** | gpt-4o, gpt-4o-mini, o1, o1-mini, o3, o3-mini | API Key + Org | Token counting, content policy |
| **Anthropic** | claude-opus-4, claude-sonnet-4-5, claude-haiku-4-5 | API Key | Extended thinking, tool use |
| **Google** | gemini-2.0-flash, gemini-2.0-pro, gemini-1.5-pro | API Key / OAuth2 / Vertex AI SA | Grounding, search |
| **Amazon** | claude-on-bedrock, titan, nova, llama-on-bedrock | AWS SigV4 / IAM Role | Bedrock-specific routing |
| **Microsoft** | gpt-4o-on-azure, phi-4, copilot-studio | Entra ID / Managed Identity | Azure OpenAI endpoint mgmt |
| **xAI** | grok-3, grok-3-mini, grok-2 | API Key | Real-time search |
| **Meta** | llama-3.3-70b, llama-3.2, llama-3.1 | API Key / self-hosted | Open weights variants |
| **Perplexity** | sonar-pro, sonar, sonar-reasoning | API Key | Online search integration |

**Router API:**
```
POST /ai/chat/completions     — unified chat completion (OpenAI-compatible envelope)
POST /ai/messages             — Anthropic-envelope format
POST /ai/completions          — legacy completions
POST /ai/embeddings           — unified embeddings
POST /ai/images/generate      — image generation
GET  /ai/models               — list available models across all providers
GET  /ai/providers            — list configured providers + health

POST /credentials/providers/{provider}/configure  — store encrypted provider credentials
GET  /credentials/providers/{provider}/status     — credential health check
POST /credentials/providers/{provider}/rotate     — rotate provider API keys
```

**Credential Vault:**
- All provider API keys encrypted at rest with per-tenant AES-256-GCM, wrapped with PQC KEK from `/libs/aishields-core/`
- Agent can call the router with its short-lived agent token — never sees raw provider keys
- Automatic failover: if primary provider fails, route to configured fallback
- Cost allocation: tag every LLM call with agent_id, tenant_id, cost_center for chargeback

---

### 1.4 — Audit & Action Graph (ENHANCE: `/services/response/` + NEW `/services/audit/`)

Build a dedicated audit service with an **AI Action Graph** — a directed graph of every action taken by every agent.

#### Event Schema (every event):
```json
{
  "event_id": "evt_<ulid>",
  "trace_id": "trc_<ulid>",
  "span_id": "spn_<ulid>",
  "parent_span_id": "spn_<parent_ulid> | null",
  "tenant_id": "<ulid>",
  "agent_id": "agt_<ulid>",
  "agent_token_id": "<jti claim>",
  "human_initiator_id": "usr_<ulid> | null",
  "delegation_chain": ["usr_abc", "agt_xyz"],
  "event_type": "llm_call | tool_call | policy_decision | credential_issue | ...",
  "provider": "openai | anthropic | google | ...",
  "model": "gpt-4o",
  "framework": "langchain | llamaindex | ...",
  "action": {
    "type": "chat_completion",
    "prompt_hash": "<sha256 of prompt>",
    "prompt_tokens": 1200,
    "completion_tokens": 340,
    "tool_name": "web_search | null",
    "tool_input_hash": "<sha256 | null>",
    "target_system": "production-db | null"
  },
  "policy_decision": {
    "decision": "ALLOW_WITH_REDACTION",
    "policy_id": "pol_<ulid>",
    "reason_code": "PII_REDACTED",
    "risk_score": 0.32,
    "latency_ms": 3
  },
  "data_classification": ["internal", "PII"],
  "outcome": "success | blocked | error",
  "latency_ms": 245,
  "cost_usd": 0.0024,
  "timestamp": "<iso8601>",
  "signature": "<PQC ML-DSA-87 signature of event payload>"
}
```

#### Action Graph Store:
- Store events as nodes in a graph database (Neo4j or embedded graph via PostgreSQL JSON + recursive CTEs)
- Edges: `INITIATED_BY`, `CALLED`, `ACCESSED`, `PRODUCED`, `DELEGATED_TO`
- Enable queries: "Show me everything this agent touched in the last 24 hours"
- Enable queries: "Which human user ultimately triggered this data access?"
- Enable queries: "Which agents accessed PII data this week?"

#### Audit API:
```
GET  /audit/events                     — query events (filters: agent, time, provider, decision)
GET  /audit/events/{event_id}          — get event detail
GET  /audit/traces/{trace_id}          — get full trace across agent hops
GET  /audit/graph/agent/{agent_id}     — get action graph for agent
GET  /audit/graph/human/{human_id}     — get actions initiated by human (through agents)
GET  /audit/timeline                   — human-readable action timeline
POST /audit/export                     — export to SIEM (Splunk/Sentinel/QRadar/Elastic)
GET  /audit/integrity/verify/{evt_id}  — verify event signature (tamper check)
```

---

## PART 2: LANGUAGE SDKs — ALL 9 RASP LANGUAGES

For each language, **extend the existing RASP agent** in `/rasp/<language>/` into a full **AI Identity Control Plane SDK**. The RASP agents currently handle DLP + prompt injection detection at the HTTP layer. Extend them with:

1. **Agent identity attachment** — every outbound AI call carries agent_id + agent_token
2. **PDP enforcement** — call the Policy Engine before every LLM/tool call
3. **AI Provider interceptors** — provider-specific SDK hooks (not just raw HTTP)
4. **Framework integrations** — LangChain, LlamaIndex, OpenAI SDK, Anthropic SDK, Vercel AI SDK
5. **Telemetry emission** — sign and batch audit events to the control plane

### 2.1 — Python SDK (`/rasp/python/` → `/sdks/python/`)

Extend `aishields_rasp.py` into a proper Python package at `/sdks/python/cyberarmor/`.

**Package structure:**
```
sdks/python/
├── cyberarmor/
│   ├── __init__.py
│   ├── client.py              # CyberArmorClient — main entry point
│   ├── identity/
│   │   ├── agent.py           # AgentIdentity, credential management
│   │   ├── delegation.py      # DelegationChain
│   │   └── token.py           # TokenManager (issue, refresh, revoke)
│   ├── policy/
│   │   ├── enforcer.py        # PolicyEnforcer (sync + async)
│   │   └── decisions.py       # Decision, DecisionType, PolicyViolationError
│   ├── providers/
│   │   ├── base.py            # BaseProviderInterceptor
│   │   ├── openai.py          # OpenAI SDK interceptor (wraps openai.OpenAI)
│   │   ├── anthropic.py       # Anthropic SDK interceptor
│   │   ├── google.py          # Google Generative AI interceptor
│   │   ├── amazon.py          # Amazon Bedrock interceptor (boto3)
│   │   ├── microsoft.py       # Azure OpenAI interceptor
│   │   ├── xai.py             # xAI Grok interceptor
│   │   ├── meta.py            # Meta LLaMA interceptor
│   │   └── perplexity.py      # Perplexity interceptor
│   ├── frameworks/
│   │   ├── langchain.py       # LangChain callback handler + chain wrapper
│   │   ├── llamaindex.py      # LlamaIndex instrumentation (LLM, tools, query engine)
│   │   └── vercel_ai.py       # Vercel AI SDK bridge (for Python backends)
│   ├── middleware/
│   │   ├── fastapi.py         # FastAPI middleware + dependency injection
│   │   ├── django.py          # Django middleware
│   │   ├── flask.py           # Flask before/after request hooks
│   │   └── starlette.py       # Starlette middleware
│   ├── audit/
│   │   ├── emitter.py         # AuditEmitter (async batch + flush)
│   │   └── signer.py          # Event signer (PQC ML-DSA-87)
│   ├── dlp/
│   │   └── scanner.py         # DLP scanner (extend existing patterns)
│   ├── detection/
│   │   └── prompt_injection.py # Prompt injection + jailbreak detection
│   └── config.py              # CyberArmorConfig (env vars + programmatic)
├── pyproject.toml
├── setup.py
└── README.md
```

**Key integration patterns:**

```python
# OpenAI interceptor usage
from cyberarmor import CyberArmorClient
from cyberarmor.providers.openai import protected_openai_client

ca = CyberArmorClient(
    control_plane_url="https://cp.cyberarmor.ai",
    agent_id="agt_01HXYZ",
    agent_secret="<secret>",
)

# Wrap the OpenAI client — all calls are intercepted, policy-checked, and audited
client = protected_openai_client(ca, base_client=openai.OpenAI(api_key=...))
response = client.chat.completions.create(model="gpt-4o", messages=[...])
# ^ Policy enforced, PII redacted, telemetry emitted, all transparent

# LangChain integration
from cyberarmor.frameworks.langchain import CyberArmorCallbackHandler, protect_chain
handler = CyberArmorCallbackHandler(ca)
chain = protect_chain(my_langchain_chain, ca)

# LlamaIndex integration
from cyberarmor.frameworks.llamaindex import CyberArmorInstrumentation
CyberArmorInstrumentation.instrument(ca)  # global monkey-patch for all LlamaIndex calls

# Anthropic integration
from cyberarmor.providers.anthropic import protected_anthropic_client
client = protected_anthropic_client(ca, base_client=anthropic.Anthropic(api_key=...))

# Async support (full asyncio compatibility)
async with ca.async_session() as session:
    result = await session.evaluate_policy(action="llm_call", provider="openai", ...)
```

**FastAPI integration:**
```python
from cyberarmor.middleware.fastapi import CyberArmorMiddleware
app.add_middleware(CyberArmorMiddleware, client=ca, enforce=True)

# Per-route agent context
from cyberarmor.middleware.fastapi import require_agent_identity
@app.post("/invoke")
async def invoke(agent: AgentIdentity = Depends(require_agent_identity)):
    ...
```

---

### 2.2 — Java SDK (`/rasp/java/` → `/sdks/java/`)

Extend the existing Java agent (ASM bytecode instrumentation) into a proper Maven artifact.

**Maven coordinates:** `ai.cyberarmor:cyberarmor-sdk:1.0.0`

**Module structure:**
```
sdks/java/
├── pom.xml                              # Parent POM
├── cyberarmor-core/
│   ├── pom.xml
│   └── src/main/java/ai/cyberarmor/
│       ├── CyberArmorClient.java        # Main client (builder pattern)
│       ├── identity/
│       │   ├── AgentIdentity.java
│       │   ├── CredentialManager.java
│       │   └── DelegationChain.java
│       ├── policy/
│       │   ├── PolicyEnforcer.java      # Sync + CompletableFuture async
│       │   ├── Decision.java
│       │   └── PolicyViolationException.java
│       ├── audit/
│       │   ├── AuditEmitter.java        # Async batch emitter
│       │   └── EventSigner.java
│       └── config/
│           └── CyberArmorConfig.java    # Builder + env var config
├── cyberarmor-providers/
│   └── src/main/java/ai/cyberarmor/providers/
│       ├── openai/OpenAIInterceptor.java          # OkHttp interceptor for OpenAI Java SDK
│       ├── anthropic/AnthropicInterceptor.java
│       ├── google/GoogleAIInterceptor.java        # Vertex AI / Gemini
│       ├── amazon/BedrockInterceptor.java         # AWS SDK v2 ExecutionInterceptor
│       └── azure/AzureOpenAIInterceptor.java
├── cyberarmor-spring/
│   └── src/main/java/ai/cyberarmor/spring/
│       ├── CyberArmorAutoConfiguration.java       # Spring Boot autoconfigure
│       ├── CyberArmorProperties.java              # @ConfigurationProperties
│       ├── AgentIdentityFilter.java               # Servlet filter
│       └── PolicyEnforcerBeanPostProcessor.java   # AOP-based enforcement
├── cyberarmor-langchain4j/                        # LangChain4j integration
│   └── src/main/java/ai/cyberarmor/langchain4j/
│       ├── CyberArmorChatModelWrapper.java
│       └── CyberArmorAiServicesFactory.java
└── cyberarmor-agent/                              # Existing RASP javaagent (enhanced)
    └── src/main/java/ai/cyberarmor/agent/
        └── CyberArmorAgent.java                   # Premain + enhanced instrumentation
```

**Spring Boot autoconfiguration** (`application.yml`):
```yaml
cyberarmor:
  enabled: true
  control-plane-url: https://cp.cyberarmor.ai
  agent-id: agt_01HXYZ
  agent-secret: ${CYBERARMOR_AGENT_SECRET}
  enforce-mode: block  # monitor | block
  providers:
    openai: { intercept: true }
    anthropic: { intercept: true }
    amazon-bedrock: { intercept: true }
```

---

### 2.3 — Go SDK (`/rasp/go/` → `/sdks/go/`)

Extend `aishields_rasp.go` into a proper Go module.

**Module:** `github.com/cyberarmor-ai/cyberarmor-go`

**Package structure:**
```
sdks/go/
├── go.mod
├── go.sum
├── cyberarmor.go             # package cyberarmor — Client, Config
├── identity/
│   ├── agent.go              # AgentIdentity, registration
│   ├── token.go              # TokenManager
│   └── delegation.go         # DelegationChain
├── policy/
│   ├── enforcer.go           # PolicyEnforcer (sync + context-aware async)
│   └── decision.go           # Decision, DecisionType
├── providers/
│   ├── openai/
│   │   └── interceptor.go    # http.RoundTripper for OpenAI Go SDK
│   ├── anthropic/
│   │   └── interceptor.go    # Anthropic Go SDK wrapper
│   ├── google/
│   │   └── interceptor.go    # Google Generative AI Go SDK wrapper
│   ├── amazon/
│   │   └── interceptor.go    # AWS Bedrock SDK interceptor
│   └── azure/
│       └── interceptor.go    # Azure OpenAI interceptor
├── frameworks/
│   └── langchain/
│       └── callback.go       # LangChainGo callback handler
├── middleware/
│   ├── gin.go                # Gin middleware
│   ├── echo.go               # Echo middleware
│   ├── chi.go                # Chi middleware
│   └── http.go               # net/http middleware
├── audit/
│   ├── emitter.go            # Async batch emitter (goroutine pool)
│   └── signer.go             # Event signer
└── examples/
    ├── openai/main.go
    ├── langchain/main.go
    └── bedrock/main.go
```

**Usage pattern:**
```go
import "github.com/cyberarmor-ai/cyberarmor-go"

ca, err := cyberarmor.NewClient(cyberarmor.Config{
    ControlPlaneURL: "https://cp.cyberarmor.ai",
    AgentID:         "agt_01HXYZ",
    AgentSecret:     os.Getenv("CYBERARMOR_AGENT_SECRET"),
})

// Wrap http.Client for any provider
httpClient := &http.Client{
    Transport: ca.NewRoundTripper(http.DefaultTransport),
}

// Or use provider-specific interceptor
import "github.com/cyberarmor-ai/cyberarmor-go/providers/openai"
client := openai.NewProtectedClient(ca, openaiConfig)
```

---

### 2.4 — Node.js / TypeScript SDK (`/rasp/nodejs/` → `/sdks/nodejs/`)

Extend `aishields-rasp.js` into a full TypeScript SDK published to npm.

**npm package:** `@cyberarmor/sdk`

**Package structure:**
```
sdks/nodejs/
├── package.json
├── tsconfig.json
├── src/
│   ├── index.ts                     # Main exports
│   ├── client.ts                    # CyberArmorClient
│   ├── identity/
│   │   ├── agent.ts                 # AgentIdentity
│   │   ├── tokenManager.ts          # TokenManager
│   │   └── delegation.ts            # DelegationChain
│   ├── policy/
│   │   ├── enforcer.ts              # PolicyEnforcer (Promise-based)
│   │   ├── decision.ts              # Decision types
│   │   └── errors.ts                # PolicyViolationError
│   ├── providers/
│   │   ├── openai.ts                # OpenAI SDK interceptor
│   │   ├── anthropic.ts             # Anthropic SDK interceptor
│   │   ├── google.ts                # Google Generative AI interceptor
│   │   ├── amazon.ts                # AWS Bedrock interceptor (@aws-sdk)
│   │   ├── microsoft.ts             # Azure OpenAI interceptor
│   │   ├── xai.ts                   # xAI Grok interceptor
│   │   ├── meta.ts                  # Meta LLaMA interceptor
│   │   └── perplexity.ts            # Perplexity interceptor
│   ├── frameworks/
│   │   ├── langchain.ts             # LangChain.js callback handler
│   │   ├── llamaindex.ts            # LlamaIndex.TS instrumentation
│   │   └── vercelAI.ts              # Vercel AI SDK middleware
│   ├── middleware/
│   │   ├── express.ts               # Express middleware
│   │   ├── fastify.ts               # Fastify plugin
│   │   ├── nextjs.ts                # Next.js API route wrapper
│   │   └── hono.ts                  # Hono middleware
│   └── audit/
│       ├── emitter.ts               # Async batch emitter
│       └── signer.ts                # Event signer
├── dist/                            # Compiled output (CJS + ESM)
└── examples/
    ├── openai-basic/
    ├── langchain-agent/
    ├── vercel-ai-nextjs/
    └── anthropic-claude/
```

**Vercel AI SDK integration** (critical for Next.js/edge deployments):
```typescript
import { CyberArmorClient } from '@cyberarmor/sdk';
import { protectVercelAI } from '@cyberarmor/sdk/frameworks/vercelAI';
import { createOpenAI } from '@ai-sdk/openai';

const ca = new CyberArmorClient({
  controlPlaneUrl: process.env.CYBERARMOR_URL,
  agentId: process.env.CYBERARMOR_AGENT_ID,
  agentSecret: process.env.CYBERARMOR_AGENT_SECRET,
});

// Wrap Vercel AI SDK provider — works with streamText, generateText, generateObject
const openai = protectVercelAI(ca, createOpenAI({ apiKey: process.env.OPENAI_API_KEY }));

// In your Next.js route handler
export async function POST(req: Request) {
  const result = await streamText({
    model: openai('gpt-4o'),  // intercepted, policy-checked, audited
    messages: [...],
  });
  return result.toDataStreamResponse();
}
```

**LangChain.js integration:**
```typescript
import { CyberArmorCallbackHandler } from '@cyberarmor/sdk/frameworks/langchain';
const handler = new CyberArmorCallbackHandler(ca);
const chain = new LLMChain({ llm, prompt, callbacks: [handler] });
```

---

### 2.5 — .NET / C# SDK (`/rasp/dotnet/` → `/sdks/dotnet/`)

Extend `AIShieldsMiddleware.cs` into a full NuGet package.

**NuGet package:** `CyberArmor.SDK`

**Project structure:**
```
sdks/dotnet/
├── CyberArmor.sln
├── CyberArmor.Core/
│   ├── CyberArmor.Core.csproj
│   └── src/
│       ├── CyberArmorClient.cs             # Main client
│       ├── Identity/
│       │   ├── AgentIdentity.cs
│       │   ├── CredentialManager.cs
│       │   └── DelegationChain.cs
│       ├── Policy/
│       │   ├── PolicyEnforcer.cs           # async Task<Decision>
│       │   ├── Decision.cs
│       │   └── PolicyViolationException.cs
│       └── Audit/
│           ├── AuditEmitter.cs             # Channel<T>-based async emitter
│           └── EventSigner.cs
├── CyberArmor.Providers/
│   ├── CyberArmor.Providers.csproj
│   └── src/
│       ├── OpenAI/OpenAIInterceptor.cs     # HttpClient DelegatingHandler
│       ├── Anthropic/AnthropicInterceptor.cs
│       ├── Google/GoogleAIInterceptor.cs
│       ├── Amazon/BedrockInterceptor.cs    # AWS SDK interceptor
│       ├── Azure/AzureOpenAIInterceptor.cs # Azure.AI.OpenAI wrapper
│       └── Perplexity/PerplexityInterceptor.cs
├── CyberArmor.AspNetCore/
│   ├── CyberArmor.AspNetCore.csproj
│   └── src/
│       ├── CyberArmorMiddleware.cs         # IMiddleware
│       ├── ServiceCollectionExtensions.cs  # AddCyberArmor()
│       ├── ApplicationBuilderExtensions.cs # UseCyberArmor()
│       └── AgentIdentityAccessor.cs        # IHttpContextAccessor wrapper
├── CyberArmor.SemanticKernel/             # Microsoft Semantic Kernel integration
│   └── src/
│       ├── CyberArmorKernelPlugin.cs       # IKernelPlugin wrapper
│       ├── CyberArmorPromptFilter.cs       # IPromptRenderFilter
│       └── CyberArmorFunctionFilter.cs     # IFunctionInvocationFilter
└── CyberArmor.MicrosoftCopilot/           # Microsoft CoPilot Studio integration
    └── src/
        └── CopilotStudioConnector.cs       # Copilot Studio custom connector bridge
```

**`appsettings.json` configuration:**
```json
{
  "CyberArmor": {
    "ControlPlaneUrl": "https://cp.cyberarmor.ai",
    "AgentId": "agt_01HXYZ",
    "AgentSecret": "<from Key Vault>",
    "EnforceMode": "Block",
    "Providers": {
      "AzureOpenAI": { "Intercept": true },
      "AmazonBedrock": { "Intercept": true }
    }
  }
}
```

**Semantic Kernel integration:**
```csharp
using CyberArmor.SemanticKernel;

var kernel = Kernel.CreateBuilder()
    .AddCyberArmorProtection(options => {
        options.ControlPlaneUrl = "https://cp.cyberarmor.ai";
        options.AgentId = "agt_01HXYZ";
    })
    .AddAzureOpenAIChatCompletion("gpt-4o", endpoint, apiKey)
    .Build();
```

---

### 2.6 — Ruby SDK (`/rasp/ruby/` → `/sdks/ruby/`)

Extend `aishields_rasp.rb` into a published RubyGem.

**Gem:** `cyberarmor-sdk`

**Structure:**
```
sdks/ruby/
├── cyberarmor-sdk.gemspec
├── lib/
│   ├── cyberarmor.rb                   # Main require
│   └── cyberarmor/
│       ├── client.rb                   # CyberArmor::Client
│       ├── identity/
│       │   ├── agent.rb                # AgentIdentity
│       │   └── token_manager.rb
│       ├── policy/
│       │   ├── enforcer.rb             # PolicyEnforcer (sync + async via concurrent-ruby)
│       │   └── decision.rb
│       ├── providers/
│       │   ├── openai.rb               # ruby-openai gem wrapper
│       │   ├── anthropic.rb            # anthropic-sdk-ruby wrapper
│       │   └── amazon.rb               # aws-sdk-bedrockruntime wrapper
│       ├── frameworks/
│       │   └── langchain.rb            # langchainrb integration
│       └── middleware/
│           ├── rack.rb                 # Rack middleware (enhanced)
│           ├── rails.rb                # Rails engine + concern
│           └── faraday.rb              # Faraday middleware (enhanced)
└── spec/
```

---

### 2.7 — PHP SDK (`/rasp/php/` → `/sdks/php/`)

Extend `aishields_rasp.php` into a Composer package.

**Composer package:** `cyberarmor/sdk`

**Structure:**
```
sdks/php/
├── composer.json
├── src/
│   ├── CyberArmorClient.php
│   ├── Identity/
│   │   ├── AgentIdentity.php
│   │   └── TokenManager.php
│   ├── Policy/
│   │   ├── PolicyEnforcer.php          # PSR-18 HTTP Client based
│   │   └── Decision.php
│   ├── Providers/
│   │   ├── OpenAIInterceptor.php       # openai-php/client wrapper
│   │   ├── AnthropicInterceptor.php
│   │   └── AmazonBedrockInterceptor.php # aws/aws-sdk-php wrapper
│   ├── Framework/
│   │   ├── LaravelServiceProvider.php  # Laravel service provider
│   │   ├── LaravelMiddleware.php
│   │   ├── SymfonyBundle.php           # Symfony bundle
│   │   └── SymfonyMiddleware.php       # Symfony HTTP Kernel middleware
│   └── Middleware/
│       ├── Psr15Middleware.php          # PSR-15 (enhanced)
│       └── Guzzle/GuzzleMiddleware.php  # Guzzle middleware
└── tests/
```

**Laravel integration:**
```php
// config/cyberarmor.php
return [
    'control_plane_url' => env('CYBERARMOR_URL'),
    'agent_id' => env('CYBERARMOR_AGENT_ID'),
    'agent_secret' => env('CYBERARMOR_AGENT_SECRET'),
    'enforce_mode' => 'block', // monitor | block
];

// In AppServiceProvider
use CyberArmor\Framework\LaravelServiceProvider;
// Auto-registered via package discovery
```

---

### 2.8 — Rust SDK (`/rasp/rust/` → `/sdks/rust/`)

Extend `src/lib.rs` into a production-grade async Rust crate.

**Crate:** `cyberarmor-sdk` (crates.io)

**Structure:**
```
sdks/rust/
├── Cargo.toml
├── src/
│   ├── lib.rs                          # Public API + re-exports
│   ├── client.rs                       # CyberArmorClient (Arc<Inner>)
│   ├── config.rs                       # Config (env + builder)
│   ├── identity/
│   │   ├── mod.rs
│   │   ├── agent.rs                    # AgentIdentity
│   │   └── token.rs                    # TokenManager (tokio::spawn refresh loop)
│   ├── policy/
│   │   ├── mod.rs
│   │   ├── enforcer.rs                 # PolicyEnforcer (async)
│   │   └── decision.rs                 # Decision enum
│   ├── providers/
│   │   ├── openai.rs                   # async-openai wrapper + tower layer
│   │   ├── anthropic.rs                # anthropic-rs wrapper
│   │   └── amazon.rs                   # aws-sdk-bedrockruntime wrapper
│   ├── middleware/
│   │   ├── tower.rs                    # Tower Layer + Service (intercepts all HTTP)
│   │   └── axum.rs                     # Axum middleware (feature-gated)
│   ├── audit/
│   │   ├── emitter.rs                  # tokio::mpsc channel-based emitter
│   │   └── signer.rs                   # PQC signing
│   └── error.rs                        # CyberArmorError (thiserror)
└── examples/
    ├── openai_chat.rs
    └── axum_server.rs
```

**Usage:**
```rust
use cyberarmor_sdk::{CyberArmorClient, Config};
use cyberarmor_sdk::providers::openai::ProtectedOpenAIClient;

let ca = CyberArmorClient::new(Config {
    control_plane_url: "https://cp.cyberarmor.ai".into(),
    agent_id: "agt_01HXYZ".into(),
    agent_secret: std::env::var("CYBERARMOR_AGENT_SECRET")?,
    ..Default::default()
}).await?;

// Tower layer for all outbound HTTP
let client = reqwest::Client::builder()
    .build()?
    .with(ca.tower_layer());

// Provider-specific
let openai = ProtectedOpenAIClient::new(&ca, openai_config);
```

---

### 2.9 — C/C++ SDK (`/rasp/c_cpp/` → `/sdks/c_cpp/`)

Extend the existing LD_PRELOAD-based agent with a proper C SDK and C++ wrapper.

**Structure:**
```
sdks/c_cpp/
├── CMakeLists.txt
├── include/
│   ├── cyberarmor.h                    # C public API (C11)
│   └── cyberarmor.hpp                  # C++ wrapper header (C++17)
├── src/
│   ├── cyberarmor.c                    # Core C implementation
│   ├── identity.c                      # Agent identity + token management
│   ├── policy.c                        # Policy enforcer (sync, blocking)
│   ├── audit.c                         # Audit emitter (thread pool)
│   ├── providers/
│   │   ├── libcurl_interceptor.c       # libcurl hook (CURLOPT_DEBUGFUNCTION)
│   │   └── openssl_hook.c              # OpenSSL BIO hook for TLS inspection
│   └── cpp/
│       ├── client.cpp                  # CyberArmor::Client (RAII)
│       ├── policy_enforcer.cpp         # CyberArmor::PolicyEnforcer
│       └── providers/
│           └── openai_client.cpp       # CyberArmor::OpenAIClient
├── preload/
│   └── cyberarmor_preload.c            # LD_PRELOAD entry point (enhanced from existing)
└── examples/
    ├── c_example.c
    └── cpp_example.cpp
```

**C API:**
```c
#include <cyberarmor.h>

cyberarmor_config_t config = {
    .control_plane_url = "https://cp.cyberarmor.ai",
    .agent_id = "agt_01HXYZ",
    .agent_secret = getenv("CYBERARMOR_AGENT_SECRET"),
    .enforce_mode = CYBERARMOR_MODE_BLOCK
};

cyberarmor_handle_t* ca = cyberarmor_init(&config);
cyberarmor_decision_t decision = cyberarmor_evaluate(ca, &request_ctx);
if (decision.type == CYBERARMOR_ALLOW) {
    // proceed
}
cyberarmor_shutdown(ca);
```

---

## PART 3: AI FRAMEWORK INTEGRATIONS

### 3.1 — LangChain Integration (Python + TypeScript)

**Python (`/sdks/python/cyberarmor/frameworks/langchain.py`):**

```python
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.outputs import LLMResult
from cyberarmor import CyberArmorClient

class CyberArmorCallbackHandler(BaseCallbackHandler):
    """LangChain callback handler that enforces CyberArmor policies on every LLM/tool call."""

    def on_llm_start(self, serialized, prompts, **kwargs):
        # Pre-call policy check; raise PolicyViolationError to block

    def on_llm_end(self, response: LLMResult, **kwargs):
        # Post-call audit event emission; apply response-level redaction

    def on_tool_start(self, serialized, input_str, **kwargs):
        # Tool call authorization

    def on_tool_end(self, output, **kwargs):
        # Tool result DLP scanning

def protect_chain(chain, client: CyberArmorClient):
    """Wrap any LangChain chain with CyberArmor enforcement."""

def protected_chat_model(provider: str, model: str, client: CyberArmorClient):
    """Return a LangChain ChatModel pre-wrapped with CyberArmor."""
    # Returns ChatOpenAI / ChatAnthropic / ChatGoogleGenerativeAI / etc.
    # with CyberArmor callback automatically attached

def protected_agent_executor(agent, tools, client: CyberArmorClient):
    """Wrap AgentExecutor with CyberArmor full enforcement."""
```

**TypeScript (`/sdks/nodejs/src/frameworks/langchain.ts`):**

```typescript
import { BaseCallbackHandler } from '@langchain/core/callbacks/base';
import { CyberArmorClient } from '../client';

export class CyberArmorCallbackHandler extends BaseCallbackHandler {
  name = 'CyberArmorCallbackHandler';
  constructor(private readonly ca: CyberArmorClient) { super(); }

  async handleLLMStart(llm, prompts, runId, parentRunId, extraParams) { ... }
  async handleLLMEnd(output, runId, parentRunId) { ... }
  async handleToolStart(tool, input, runId) { ... }
  async handleToolEnd(output, runId) { ... }
  async handleAgentAction(action, runId) { ... }
}

export function protectLangChainLLM<T extends BaseLLM>(llm: T, ca: CyberArmorClient): T
export function protectChatModel<T extends BaseChatModel>(model: T, ca: CyberArmorClient): T
export function protectAgentExecutor(executor: AgentExecutor, ca: CyberArmorClient): AgentExecutor
```

---

### 3.2 — LlamaIndex Integration (Python + TypeScript)

**Python (`/sdks/python/cyberarmor/frameworks/llamaindex.py`):**

```python
from llama_index.core.callbacks import CallbackManager, CBEventType
from llama_index.core.instrumentation import get_dispatcher

class CyberArmorInstrumentation:
    """Global LlamaIndex instrumentation — one call protects all."""

    @classmethod
    def instrument(cls, client: CyberArmorClient, **kwargs):
        """Monkey-patch LlamaIndex global settings to enforce CyberArmor on all calls."""
        # Instruments: LLM calls, embedding calls, retriever calls, query engine calls

    @classmethod
    def uninstrument(cls):
        """Remove instrumentation."""

class CyberArmorEventHandler:
    """LlamaIndex event handler for fine-grained instrumentation."""

    def on_event_start(self, event_type: CBEventType, payload, ...): ...
    def on_event_end(self, event_type: CBEventType, payload, ...): ...

def protected_llm(llm, client: CyberArmorClient):
    """Wrap any LlamaIndex LLM with CyberArmor enforcement."""

def protected_query_engine(engine, client: CyberArmorClient):
    """Wrap a QueryEngine with CyberArmor enforcement."""
```

---

### 3.3 — Vercel AI SDK Integration (TypeScript)

**`/sdks/nodejs/src/frameworks/vercelAI.ts`:**

```typescript
import type { LanguageModelV1, LanguageModelV1CallOptions } from '@ai-sdk/provider';
import { CyberArmorClient } from '../client';

/**
 * Wrap any Vercel AI SDK provider to enforce CyberArmor policies.
 * Compatible with: createOpenAI, createAnthropic, createGoogleGenerativeAI,
 *                  createAmazonBedrock, createAzure, createXai, createMistral, etc.
 */
export function protectVercelAI<T extends Record<string, (...args: any[]) => LanguageModelV1>>(
  ca: CyberArmorClient,
  provider: T,
): T

/**
 * CyberArmor Language Model wrapper implementing LanguageModelV1.
 * Wraps any Vercel AI SDK model — works with streamText, generateText, generateObject, streamObject.
 */
export class CyberArmorLanguageModel implements LanguageModelV1 {
  constructor(
    private readonly ca: CyberArmorClient,
    private readonly inner: LanguageModelV1,
  ) {}

  async doGenerate(options: LanguageModelV1CallOptions): Promise<...> {
    // 1. Pre-call policy check
    // 2. DLP scan of prompt
    // 3. Call inner model
    // 4. DLP scan of response
    // 5. Emit audit event
    // 6. Return (possibly redacted) response
  }

  async doStream(options: LanguageModelV1CallOptions): Promise<...> {
    // Streaming-safe: buffer for policy check, then stream
  }
}

/**
 * Next.js App Router middleware integration.
 * Protects all AI SDK calls within route handlers automatically.
 */
export function withCyberArmor(
  handler: (req: Request) => Promise<Response>,
  ca: CyberArmorClient,
): (req: Request) => Promise<Response>
```

---

### 3.4 — OpenAI SDK Native Integration

Provide **native interceptors** for the official OpenAI SDKs in each language (not just HTTP-level):

**Python:**
```python
# Patches openai.OpenAI and openai.AsyncOpenAI at the method level
from cyberarmor.providers.openai import (
    protected_openai_client,         # sync
    protected_async_openai_client,   # async
    CyberArmorOpenAI,                # drop-in replacement class
)

class CyberArmorOpenAI(openai.OpenAI):
    """Drop-in replacement for openai.OpenAI with CyberArmor enforcement."""
    def __init__(self, cyberarmor_client: CyberArmorClient, **openai_kwargs): ...
```

**TypeScript:**
```typescript
import { CyberArmorOpenAI } from '@cyberarmor/sdk/providers/openai';

// Drop-in replacement for `new OpenAI(...)`
const openai = new CyberArmorOpenAI({
  cyberarmor: ca,
  apiKey: process.env.OPENAI_API_KEY,
});

// Works with all OpenAI SDK methods
const completion = await openai.chat.completions.create({ ... });
const stream = openai.chat.completions.stream({ ... });
const embedding = await openai.embeddings.create({ ... });
```

---

### 3.5 — Anthropic SDK Native Integration

**Python:**
```python
from cyberarmor.providers.anthropic import (
    protected_anthropic_client,
    CyberArmorAnthropic,
)

class CyberArmorAnthropic(anthropic.Anthropic):
    """Drop-in replacement for anthropic.Anthropic with CyberArmor enforcement."""
```

**TypeScript:**
```typescript
import { CyberArmorAnthropic } from '@cyberarmor/sdk/providers/anthropic';

const anthropic = new CyberArmorAnthropic({
  cyberarmor: ca,
  apiKey: process.env.ANTHROPIC_API_KEY,
});

// Full API parity with official Anthropic SDK
const message = await anthropic.messages.create({ ... });
const stream = anthropic.messages.stream({ ... });
```

---

## PART 4: CONNECTORS

### 4.1 — AI Provider Connectors (`/services/ai-router/connectors/`)

Build a connector system where each AI provider is a pluggable connector module.

**Connector interface (Python):**
```python
class AIProviderConnector(ABC):
    provider_id: str
    display_name: str
    supported_capabilities: list[str]  # chat, embeddings, images, audio, etc.

    @abstractmethod
    async def chat_completion(self, request: UnifiedChatRequest) -> UnifiedChatResponse: ...

    @abstractmethod
    async def stream_chat_completion(self, request: UnifiedChatRequest) -> AsyncIterator[UnifiedStreamChunk]: ...

    @abstractmethod
    async def health_check(self) -> ConnectorHealth: ...

    @abstractmethod
    async def count_tokens(self, messages: list[Message]) -> int: ...
```

**Build connectors for:**

1. **`/connectors/openai_connector.py`**
   - `gpt-4o`, `gpt-4o-mini`, `o1`, `o1-mini`, `o3`, `o3-mini`
   - Structured outputs, function calling, vision, DALL-E 3, Whisper, TTS
   - Org/Project-level key support
   - OpenAI Realtime API support

2. **`/connectors/anthropic_connector.py`**
   - `claude-opus-4-6`, `claude-sonnet-4-6`, `claude-haiku-4-5`
   - Extended thinking, tool use, vision, document support
   - Streaming with usage reporting
   - Batching API support

3. **`/connectors/google_connector.py`**
   - `gemini-2.0-flash`, `gemini-2.0-pro`, `gemini-1.5-pro`, `gemini-1.5-flash`
   - Vertex AI support (SA authentication)
   - AI Studio API key support
   - Grounding with Google Search
   - Code execution capability

4. **`/connectors/amazon_connector.py`**
   - AWS Bedrock: Claude on Bedrock, Amazon Titan, Amazon Nova, Llama on Bedrock, Mistral on Bedrock
   - SigV4 authentication + IAM roles
   - Bedrock Guardrails integration
   - Bedrock Knowledge Bases retrieval
   - AWS Region routing

5. **`/connectors/microsoft_connector.py`**
   - Azure OpenAI: `gpt-4o`, `gpt-4`, `o1`, `o3-mini` on Azure
   - Entra ID / Managed Identity authentication
   - Azure AI Foundry integration
   - Deployment-based routing
   - Microsoft CoPilot Studio: Copilot Studio custom connector bridge
   - Phi-4 on Azure AI

6. **`/connectors/xai_connector.py`**
   - `grok-3`, `grok-3-mini`, `grok-3-fast`, `grok-2`
   - OpenAI-compatible API surface (easy to implement)
   - Real-time web search capability
   - Image understanding

7. **`/connectors/meta_connector.py`**
   - `llama-3.3-70b-instruct`, `llama-3.2-90b-vision`, `llama-3.2-11b-vision`, `llama-3.1-405b`
   - Llama API (cloud hosted)
   - Self-hosted Ollama bridge
   - Together AI / Fireworks AI bridge
   - OpenAI-compatible endpoints

8. **`/connectors/perplexity_connector.py`**
   - `sonar-pro`, `sonar`, `sonar-reasoning`, `sonar-reasoning-pro`
   - Online search integration (citations, sources)
   - Real-time information retrieval
   - OpenAI-compatible API surface

**Unified request/response envelope:**
```python
@dataclass
class UnifiedChatRequest:
    messages: list[Message]
    model: str
    provider: str  # resolved by router
    max_tokens: int | None = None
    temperature: float | None = None
    tools: list[Tool] | None = None
    stream: bool = False
    # CyberArmor context (injected by router)
    _agent_id: str | None = None
    _trace_id: str | None = None
    _policy_context: PolicyContext | None = None
```

---

### 4.2 — SIEM & Observability Connectors (ENHANCE `/services/siem-connector/`)

Extend existing SIEM connectors with AI-specific event schemas:

- **Splunk**: AI Action timeline dashboard, alert rules for policy violations
- **Microsoft Sentinel**: Analytic rules, workbooks for agent risk scoring
- **Google SecOps** (Chronicle): YARA-L rules for prompt injection detection
- **Elastic / OpenSearch**: Index templates, Kibana dashboards for AI agent activity
- **IBM QRadar**: Custom DSM for AI identity events
- **Datadog**: Integration via Datadog API (metrics + logs + traces)
- **Dynatrace**: OpenTelemetry-native integration
- **OpenTelemetry**: OTLP exporter for traces/metrics/logs (canonical format)
- **Prometheus**: Metrics scrape endpoint for AI usage metrics

---

### 4.3 — Enterprise Identity Connectors (ENHANCE `/services/identity/`)

Extend the existing Okta/Entra/Ping integration with **human-to-agent delegation**:

- **Okta**: Pull user groups → auto-map to agent permissions; Okta Workflows trigger for agent provisioning
- **Microsoft Entra ID**: Azure Managed Identity for agent credentials; SCIM provisioning
- **Google Workspace**: Directory API integration for team ownership
- **Ping Identity**: PingFederate federation for enterprise SSO chains
- **AWS IAM**: IRSA (IAM Roles for Service Accounts) for EKS-hosted agents
- **HashiCorp Vault**: Secrets backend for provider credentials, agent secrets, PQC keys
- **CyberArk**: Privileged Access Management integration for high-sensitivity agents

---

## PART 5: ADMIN DASHBOARD ENHANCEMENTS (`/admin-dashboard/`)

Extend the existing vanilla JS SPA with AI Identity Control Plane views:

### New Views to Add:

1. **Agent Directory** (`/agents`)
   - List all registered agents with status, last seen, risk score
   - Agent detail: full identity profile, delegation chain, action history
   - Register new agent wizard (step-by-step)
   - Bulk import/export agent configs (YAML)

2. **AI Provider Management** (`/providers`)
   - Configured providers with health status
   - Credential management (masked display, rotation UI)
   - Usage & cost per provider, per agent, per team
   - Quota management & alerts

3. **Policy Studio** (`/policies`)
   - Visual policy editor (condition builder)
   - Policy-as-code view (YAML/Cedar)
   - Simulation: test policy against sample events
   - Policy version history with GitOps link
   - Policy assignment to agents/teams/environments

4. **Action Graph** (`/graph`)
   - Interactive directed graph: human → agent → tools → data
   - Filter by: agent, time range, provider, risk level
   - Timeline view: "what happened in this incident?"
   - Export graph as JSON/GraphML for external analysis

5. **AI Risk Dashboard** (`/risk`)
   - Risk scoring per agent (heuristic: anomaly, volume, sensitivity)
   - Trend charts: policy violations over time
   - Top risky agents, top risky prompts (hashed)
   - Compliance posture for OWASP LLM Top 10 + NIST AI RMF

6. **Delegation Manager** (`/delegations`)
   - Visualize human → agent delegation chains
   - Create/revoke delegations
   - Time-bound delegation with expiry
   - Emergency revocation (kill switch per agent or per human)

7. **SDK & Onboarding** (`/onboarding`)
   - Language selector → show code snippet for that SDK
   - Copy-paste quickstart for every provider + framework combination
   - Agent registration via UI → auto-generate SDK config snippet

---

## PART 6: INFRASTRUCTURE & DEPLOYMENT

### 6.1 — Kubernetes Helm Chart (`/infra/helm/`)

Extend/create Helm chart with AI Identity Control Plane components:

```
infra/helm/cyberarmor/
├── Chart.yaml
├── values.yaml                  # All configurable values
├── values-production.yaml       # Production overrides
├── templates/
│   ├── agent-identity/          # New Agent Identity Service
│   ├── ai-router/               # New AI Router Service
│   ├── audit/                   # Enhanced Audit Service
│   ├── control-plane/           # Existing (enhanced)
│   ├── policy/                  # Existing (enhanced)
│   ├── detection/               # Existing
│   ├── response/                # Existing
│   ├── identity/                # Existing (enhanced)
│   ├── siem-connector/          # Existing (enhanced)
│   ├── compliance/              # Existing
│   ├── runtime/                 # Existing
│   ├── ingress.yaml             # Ingress with cert-manager
│   ├── network-policies.yaml    # Network isolation
│   └── rbac.yaml                # Kubernetes RBAC
```

### 6.2 — Terraform Modules (`/infra/terraform/`)

```
infra/terraform/
├── modules/
│   ├── aws/           # AWS EKS + RDS + ElastiCache + Secrets Manager
│   ├── azure/         # AKS + PostgreSQL Flexible + Redis Cache + Key Vault
│   └── gcp/           # GKE + Cloud SQL + Memorystore + Secret Manager
└── examples/
    ├── aws-saas/
    ├── azure-enterprise/
    └── gcp-hybrid/
```

### 6.3 — Multi-Region Architecture

- **Control Plane**: Globally distributed (multi-region active-passive)
- **Data Plane**: Customer-deployed in their own VPC/VNet
- **Audit Log**: Append-only, replicated, cryptographically signed
- **PDP Cache**: Redis-based decision cache with short TTL (30s) for low-latency enforcement

---

## PART 7: API SPECIFICATION

Generate a complete **OpenAPI 3.1 spec** (`/docs/api/openapi.yaml`) covering all endpoints across all services. Include:

- All Agent Identity Service endpoints
- All Policy Engine endpoints
- All AI Router endpoints
- All Audit endpoints
- Authentication schemes (API key header, Bearer JWT, mTLS)
- Full request/response schemas with examples
- Error codes and reason codes (machine-readable for SDK error handling)
- Webhook schemas (for async approval flows)

---

## PART 8: DEVELOPER EXPERIENCE

### 8.1 — CLI Tool (`/cli/`)

```bash
# Install
brew install cyberarmor  # or npm i -g @cyberarmor/cli

# Usage
cyberarmor agent register --name "sales-assistant" --owner-team sales
cyberarmor agent list
cyberarmor agent rotate-credentials agt_01HXYZ
cyberarmor policy test --policy-file ./policy.yaml --event-file ./test-events.json
cyberarmor audit query --agent agt_01HXYZ --since 24h
cyberarmor provider configure openai --key $OPENAI_API_KEY
cyberarmor sdk generate python --agent agt_01HXYZ --provider openai
```

### 8.2 — SDK Quickstart Code Generator

When a developer registers an agent via the dashboard or CLI, auto-generate a language-specific quickstart snippet:

**Example output for Python + OpenAI:**
```python
from cyberarmor import CyberArmorClient
from cyberarmor.providers.openai import CyberArmorOpenAI

ca = CyberArmorClient(
    control_plane_url="https://cp.cyberarmor.ai",
    agent_id="agt_01HXYZ",  # auto-filled
    agent_secret=os.getenv("CYBERARMOR_AGENT_SECRET"),
)

# Your OpenAI client is now governed by CyberArmor
client = CyberArmorOpenAI(cyberarmor_client=ca)
response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Hello"}]
)
```

### 8.3 — Webhook Support

Enable async workflows (e.g., REQUIRE_APPROVAL decisions):

```
POST /webhooks/register          — register a webhook endpoint
GET  /webhooks                   — list webhooks
DELETE /webhooks/{id}            — remove webhook

# Webhook event types:
agent.registered
agent.credential_rotated
policy.violation
policy.approval_required
policy.approval_granted
policy.approval_denied
audit.anomaly_detected
provider.quota_exceeded
```

---

## IMPLEMENTATION PRIORITIES

Build in this sequence:

### Phase 1 — Identity Core (Weeks 1-4)
1. Agent Identity Service (`/services/agent-identity/`)
2. Credential issuance (JWT + wrapped API key vault)
3. Python SDK: identity + OpenAI provider interceptor
4. TypeScript SDK: identity + OpenAI + Vercel AI SDK
5. Dashboard: Agent Directory + Provider Management

### Phase 2 — Policy & Enforcement (Weeks 5-8)
1. Policy Engine enhancements (Cedar-style DSL, new decision types)
2. Python SDK: policy enforcer + LangChain integration
3. TypeScript SDK: policy enforcer + LangChain.js + LlamaIndex.TS
4. Go SDK: identity + policy + HTTP middleware
5. .NET SDK: identity + policy + Semantic Kernel
6. Dashboard: Policy Studio + Simulation

### Phase 3 — Multi-Provider Router (Weeks 9-12)
1. AI Provider Router service
2. All 8 provider connectors (OpenAI, Anthropic, Google, Amazon, Microsoft, xAI, Meta, Perplexity)
3. Python SDK: all provider interceptors + LlamaIndex
4. TypeScript SDK: all provider interceptors
5. Dashboard: Provider Management (health, usage, cost)

### Phase 4 — Full SDK Coverage + Audit (Weeks 13-16)
1. Java SDK (Maven + Spring Boot + LangChain4j)
2. Rust SDK (Tower/Axum middleware)
3. Ruby SDK (Rack + Rails + Faraday)
4. PHP SDK (Laravel + Symfony)
5. C/C++ SDK (enhanced LD_PRELOAD + C++ wrapper)
6. Audit service + Action Graph
7. Dashboard: Action Graph + Risk Dashboard + Delegation Manager

### Phase 5 — Enterprise Hardening (Weeks 17-20)
1. Kubernetes Helm chart (production-grade)
2. Terraform modules (AWS/Azure/GCP)
3. SIEM connector enhancements (OpenTelemetry, Datadog, Dynatrace)
4. Enterprise identity connectors (HashiCorp Vault, CyberArk)
5. CLI tool
6. Full OpenAPI spec + SDK documentation site
7. SOC 2 Type II evidence collection (leverage existing `/services/compliance/`)

---

## NON-NEGOTIABLE QUALITY REQUIREMENTS

Every component you build must meet these standards:

1. **Performance**: PDP evaluation < 5ms p99 (cache hot path), < 50ms p99 (cold path)
2. **Availability**: Control plane 99.9% SLA; data plane enforcement continues if CP unreachable (fail-open or fail-closed per config)
3. **Security**: All credentials encrypted at rest (AES-256-GCM + PQC KEK). All audit events signed (ML-DSA-87). No plaintext secrets ever logged.
4. **Multi-tenancy**: Complete tenant isolation — one tenant cannot see another's agents, policies, or events. Row-level security in PostgreSQL.
5. **SDK Consistency**: All language SDKs must have identical behavior for: policy enforcement, telemetry emission, error codes, and retry logic.
6. **Idempotency**: All registration and mutation APIs must be idempotent (safe to retry).
7. **Observability**: Every service exposes `/health`, `/ready`, `/metrics` (Prometheus format). All requests have trace IDs (OpenTelemetry W3C Trace Context).
8. **Backwards Compatibility**: Existing RASP agents (`/rasp/`) must continue working unchanged. New SDK is additive, not breaking.
9. **Documentation**: Every public SDK function must have docstrings/JavaDoc/GoDoc/JSDoc with parameter descriptions and usage examples.
10. **Testing**: Unit tests for policy evaluation logic, integration tests for each provider connector, and end-to-end tests for the full enforcement flow.

---

## BRANDING & NAMING

- **Product Name**: CyberArmor AI Identity Control Plane
- **Tagline**: "The Identity Layer for AI Agents"
- **SDK package names**: `cyberarmor-sdk` (Python), `@cyberarmor/sdk` (npm), `ai.cyberarmor:cyberarmor-sdk` (Maven), `github.com/cyberarmor-ai/cyberarmor-go` (Go), `CyberArmor.SDK` (NuGet), `cyberarmor-sdk` (gem + crates.io + Composer)
- **Environment variables prefix**: `CYBERARMOR_*` (e.g., `CYBERARMOR_URL`, `CYBERARMOR_AGENT_ID`, `CYBERARMOR_AGENT_SECRET`)
- **Maintain dual-branding compatibility** with existing `AISHIELDS_*` variables (accept both, prefer `CYBERARMOR_*`)
- **Preserve existing Makefile targets** (`dist-oss` → AIShields branding, `dist-commercial` → CyberArmor branding)

---

## DELIVERABLES CHECKLIST

Upon completion, the following must exist and be functional:

- [ ] `/services/agent-identity/` — Agent Identity Service
- [ ] `/services/ai-router/` — AI Provider Router with all 8 provider connectors
- [ ] `/services/audit/` — Dedicated Audit & Action Graph service
- [ ] `/services/policy/` — Enhanced Policy Engine (Cedar DSL + new decision types)
- [ ] `/sdks/python/` — Python SDK (full, with all providers + frameworks)
- [ ] `/sdks/java/` — Java SDK (Maven multi-module, Spring Boot, LangChain4j)
- [ ] `/sdks/go/` — Go SDK (Go module, gin/echo/chi/http middleware)
- [ ] `/sdks/nodejs/` — TypeScript SDK (npm, ESM+CJS, all providers + Vercel AI)
- [ ] `/sdks/dotnet/` — .NET SDK (NuGet, ASP.NET Core, Semantic Kernel)
- [ ] `/sdks/ruby/` — Ruby SDK (gem, Rack, Rails, Faraday)
- [ ] `/sdks/php/` — PHP SDK (Composer, Laravel, Symfony)
- [ ] `/sdks/rust/` — Rust SDK (crate, Tower/Axum middleware)
- [ ] `/sdks/c_cpp/` — C/C++ SDK (CMake, LD_PRELOAD, libcurl, C++ wrapper)
- [ ] `/cli/` — CLI tool
- [ ] `/docs/api/openapi.yaml` — Complete OpenAPI 3.1 spec
- [ ] `/infra/helm/cyberarmor/` — Production Helm chart
- [ ] `/infra/terraform/` — Terraform modules (AWS/Azure/GCP)
- [ ] `/admin-dashboard/` — Enhanced dashboard with all 7 new views
- [ ] All existing `/rasp/` agents remain functional (backwards compatibility)
- [ ] All existing `/services/` remain functional and enhanced (not replaced)

---

*This prompt was generated from analysis of the CyberArmor/AIShields codebase (`/rasp/` 9 languages, `/services/` 11 services, `/extensions/` 9 platforms) and the AI Identity Control Plane architecture document. The target architecture transforms the existing AI security enforcement platform into a complete "Okta for AI Agents" identity control plane while preserving all existing capabilities.*
