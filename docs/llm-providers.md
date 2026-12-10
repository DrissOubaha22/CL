# Choosing a model provider

Aegis uses a model for two jobs only (spec §4.2, §8.1):

* **extraction**: reading a public vendor advisory page and returning
  structured fields, validated against a schema;
* **drafting**: writing bulletin prose from the public intel record.

Neither job ever sees client data: the privacy guard refuses any payload
holding a tenant's hostnames, IPs or names before a request is sent. With
the model off (`AEGIS_LLM_ENABLED=false`) Aegis still works: bulletins are
drafted from a deterministic template and PSIRT extraction is skipped.

## 1. The two settings

| Setting | Values | Meaning |
|---|---|---|
| `AEGIS_LLM_PROVIDER` | `anthropic` | Anthropic's hosted API (the default) |
| | `self_hosted` | a model you run yourself, at `AEGIS_LLM_BASE_URL` |
| | `third_party` | another company's hosted API, at `AEGIS_LLM_BASE_URL` |
| `AEGIS_LLM_API_FORMAT` | `anthropic` | the Messages API (default) |
| | `openai` | the Chat Completions format most other providers accept |

`AEGIS_LLM_MODEL` is the provider's model id; `AEGIS_LLM_API_KEY` its key
(local servers usually need none).

### What the `openai` format does

`aegis.ai.openai_compat.OpenAiCompatibleLlmClient` POSTs to
`{AEGIS_LLM_BASE_URL}/chat/completions`. Providers support different
subsets of that API, so it degrades instead of assuming:

1. Structured output is requested with `response_format: json_schema`.
2. If the endpoint answers 400, it retries with JSON mode
   (`json_object`) and the schema written into the prompt.
3. If that is rejected too, it asks for JSON in the prompt alone.

The mode that worked is remembered. Whatever the mode, the reply is
validated against the pydantic schema in Aegis, so a model that ignores the
request cannot hand over a malformed object: it fails with an error
instead. OpenAI's reasoning models refuse `max_tokens`; the client switches
to `max_completion_tokens` when told so. Timeouts, 429 and 5xx are retried
`AEGIS_LLM_MAX_RETRIES` times, honouring `Retry-After`. `AEGIS_LLM_EFFORT`
is Anthropic-specific and is not sent.

The `anthropic` format pointed at a non-Anthropic server (Ollama,
llama.cpp, LiteLLM) now also falls back: if the server rejects structured
outputs or `output_config` with a 400, the request is repeated without them
and the JSON is validated the same way. Against Anthropic's own API a 400
is reported, never retried.

### Retention (spec §8.3)

With `AEGIS_LLM_REQUIRE_ZERO_RETENTION=true` (the default):

* `anthropic` needs an explicit `AEGIS_LLM_API_KEY`, the key of the
  zero-retention account;
* `self_hosted` is accepted: the data does not leave your machines;
* `third_party` is **refused**. Aegis cannot read another provider's data
  terms, and several free tiers keep prompts to train on. To use one, read
  its terms and set `AEGIS_LLM_REQUIRE_ZERO_RETENTION=false` deliberately.
  What would be retained is public CVE and advisory text, never client
  data, but the decision is yours, not a default.

## 2. Configuration examples

Inside Docker, `localhost` is the container itself: a model running on your
Windows or Mac machine is at `host.docker.internal`.

**Ollama on your machine (free, private)**

```
AEGIS_LLM_PROVIDER=self_hosted
AEGIS_LLM_API_FORMAT=openai
AEGIS_LLM_BASE_URL=http://host.docker.internal:11434/v1
AEGIS_LLM_MODEL=llama3.1:8b
```

Any model you have pulled with `ollama pull` works; larger models extract
more reliably. vLLM, LM Studio (`:1234/v1`) and llama.cpp's `llama-server`
(`:8080/v1`) are configured the same way.

**OpenAI**

```
AEGIS_LLM_PROVIDER=third_party
AEGIS_LLM_API_FORMAT=openai
AEGIS_LLM_BASE_URL=https://api.openai.com/v1
AEGIS_LLM_MODEL=gpt-5-mini
AEGIS_LLM_API_KEY=sk-...
AEGIS_LLM_REQUIRE_ZERO_RETENTION=false
```

The other hosted providers differ only in base URL, model and key:

| Provider | `AEGIS_LLM_BASE_URL` | Example `AEGIS_LLM_MODEL` |
|---|---|---|
| Google Gemini | `https://generativelanguage.googleapis.com/v1beta/openai` | a Flash or Flash-Lite model id from the Gemini model list |
| Groq | `https://api.groq.com/openai/v1` | `openai/gpt-oss-120b` |
| OpenRouter | `https://openrouter.ai/api/v1` | any listed id; free ones end in `:free` |
| DeepSeek | `https://api.deepseek.com` | `deepseek-flash` |
| Mistral | `https://api.mistral.ai/v1` | `mistral-small-latest` |
| xAI | `https://api.x.ai/v1` | a Grok model id from xAI's model list |

Check the provider's model list for current ids: they change often.

## 3. Comparison (December 2026)

Prices are USD per million input / output tokens. Claude prices are
Anthropic's; the others come from third-party price trackers and conflict
in places, so check the provider's own pricing page before committing.

"Per 1,000 extractions" assumes a full advisory page: about 10,000 input
tokens (the 40,000-character cap) and 500 output tokens per call. Drafting
is cheaper: about 1,500 in and 600 out.

| Model | Input / output | Per 1,000 extractions | Free tier | Notes for Aegis |
|---|---|---|---|---|
| Claude Opus 5.5 (default) | $4 / $20 | ~$50 | none | native structured outputs and effort; zero-retention accounts available |
| Claude Sonnet 5.5 | $2 / $10 | ~$25 | none | same, half the price |
| Claude Haiku 5.5 | $0.10 / $0.50 | ~$1.25 | none | cheapest hosted option at this volume; no code change |
| OpenAI GPT-5.5 | $5 / $30 | ~$65 | none | top of OpenAI's range |
| OpenAI GPT-5 | $1.25 / $10 | ~$17.50 | none | `json_schema` supported |
| OpenAI GPT-5 mini | $0.25 / $2 | ~$3.50 | none | |
| Gemini Flash | $0.75 / $3.75 (rising to $1.50 / $7.50 on 1 Jan 2027) | ~$9.40 | Flash and Flash-Lite, low daily caps | free-tier prompts may be used to improve Google's products |
| Gemini Flash-Lite | $0.25 / $1.50 | ~$3.25 | yes | |
| DeepSeek V4.1 Flash | $0.30 / $1.20 (about half off-peak) | ~$3.60 | none | if `json_schema` is rejected, the client falls back to JSON mode |
| DeepSeek V4 Pro | $1.32 / $3.96 | ~$15 | none | |
| Groq GPT-OSS 120B | $0.15 / $0.60 | ~$1.80 | about 30 req/min, 1,000 req/day, 200K tokens/day | very fast; a 10K-token page is 5% of the free daily tokens |
| xAI Grok (flagship) | $2 / $6 | ~$23 | none | |
| xAI Grok 4.3 | $1.25 / $2.50 | ~$14 | none | |
| Mistral Small | about $0.10 / $0.30 | ~$1.15 | API now needs prepaid credit, by recent reports | |
| OpenRouter `:free` models | $0 | $0 | 50 req/day (1,000 after a one-time $10 top-up) | failed calls count; free models come and go |
| Ollama / vLLM, self-hosted | $0 per token | $0 | n/a | your hardware; satisfies zero retention |

### Effectiveness

Public leaderboards rank frontier models only, and they disagree with each
other in December 2026. Aggregators of the Artificial Analysis Intelligence
Index put Claude Fable 5.2 first (65), then Gemini 4 Neon and GPT-6.2 Astra
(62), with Claude Opus 5.5 at 59. No comparable score was found for the
cheap models above.

For Aegis the ranking matters less than it seems. Both jobs are bounded:
reading a page into a fixed schema, and writing a few paragraphs from a
template. What decides quality here is:

1. **Schema adherence.** Native structured outputs (Claude, OpenAI, Gemini)
   fail least often. JSON-mode-only or prompt-only providers work but fail
   validation more often, mostly with small local models. A failed
   validation is an error, never a wrong fact.
2. **Reading long, messy pages.** Small local models (under about 14B
   parameters) miss facts on 10K-token advisory pages more often than
   hosted mid-size models.
3. **Not following instructions planted in the page.** Fetched pages are
   wrapped as untrusted data. Larger models respect that boundary more
   reliably.

### Recommendations

* **Best quality, no change:** keep Claude (Opus 5.5 or Sonnet 5.5).
* **Cheapest hosted:** Claude Haiku 5.5 (about $1.25 per 1,000
  extractions) needs no new format at all. Groq GPT-OSS 120B and Mistral
  Small are in the same range through the `openai` format.
* **Free and private:** Ollama with the largest model your machine runs.
  It is the only free option that keeps zero retention on.
* **Free and hosted, for testing:** Groq's free tier, then Gemini's free
  tier. Both need `AEGIS_LLM_REQUIRE_ZERO_RETENTION=false`, and Gemini's
  free tier may use your prompts for training.
