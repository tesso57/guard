# Guard

Guard is a Pi coding agent extension. When enabled, it sends each tool call to the [OpenAI Decisions API](https://platform.openai.com/docs/guides/decisions) before Pi executes it.

## Install

```bash
pi install git:github.com/tesso57/guard
export GUARD_OPENAI_API_KEY=your-guard-key
```

The default model is `gpt-6-luna`. Guard uses its own key independently of Pi.

## How a call is judged

Guard sends a bounded view of the pending call, recent user instructions, other calls in the same message, and relevant files it can inspect. It redacts recognized secrets and withholds arguments and file contents it identifies as sensitive. Only files inside the working directory can be attached.

| Decision | What happens |
|---|---|
| Allow | Guard releases the call after rechecking the session and judgement context for the original input. |
| Confirm | Guard asks the user to allow the current call. No available UI means the call is blocked. |
| Block | Pi receives the reason and stops the call. |

If the API fails or its key is unavailable, Guard blocks the call. Every eligible call makes a fresh judgement request, including repeated reads and calls formerly covered by a rule or extension grant. Repository and remembered rules are no longer used. A confirmation applies to that call only.

This mode relies on the Decisions API for risk judgement. The former local hard-deny rules and automatic allowances are no longer applied.
Load Guard after extensions that modify tool call arguments, so Guard sees their changes before it judges the call.

## Commands

| Command | What it does |
|---|---|
| `/guard` | Show the current status, model and whether the key is configured |
| `/guard on` / `/guard off` | Enable or disable Guard for this session |
| `/guard check <cmd>` | Judge a Bash command without executing it |
| `/guard log [n]` | Show recent decisions from `audit.jsonl` |
| `/guard reload` | Reload settings |

## Configuration

Guard reads `guard/config.json` and writes `guard/audit.jsonl` under the Pi agent data directory, usually `~/.pi/agent`. Each field is optional.

```json
{
  "disabled": false,
  "api": { "model": "gpt-6-luna", "baseUrl": "https://api.openai.com/v1", "timeoutMs": 6000 },
  "context": { "userMessages": 3, "toolCalls": 8, "maxFieldChars": 12000 },
  "confirmation": { "timeoutMs": 600000 },
  "thresholds": { "confirmScore": 2.5 }
}
```

`RISK_MODEL`, `OPENAI_BASE_URL`, `RISK_TIMEOUT_MS`, and `RISK_CONFIRM_AT` override `api.model`, `api.baseUrl`, `api.timeoutMs`, and `thresholds.confirmScore`. Setting `disabled: true` or `RISK_DISABLE=1` disables the extension across sessions.

## Development

Run `npm ci` and `npm run check`. The check runs type checking, unused-code detection, tests, package and startup checks, and a real Pi session with a scripted model and mocked Decisions responses.
