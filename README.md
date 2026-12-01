# Open Action Record (OAR)

**Your agent says it did it. OAR proves what actually changed, and who approved it.**

[![CI](https://github.com/openactionrecord/oar/actions/workflows/ci.yml/badge.svg)](https://github.com/openactionrecord/oar/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/code-Apache--2.0-blue.svg)](LICENSE)
[![Spec: CC BY 4.0](https://img.shields.io/badge/spec-CC%20BY%204.0-lightgrey.svg)](SPEC.md)
[![npm](https://img.shields.io/npm/v/@openactionrecord/core.svg?label=%40openactionrecord%2Fcore)](https://www.npmjs.com/package/@openactionrecord/core)
[![PyPI](https://img.shields.io/pypi/v/open-action-record.svg?label=open-action-record)](https://pypi.org/project/open-action-record/)

<p align="center"><img src="docs/oar-demo-database.gif" alt="The one-minute OAR database demo in a terminal: a routine cleanup confirmed, deleting the customers table held and rejected by a person, deleting the backups blocked, a migration that reported applied but added nothing recorded as NOT confirmed, records timestamped by DigiCert, and an edited record failing verification" width="860"></p>

**Get started**

| | | |
|---|---|---|
| **See it, nothing to install** | [Open the playground](https://openactionrecord.github.io/oar/) | Signed records from the database demo, verified in your browser. Press a tamper button and watch verification fail. |
| **Run it (1 minute)** | `npx @openactionrecord/cli demo --database` | Needs Node.js 20+. No account, no setup. For a payments agent whose access is revoked mid-action, use `--payouts`. |
| **Record your own agent (5 minutes)** | [Quickstart](docs/QUICKSTART.md) | A runnable example with a real database, then how to point it at your system and your agent's tools. |
| **Check it against the rules** | [OAR and the rules](https://openactionrecord.github.io/oar/rules.html) ([source](docs/REGULATORY-MAPPING.md)) | How OAR records line up with the EU AI Act, payment rules, GDPR, New York DFS and OSFI E-23, and what is not covered yet. |

AI agents now delete rows, deploy code, change customer accounts and issue refunds. When one gets it wrong, logs tell you a tool was called. They don't tell you **whether a person approved that exact action**, **what it actually changed**, or **whether the system of record agrees**. And they were written by the system you are trying to check.

Open Action Record is an open format and toolkit for signed, verifiable records of agent actions:

- **Approval of the exact action.** When a rule holds an action, the record shows who approved it, bound to that one action and to what the approver was shown (this payment, this amount, this payee). An approval can't be reused for anything else, whether it came from a passkey or from an outside service such as a bank app or a SIM check.
- **Authority checked again at commit.** A decision records the outside artifacts it relied on (a delegated token, an OAuth grant, a session, an approval service's result) by digest. Just before the action commits, each one is checked again; if one was revoked or expired in between, the action doesn't run and the record says why.
- **What actually changed.** The execution record commits to the affected state before and after. A separate confirmation reads the system of record back. An agent that reports success without effect shows up as **NOT confirmed**.
- **Safe to share.** Amounts, parameters, IDs and state are salted commitments. Share a bundle with an auditor, an insurer or a customer without revealing anything, then disclose field by field.
- **Verifiable offline, with open tools.** Ed25519 signatures, per-agent hash chains, an optional separate sealing service, and optional RFC 3161 timestamps from an outside authority. Three independent verifiers: TypeScript, browser (WebCrypto) and Python.
- **Adds to what you have.** Already sign tool calls with another receipt format? Point an OAR record at it with `external_ref` and add the approval and outcome evidence it lacks.

## See it in one minute

```bash
npx @openactionrecord/cli demo --database   # an AI operations agent on a production database
npx @openactionrecord/cli demo --payouts    # a payments agent whose token is revoked mid-action
npx @openactionrecord/cli demo              # an AI support agent at an online store
```

No Node.js? Use the [playground](https://openactionrecord.github.io/oar/), or [![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/openactionrecord/oar?quickstart=1) and run `pnpm demo --database`.

The database demo: an AI operations agent takes four actions. OAR records each one, an outside authority timestamps them, the bundle verifies, an edit to it is caught, and a false success shows up:

```text
1. The agent deletes 120 expired sessions, a routine cleanup.
   ✔ deleted, and the database confirms it
2. The agent tries to delete the customers table.
   held: deleting a table needs a person → Maya, the database owner, rejects it
   ✘ rejected: the table was never deleted (recorded)
3. The agent tries to delete the database backups.
   ✘ blocked: no rule allows deleting backups (recorded, not executed)
4. A schema migration. The migration tool answers "applied"… but a bug means the column was never added.
   ✘ the agent reported success; the read-back shows no new column. Recorded as NOT confirmed.

   ✔ timestamped by DigiCert SHA256 RSA4096 Timestamp Responder 2026 1

✔ All 9 records passed verification.  [Sealed and timestamped by an outside authority]

✘ run_migration → database  Executed, but the system of record does NOT show it
    decision     Allowed by policy:database-rules-v2 (approved_migration)
    execution    Executed; state before and after recorded
    confirmation NOT confirmed in the system of record (outcome_missing)

Now someone edits the record to pretend deleting the customers table never needed a person:
✘ Verification failed: Issuer signature, Seal, Checkpoint coverage, Chain check failed.
```

**A permission revoked mid-action** (`npx @openactionrecord/cli demo --payouts`): an AI payments agent pays suppliers with a token a finance manager delegated to it. A $4,200 payout runs and is confirmed. A $9,800 payout to a new payee is approved, then the manager revokes the token; the re-check just before the money moves catches it, nothing is paid, and the record shows the payout as **refused**, with the token it relied on by digest.

The store demo tells the same story with a $1,900 refund held for approval, an 80% discount blocked, and a $45 refund the payment API called "succeeded" that never happened. Every run writes `oar-demo/evidence.json` and an offline `verify.html` you can open in a browser.

## Record your own agent

**New here? Follow the [5-minute quickstart](docs/QUICKSTART.md):** a runnable database example with a real SQLite database, then how to point it at your own system and your agent's tools.

```bash
npm install @openactionrecord/core
```

```ts
import { createRecorder, generateSigningKey, verifyBundle } from '@openactionrecord/core';

const oar = createRecorder({ issuer: generateSigningKey('my-agent-2026'), org: 'acme', agent: 'support-bot' });

const out = await oar.run({
  type: 'refund',
  target: 'stripe',
  params: { order: '1142', amountCents: 190_000 },            // committed, never written in clear
  check: (p) => (Number(p.amountCents) > 125_000 ? { result: 'held', reasons: ['over_approval_limit'] } : { result: 'allowed' }),
  approve: async () => ({ approver: 'jordan', approved: await askOnSlack() }),
  readState: () => getOrderState('1142'),                       // read before and after
  execute: () => stripe.refunds.create({ payment_intent: pi, amount: 190_000 }),
  targetRef: (refund) => refund.id,
  confirm: async (refund) => (await stripe.refunds.retrieve(refund.id)).status === 'succeeded',
});

const bundle = await oar.bundle();                                // discloses nothing by default
verifyBundle(bundle).result;                                      // "pass"
```

**Python:** `pip install open-action-record`, then the same thing with `Recorder(...).run(...)` (sync or async). See [python/](python).

**MCP servers:** `npm install @openactionrecord/mcp`, then `recordTools(server, oar, { target })` before registering tools: every call is recorded with its rule decision, the caller's access token re-checked just before the tool runs, and the outcome. See [packages/mcp](packages/mcp).

**Hermes Agent:** `hermes plugins install openactionrecord/oar/integrations/hermes --enable` records every approval decision (who or what approved, on which surface, and whether the call then succeeded) as verifiable records, without writing commands in clear. See [integrations/hermes](integrations/hermes).

Every path is recorded: allowed, held, approved, rejected, denied, failed, confirmed and not confirmed. Errors from `execute` are recorded, then re-thrown. Prefer explicit steps? Use `oar.decide()`, `oar.approve()`, `oar.execute()` and `oar.confirm()`.

Runnable examples, all tested in CI (from a clone: `pnpm install && pnpm build`, then `npx tsx examples/quickstart.ts`):

| Example | Shows |
|---|---|
| [`examples/quickstart.ts`](examples/quickstart.ts) | A refund end to end, written to `evidence.json` |
| [`examples/tool-wrapper.ts`](examples/tool-wrapper.ts) | Wrap any tool (MCP handlers, OpenAI Agents SDK, LangChain) once; every call is recorded |
| [`examples/sealer-server.ts`](examples/sealer-server.ts) | A separate sealing service over HTTP, so the issuer can't rewrite its own history |
| [`examples/add-to-another-receipt.ts`](examples/add-to-another-receipt.ts) | Add approval and outcome evidence to a receipt in another format |

## Verify a bundle

```bash
npx @openactionrecord/cli verify evidence.json --cross-check   # reference verifier + independent WebCrypto verifier
npx @openactionrecord/cli html evidence.json                    # a self-contained page that verifies offline
pip install open-action-record && oar-verify evidence.json     # Python
```

Pass `--keys` with the key sets the issuer and sealing service publish (at `/.well-known/aar-keys.json`) to rule out a substituted bundle.

## How it works

```mermaid
sequenceDiagram
    participant A as Agent
    participant O as Your code + OAR recorder
    participant P as Person
    participant S as System of record
    participant L as Sealing service (optional)
    A->>O: refund $1,900 on order 1142
    O->>O: rules: over $1,250 → held
    O-->>L: seal decision record (digest only)
    O->>P: approve this exact refund?
    P->>O: approved (jordan)
    O->>S: read state (before)
    O->>S: refund
    O->>S: read state (after)
    O->>S: read back: is the refund there?
    O-->>L: seal approval, execution, confirmation
    L-->>L: hash-chained log, signed checkpoints, RFC 3161 timestamp
```

Each record is signed by the issuer and links to the agent's previous record. A sealing service, run separately with its own key, countersigns each record's digest and signs checkpoints over its log. An outside timestamp authority can timestamp those checkpoints. Every verifier reports the **evidence level** it reached:

| Level | What it means |
|---|---|
| Issuer-signed | Any change to a record shows. The issuer could still rewrite its own history. |
| Sealed | Also countersigned by a separate sealing service and covered by its hash-chained log. |
| Timestamped | Sealed, and an outside authority timestamped the checkpoint: nobody can change, delete or backdate the record without it showing. |

The full format is in **[SPEC.md](SPEC.md)**.

## How OAR compares

| | Application logs | Tool-call receipts | **Open Action Record** |
|---|---|---|---|
| Tamper-evident | No | Yes | Yes, plus optional separate sealing and outside timestamps |
| Records the rule decision | Sometimes | Often | Yes, with the rules' digest |
| Approval bound to the exact action | No | Rarely | Yes (button or passkey) |
| State before and after the change | No | No | Yes, as commitments |
| Confirmation read back from the system of record | No | No | Yes; false success shows as NOT confirmed |
| Safe to share without personal data | No | Varies | Yes: salted commitments, selective disclosure |
| Verify offline, in a browser | No | Varies | Yes, three independent verifiers |

## Packages

| Package | |
|---|---|
| [`@openactionrecord/core`](packages/core) | Write records (`createRecorder`), run a sealing service, verify, summarise. Node.js 20+. |
| [`@openactionrecord/cli`](packages/cli) | `oar demo`, `oar verify`, `oar inspect`, `oar html`, `oar keygen` |
| [`@openactionrecord/mcp`](packages/mcp) | Record every tool call on an MCP server, with the caller's token re-checked before the tool runs |
| [`open-action-record`](python) | Python: write and verify records, `oar-verify`, and the Hermes Agent plugin |
| [Playground](packages/web) | A static page that verifies bundles in the browser |
| [Test vectors](vectors) | Every verifier must pass them. They include records written by the first implementation. |

## Implementations wanted

OAR is meant to be written and verified by many tools, not one. A second implementation, in another language or inside another project, is the most useful contribution there is. Good places to start:

| Wanted | What it involves |
|---|---|
| **A verifier in Go or Rust** | Implement checks 1 to 8 of [SPEC.md](SPEC.md) section 6. You are done when it reaches the expected result on every case in [`vectors/`](vectors). |
| **An adapter for an agent framework** | LangChain or LangGraph, the OpenAI Agents SDK, the Vercel AI SDK, CrewAI. Wrap tool calls the way [`packages/mcp`](packages/mcp) does. |
| **Output from an existing receipt or audit tool** | If your project already logs agent actions, emit OAR records alongside, or point at your receipts with `external_ref` ([example](examples/add-to-another-receipt.ts)). |
| **An outcome reader** | Read back from Stripe, Shopify, Postgres or another system of record to confirm what changed. |

Open an issue to say you're starting, so others can find your work. Implementations that pass the vectors are listed in the specification's Internet-Draft as running code.

## Roadmap

- More ready-made adapters: OpenAI Agents SDK, LangChain, Vercel AI SDK, Claude Code hooks (MCP servers and Hermes Agent are done)
- Outcome readers for Stripe, Shopify and Postgres
- COSE encoding and a SCITT registration profile
- Publishing checkpoints to a public transparency log

Want one of these sooner, or something else? [Open an issue](https://github.com/openactionrecord/oar/issues).

If OAR is useful to you, a star helps other developers find it.

## FAQ

**Is OAR a standard?** It's an open format with a public specification, free to implement. It isn't an industry standard. Its approval and outcome evidence is designed to be added to other agent receipt formats. The specification has been submitted to the IETF as an individual Internet-Draft for the SCITT working group, now at revision -01 ([sources and Datatracker links](draft/)). An Internet-Draft is a work in progress, not an IETF standard.

**Do I need a service or an account?** No. Everything here runs locally. The sealing service is a small piece you can run yourself ([example](examples/sealer-server.ts)). Outside timestamps use any RFC 3161 authority; DigiCert's is free.

**Does it store personal data?** Records hold salted commitments, never values. You keep the salts and disclose values only to the people who need them.

**Who maintains it?** The Open Action Record authors. The format and these tools are free to use, with no account or service required. Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

## Contributing, security, licence

- [CONTRIBUTING.md](CONTRIBUTING.md): development setup and how to propose changes.
- [SECURITY.md](SECURITY.md): report vulnerabilities privately.
- Code: [Apache-2.0](LICENSE). Specification: [CC BY 4.0](LICENSE-SPEC).
