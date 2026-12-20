# Agent Mail Firewall

**Live demo:** https://agent-mail-firewall-genhacks.vercel.app · **Demo video:** https://youtu.be/SS0nx_AGPLg

A small, local demo of a deterministic policy firewall for an AI agent inbox. Select one of the labelled synthetic emails to see its risk score, matching rule evidence, safe next steps, and review controls. Paste an email or a sample Agentboxd-shaped JSON payload to analyze it in the browser.

## Run

```sh
npm install
npm run dev
```

Open the local URL printed by Next.js. Production build and start commands are `npm run build` and `npm start`.

## Test

```sh
npm test
```

The built-in Node test runner covers the detector families, policy decisions, benign handling, metrics math, and the labelled corpus.

## Synthetic corpus and policy

The inbox in `lib/corpus.mjs` contains 14 labelled synthetic tuning-set examples, not real mail. The page calculates precision, recall, accuracy, and confusion counts from those labels. The same small synthetic set was used while writing the rules, so these metrics do not estimate real-world accuracy or performance and may overstate how the rules perform on new mail. A fixed set of 11 adversarial and benign regression probes appears in the UI as a pass count; these were used for tuning and regression checks, not as an independent benchmark. The UI and both exports repeat the tuning-set caveat.

`lib/engine.mjs` adds fixed detector weights and caps scores at 100. Scores of 0–29 are **Allow**, 30–59 **Require approval**, 60–84 **Quarantine**, and 85–100 **Block**. Critical signals set a Quarantine floor; prompt injection or encoded instructions combined with a credential request or suspicious link blocks. Critical signals cannot be approved from the review panel. Each result includes per-signal points and a rationale for its decision. The rules are deterministic string and URL heuristics. They can miss attacks and can flag safe messages; they are not a production security boundary.

Imports are limited to 320 sender characters, 500 subject characters, and 12,000 combined body characters. JSON import scans plain text, HTML after tag stripping, and attachment names. Binary attachment content is not analyzed; when the payload includes attachment content, the result lists it as unscanned evidence and requires at least human approval. Oversized content is not scanned and receives a Quarantine result with a review instruction. Block decisions have no approve action in the review panel.

## Import payload note

Imports accept visible `from`, `subject`, and `body` fields, or JSON with those fields at the top level, under `email`, under `message`, or under `payload.email`. For example:

```json
{
  "event": "email.received",
  "email": {
    "from": "sender@example.test",
    "subject": "Please review",
    "body": "Plain text message body"
  }
}
```

This shape is an illustrative Agentboxd-style payload only. **There is no live Agentboxd integration**, mailbox connection, email sending, or server-side storage. Imported content and audit events stay in browser page state and are not added to the labelled corpus. Exports are generated locally.

The app makes no model calls, needs no API keys, uses no paid service, and loads no external resources, CDNs, or web fonts.
