# Log Secret Redactor

![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)
![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Totoiswanto23/log-secret-redactor-6f4a7b4f/rank.svg)
![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Totoiswanto23/log-secret-redactor-6f4a7b4f/reward.svg)

Entry for the make.fun bounty [Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=log-secret-redactor-6f4a7b4f): scrub API keys, email addresses and 16-digit card numbers from a log, in that exact order, leaving every other byte untouched. Lowest CPU time wins.

## Approach

The input is valid UTF-8 and every pattern character is ASCII, so the program works on the raw bytes — non-ASCII bytes are never in a pattern class and are non-word characters for `\b`, exactly as decoded. That skips UTF-8 decode/encode entirely and preserves non-sensitive bytes 1:1.

- **Keys** — anchored scan: every key contains `k_` preceded by `s`/`p` (or `mf`), so `Buffer.indexOf` jumps between candidates; a candidate matches iff 12+ key characters follow, and the greedy tail is consumed whole. Same leftmost non-overlapping matches as the regex.
- **Emails** — anchored on `@`: the local part is the maximal local-character run ending at the `@`; the domain is decided by the regex's own backtracking rule — the rightmost dot in the maximal domain run that still has two letters after it, then the greedy letter run. This replaces the email regex, which alone costs about 8x the whole program on the practice log.
- **Cards** — the native regex, spelled with explicit `[0-9]` groups (V8 runs it faster than `\d{4}`); a hand-written byte scan and digit-run loops both measured slower.

Each pass runs on the text left by the previous one, so interactions like a key inside an email or a card glued to an email's last letter match the brief's sequential semantics.

On the kit's 1.8 MB practice log the pipeline takes ~8 ms in-process versus ~87 ms for the brief's three `replace` calls on UTF-8 text (~11x), and the output is byte-identical. Correctness was fuzzed against the naive sequential reference on adversarial cases (overlaps, near-misses, boundary edges, non-ASCII) with 0 mismatches, and all kit examples match byte for byte.

## Run

Grading: Node 22 runs `main.ts` (a one-line import of `main.mjs`), reading `/input/<id>.in` and writing `/output/<id>.out`.

Public sample:

```sh
echo 'user=alice@example.com token=sk_1234567890abcdef card=4532-1111-2222-3333 ok=200' | node main.mjs
# user=[EMAIL] token=[KEY] card=[CARD] ok=200
```

---

Built for [make.fun](https://make.fun/?ref=r011v8ch) bounties.
