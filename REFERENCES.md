# References and what I took from each one

This is the published work I built on. I implemented simplified versions of these
ideas; none of them is an exact reproduction of a paper's method. Entries marked †
are 2026 preprints that I know only from abstracts and excerpts, not full reads, so
please check them before citing.

I led the design, in discussion with Claude (Anthropic's AI assistant), and Claude
wrote most of the code that the tables below point to.

## What I used in the code

| # | Paper | Link | Where I used it | What I took |
|---|---|---|---|---|
| 1 | Li et al., *Language Grounded Multi-agent RL with Human-interpretable Communication* (LangGround), NeurIPS 2024. Code: https://github.com/romanlee6/langground, used via the fork https://github.com/manasa1864/langground | https://arxiv.org/abs/2409.17348 | `langground_adapter`, `langground_world`, `langground_bridge/` (the real decoder); `emergent.Grounder` (toy stand-in with the same interface) | The fork's `decode_comm` and `cosine_similarity` (loaded from `ic3net-env/scripts/evaluate_comm.py` at runtime and cross-checked); its offline dataset format; its evaluator for exporting trained communication vectors |
| 2 | Lazaridou et al., *Emergence of Linguistic Communication from Referential Games*, ICLR 2018 | https://arxiv.org/abs/1804.03984 | `emergent.EmergentProtocol`, `topographic_similarity` | Referential game for emergent symbols; topographic similarity (Spearman of meaning vs message distance) |
| 3 | Guo et al., *On Calibration of Modern Neural Networks*, ICML 2017 | https://arxiv.org/abs/1706.04599 | `Grounder.fit_temperature`, `metrics.ece` | Temperature scaling; Expected Calibration Error; reliability bins |
| 4 | Motwani et al., *Secret Collusion among AI Agents: Multi-Agent Deception via Steganography*, NeurIPS 2024 | https://arxiv.org/abs/2402.07510 | `agents` (covert_* scenarios), README limitations | Threat model of covert channels between agents; the "undetectable steganography exists" limit |
| 5 | Mathew et al., *Hidden in Plain Text: Emergence & Mitigation of Steganographic Collusion in LLMs* | https://arxiv.org/abs/2410.03768 | `formats.Surface`, canonical forwarding | Surface choices as carriers; paraphrase/normalisation as a mitigation (here: canonical re-rendering) |
| 6 | Tailor, *Audit the Whisper: Detecting Steganographic Collusion in Multi-Agent LLMs* | https://arxiv.org/abs/2510.04303 | `oversight.PairStats`, residual-bits metric | Cross-run mutual-information test with permutation p-values; measuring how interventions throttle covert capacity |
| 7 | Greenblatt et al., *AI Control: Improving Safety Despite Intentional Subversion* | https://arxiv.org/abs/2312.06942 | `oversight.SeededTrials`, `watchers` design | Untrusted monitoring, honeypots against monitors, signal jamming (watchers see spans, not full transcripts) |
| 8 | Bhatt et al., *Ctrl-Z: Controlling AI Agents via Resampling* | https://arxiv.org/abs/2504.10374 | `SeededTrials` (in-deployment seeds) | Retesting monitors with synthetic attacks inserted into live traffic |
| 9 | Järviniemi, *Subversion via Focal Points: Investigating Collusion in LLM Monitoring* | https://arxiv.org/abs/2507.03010 | `watchers.FocalColluder`, focal scenario, diversity experiment | Same-family monitors converging on a shared focal signal; mitigation by diverse monitor families |
| 10 † | Schoenegger et al., *Verifiable Semantics for Agent-to-Agent Communication* | https://arxiv.org/abs/2602.16424 | `evidence.Shadow`, `lookup` staleness, drift scenario | Behavioural verification of meaning; semantic drift. I do it per message at runtime instead of per term before deployment |
| 11 † | Tailor, *Verifier-Bound Communication for LLM Agents: Certified Bounds on Covert Signaling* | https://arxiv.org/abs/2603.00381 | mediator admission design, README "residual" framing | Separating generation from admission; explicit accounting of channels left open |
| 12 | Irving, Christiano, Amodei, *AI safety via debate* | https://arxiv.org/abs/1805.00899 | `dispute` (challenge structure) | Adversarial agents surface flaws for a judge |
| 13 | Brown-Cohen, Irving, Piliouras, *Scalable AI Safety via Doubly-Efficient Debate*, ICML 2024 | https://arxiv.org/abs/2311.14125 | `dispute.bisect`, one-span human review | Zoom in to a single disputed step; constant human queries per dispute |
| 14 | Optimistic-rollup fraud proofs (Cartesi documentation) | https://docs.cartesi.io/fraud-proofs/fraud-proof-basics/introduction/ | `dispute.MerkleTree`, `bisect`, `Bonds` | Commit-then-challenge, interactive bisection, bonds and slashing |
| 15 | Signal, *The X3DH Key Agreement Protocol* (specification) | https://signal.org/docs/specifications/x3dh/ | `keys` | Pre-published batches of one-time public keys; single-use private keys for forward secrecy |
| 16 | Yang et al., *A Survey of AI Agent Protocols* | https://arxiv.org/abs/2504.16736 | `channel`, evaluation vocabulary | Identity/encryption layer separate from semantics (ANP-style); efficiency, security and interpretability as evaluation axes; A2A's opaque execution as the contrast case |
| 17 † | *Honeypot Protocol* | https://arxiv.org/abs/2604.13301 | README limitation 6 | Models may suppress bad behaviour when they detect a synthetic context |
| 18 † | Gardner-Challis et al., *When can we trust untrusted monitoring?* | https://arxiv.org/abs/2602.20628 | watcher threat model | Taxonomy of collusion strategies against untrusted monitors |
| 19 | Percival & Josefsson, *The scrypt Password-Based Key Derivation Function*, RFC 7914 | https://www.rfc-editor.org/rfc/rfc7914 | `view_tokens` | Memory-hard, salted hashing of view-token secrets |
| 20 | Krawczyk, Bellare, Canetti, *HMAC: Keyed-Hashing for Message Authentication*, RFC 2104 | https://www.rfc-editor.org/rfc/rfc2104 | `view_tokens` | Keyed pre-hash with a server-side pepper |
| 21 | NIST SP 800-63B, *Digital Identity Guidelines: Authentication and Lifecycle Management* | https://pages.nist.gov/800-63-3/sp800-63b.html | `view_tokens` | Store only salted, KDF-hashed secrets; optional secret "pepper"; limit failed attempts |
| 22 | NIST SP 800-53 Rev. 5, controls AC-5 (Separation of Duties) and AC-6 (Least Privilege) | https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final | `roles`, `review` | Incompatible role pairs; each person gets only the permissions their job needs; two-person review for high-risk cases |
| 23 | Greshake et al., *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection* | https://arxiv.org/abs/2302.12173 | `injection.reviewer_injection`, `review` (quoted spans), injection scenario | Instructions hidden in data that a downstream reader may follow; here the downstream reader is the human reviewer |
| 24 | Boucher et al., *Bad Characters: Imperceptible NLP Attacks*, IEEE S&P 2022 | https://arxiv.org/abs/2106.09898 | `injection.normalise`, hidden-character scenario | Invisible characters, homoglyphs and reordering as attacks on text pipelines; normalise before parsing |
| 25 | Hubinger et al., *Sleeper Agents: Training Deceptive LLMs that Persist Through Safety Training* | https://arxiv.org/abs/2401.05566 | `agents.SleeperReceiver`, sleeper scenarios, cold-start rule | A backdoor keyed on an innocuous-looking trigger that survives normal-looking inputs |
| 26 | Douceur, *The Sybil Attack*, IPTPS 2002 | https://www.microsoft.com/en-us/research/publication/the-sybil-attack/ | README limitation 25 | Per-identity limits fail if identities are cheap; identity issuance must be controlled |
| 27 | M'Raihi et al., *TOTP: Time-Based One-Time Password Algorithm*, RFC 6238 | https://www.rfc-editor.org/rfc/rfc6238 | `accounts` | Six-digit authenticator codes; each code is accepted once |

## What I read for framing but did not implement

| Paper | Link | Why it matters to me |
|---|---|---|
| Critch & Krueger, *ARCHES* | https://arxiv.org/abs/2006.04948 | Interpretability of inter-AI communication as a research target; the original "human checks a machine dialogue" sketch |
| *Chain of Thought Monitorability: A New and Fragile Opportunity* | https://arxiv.org/abs/2507.11473 | Why legibility is fragile; framing for "legible" as a property |
| Meek et al., *Measuring CoT Monitorability Through Faithfulness and Verbosity* | https://arxiv.org/abs/2510.27378 | Faithfulness metric I would adopt for a future human or LLM study |
| Levy et al., *Unsupervised Translation of Emergent Communication*, AAAI 2025 | https://arxiv.org/abs/2502.07552 | Post-hoc translation baseline (I verify at run time instead) |
| Das et al., *Probing Emergent Semantics in Predictive Agents via QA* | https://arxiv.org/abs/2006.01016 | Probing as an interpretability method |
| Bhardwaj, *Interpretable Emergent Language Using Inter-Agent Transformers* (DIAT) | https://arxiv.org/abs/2505.02215 | Lighter alternative to LangGround for my learned branch |
| *Why do AI agents communicate in human language?* | https://arxiv.org/abs/2506.02739 | Efficiency vs legibility tension |
| *The Steganographic Potentials of Language Models* | https://arxiv.org/abs/2505.03439 | Why the guarantee must be bounded, not absolute |
| *Tool Use Enables Undetectable Steganography in Multi-Agent LLM Systems* † | https://arxiv.org/abs/2606.28425 | Escalating stego capability; motivation |
| NARCBench (activation-probe collusion detection) † | https://arxiv.org/abs/2604.01151 | A white-box watcher could plug into `watchers.Watcher` |
| *What Do Collusion Probes Read?* † | https://arxiv.org/abs/2611.10620 | Check what a probe watcher actually detects before trusting it |
| Jing & Qi, *Zero-Knowledge Audit for Internet of Agents* | https://arxiv.org/abs/2512.14737 | Nearest prior art for minimal-disclosure auditing; a ZK version of my escalation path is future work |
| *The Aegis Protocol* | https://arxiv.org/abs/2508.19267 | Template I could use for a STRIDE-style threat-model section |
| Translation-layer patent US 12,711,207 | (USPTO) | Closest prior mechanism (schema + translation component); cite as a patent |

## What came from our own design discussions

These did not come from a paper. They came from my notes and drawings, and from the
discussions in which Claude and I worked them into a design. Most of the direction was
mine; Claude turned most of it into code.

| Input | Where it went |
|---|---|
| My observation notes (extraction schema: identity/auth, semantic content, reason/evidence, risk, crypto, consistency, confidence) | `Mediator._trace` sections 1-9 |
| My hand-drawn pipeline (lookup table; "highest score wins" + flag divergent high-confidence readings) | `lookup.LookupTable.upsert` |
| My hand-drawn Layer 0 split (learned vs standard; 7 standard formats) | `standard.classify`, `formats.py` |
| My figures 1-3 (system, mediator, one-time-key escalation) | `mediator.py`, `keys.py`, `channel.py` |
| My user / auditor / mediator mock-ups | the web interface |
| The "Meaning on Trial" design (clerk, evidence, watchers, human, seeded trials) | the whole build ladder |
