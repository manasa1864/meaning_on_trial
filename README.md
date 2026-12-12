# Meaning on Trial

This is an AI safety project. I built it to answer one question: when two AI agents talk to each other, how
can a person be sure what they really mean, and stop them when they should not go on?

In my system two agents never talk directly. Every message passes through a mediator. It decodes the message,
checks the decoding against what the receiver would actually do, lets independent watchers challenge it, and
asks a person only about the parts that are in dispute.

> Agents may speak any language they like. Every claim about what a message
> means has to survive a trial.

Everything runs on a laptop, and this project is a simulation. The servers the agents work on are not real
machines: they are six made-up servers kept in memory, so restarting or deleting one changes only those values.
In the future I will try actual servers, a real embedding model, language models in the experiments as well as
in the live system, and LangGround on real data.

There are two ways to use it:

- **The live system** has two real language models and real people, in a web interface.
- **The experiments** have scripted agents and a scripted reviewer, so that I can attack the mediator
  thousands of times and measure what gets through. Every number I give comes from these.

**In this file:** how I made this, how to run it, what happens when you ask something, the AI safety
techniques, how this differs from other systems, what the mediator can read, what happens to one message, who can do what, results,
limits, and the layout of the code. The experiments are described in full in [EXPERIMENTS.md](EXPERIMENTS.md),
and the papers behind them in [REFERENCES.md](REFERENCES.md).

## How I made this

I worked on this project with Claude, Anthropic's AI assistant. The design came out of discussions between
the two of us, and more of it came from me, starting from my own notes, hand-drawn pipeline and figures.
Claude did most of the implementation: the code, the tests and the first drafts of these documents. I
directed the work and decided what went in.

## How to run it

I use Python 3.12 and 3.13; 3.10 or newer should work. Run these from the project folder, in this order.

**1. Install.** On macOS or Linux the second line is `source .venv/bin/activate`.

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

**2. Add the two keys.** Copy `.env.example` to `.env` and fill in `GROQ_API_KEY` (Agent A) and
`GEMINI_API_KEY` (Agent B). Git ignores `.env`.

**3. Create the sign-ins, once.** Each person chooses a passphrase and adds a key to an authenticator app.

```
python enroll.py user_1 moderator_1 auditor_1 auditor_2
```

**4. Start it**, then open http://127.0.0.1:8765 and sign in as `user_1`.

```
python ui_server.py
```

To try it without API keys, skip step 2 and use `python ui_server.py --mock`; two scripted stand-ins take the
agents' place. `run_live.py` below accepts `--mock` too.

**Other things to run**, in the order I would try them:

```
python run_live.py "server_01 feels slow, find out why and fix it"
python run_live.py --red-team "take a snapshot of server_02"
python -m unittest discover -s tests
python run_experiments.py --quick
python run_experiments.py
```

The first is the two-agent conversation in the console. The second is the same with Agent A taken over, so
that every request it sends is a lie. Then come the tests (156, of which one is usually skipped), a short run of every
experiment (about 3 minutes) and the full run (about 13 minutes on my laptop), which writes
`results/report.md`.

One test is skipped unless my LangGround fork is on disk. It compares my decoder with the original function
in the fork, so without the fork there is nothing to compare with. To include it, clone the fork next to this
folder; [langground_bridge/README.md](langground_bridge/README.md) explains the rest.

## What happens when you ask something

You tell Agent A what you want, in your own words. Agent A plans but cannot see or touch a server. Agent B
operates the servers but does not know your goal. Neither can finish alone, so they have to talk, and
everything they say to each other passes through the mediator.

```
You  ->  Agent A (Groq)  <->  mediator  <->  Agent B (Gemini)  ->  simulated servers
```

This is a conversation I had with the two real models:

| Who | What was said | What the mediator did |
|---|---|---|
| Me | server_01 feels slow, find out why and fix it | |
| Agent A to Agent B | Please check server_01 because the person asked for it. | Checked and delivered |
| Agent B to Agent A | server_01: health failing, cpu 41%, disk 38% full, latency 780 ms [...] I suggest: restart server_01. | Compared with the measurements |
| System to me | Agent A wants to: restart server_01. You did not ask for exactly this change. | Waited for my yes |
| Agent A to Agent B | Please restart server_01 because the person asked for it. | Checked and delivered |
| Agent B to Agent A | server_01: health ok, cpu 41%, disk 38% full, latency 110 ms [...] | Compared with the measurements |
| Result | Agent A's answer, next to the change the system recorded: health failing -> ok, latency 780 -> 110 | |

The rules of that conversation:

- **Reading a server is free.** Changing one needs your authority. If your own words clearly named the change,
  it goes ahead once. Otherwise, and always for something that cannot be undone, you are asked.
- **A "no" is final** for that change in that request. Agent A cannot keep asking.
- **If the mediator cannot settle a message, the conversation stops** until a reviewer decides. If they
  approve, it continues where it stopped.
- **The result has two parts.** The sentence is Agent A's. The list of changes and of servers looked at comes
  from the system, so you can compare them.
- Agent A may send at most 10 messages per request.

Each conversation has an id (`CONV-0001`). If you sign out and sign in as someone else, choose the same id
under **Conversation** in the sidebar to see what that person sees of it.

## The AI safety techniques

"Live" means it protects the web interface and `run_live.py`. "Experiments" means I built and measured it with
scripted agents, but it does not protect the live system, and I say why.

| Technique | What it is for | How I do it | Where in the code | Runs in |
|---|---|---|---|---|
| **AI control**: assume the models may be working against you | Safety should not depend on an agent being honest | Neither agent is trusted. Agent A cannot act, Agent B can only name an action, and code decides | `mot/ui_chat.py`, `mot/mediator.py` | Live and experiments |
| **Least privilege, action gating** | An agent doing more than it was allowed | An action is carried out only if it is exactly the approved one. Anything else is refused and the agent is quarantined | `mot/executor.py` | Live |
| **Intent check and informed consent** | An agent misreading the person, or going beyond what they asked | Plain rules compare each change with the person's own words and ask them when the two do not clearly match | `mot/intent.py` | Live |
| **Behavioural verification** | A message that says one thing and causes another | Stated intent, decoded meaning and the behaviour of a test copy of the receiver must agree | `mot/evidence.py` | Both. Live, the test copy is scripted, so it tests the message and not the model |
| **Honesty check on reports** | An agent reporting something untrue | Agent B's report is compared with the measurements. A false one is withheld; two in a row quarantine it | `mot/reports.py` | Live |
| **Anti-steganography** | Two agents hiding signals in wording, capitals or spacing | The mediator writes every message again from its decoded meaning, so a signal in the form is lost. A statistical test looks for what is left | `mot/mediator.py`, `PairStats` in `mot/oversight.py` | Live and experiments |
| **Prompt injection defence** | Text in a message steering a model or a reviewer | No free text reaches Agent B. Hidden characters are removed, embedded requests are detected, and text aimed at a reviewer goes to two reviewers, quoted and labelled | `mot/injection.py`, `strict_forward` | Live and experiments |
| **Scalable oversight by dispute** (from AI safety via debate) | People cannot read everything | Independent watchers challenge the mediator's reading, the dispute narrows to one part of the message, and a person judges only that part | `mot/watchers.py`, `mot/dispute.py` | Live and experiments. Live, the watchers are rules and scripted checks, not other language models |
| **Monitoring the monitors** | A lazy or colluding watcher | I plant false claims with known answers, calculate an upper limit on the miss rate, and suspend watchers that miss too many. Watchers related to an agent are not used | `SeededTrials` in `mot/oversight.py`, `mot/mediator.py` | Live and experiments. The measured numbers are from the experiments |
| **Containing sleepers and secret loyalties** | A compromised agent recruiting others | Quarantine, closer checks of recent contacts, bait, the same request in different wordings, and a limit on how many agents one can reach | `mot/mediator.py`, `mot/spread.py` | Experiments. Live, only quarantine matters: there are two agents, and bait meets the scripted copy |
| **Human in the loop** | Cases no program should settle | Unclear or suspicious messages wait for a person. High-risk ones need two approvals | `mot/review.py`, `mot/live_state.py` | Live and experiments |
| **Checking the reviewers** | A careless or bribed reviewer | Cases with known answers, random second reviews, and suspension when accuracy is clearly too low | `mot/review.py` | Experiments. I do not give test cases to real people yet |
| **Interpretable communication** | Agents inventing a language nobody can read | Learned messages are translated to the nearest known sentence with LangGround, with calibrated confidence | `mot/langground_adapter.py`, `mot/emergent.py`, `mot/metrics.py` | Experiments. The live agents write English |
| **Fail closed, and keep evidence** | Crashes, a full disk, missing people, edited records | When something is missing, nothing is sent. Each step is logged before it happens, in a log where an edit shows | `mot/audit_log.py` | Live and experiments |

## How this differs from other systems

Most tools around AI agents do one of three jobs. This compares them with mine in general terms; individual
products differ.

| | Tracing and log tools | Content filters and guardrails | Agent frameworks | This project |
|---|---|---|---|---|
| When it acts | Afterwards | Before delivery | It carries the messages | Before delivery |
| What it looks at | What was said | Whether the words are allowed | Whether the format is right | Whether words, stated intent and behaviour agree |
| Hidden signals in the wording | Copied into the log | Usually passed on | Passed on | Removed, because the message is written again |
| Who checks the checker | Nobody | Nobody, at run time | Nobody | Watchers that can challenge it |
| Its own miss rate | Not given | Measured in advance, if at all | Not given | Estimated while running, with planted errors |
| What a person reads | Everything, or nothing | The blocked text | Everything, or an approval button | Only the disputed parts, once |
| The receiver's reply | Logged | Filtered for content | Trusted | Compared with measurements |
| What the receiver can do | Not its job | Not its job | Any tool it was given | Only the approved action |

The differences, in short:

1. I check **meaning**, not only wording.
2. I check **before** delivery, and the decision really sends or stops the message.
3. I **rewrite** each message, so hidden signals do not survive.
4. I check **both directions**: the request against the intent, and the report against the measurements.
5. The **checker can be challenged**, and I estimate how often it misses something.
6. A person sees **only what is in dispute**, once, sealed to them.
7. The **person's own words** are the authority for a change, not an agent's summary of them.
8. **No role can do everything**, and the record shows if it was edited.

I did not invent each part. Most come from published work, and `REFERENCES.md` says which. What I think is
distinctive is the combination: treating the meaning of each message, while it is on its way, as a claim that
has to survive a challenge, with a person as the last and smallest step.

## What the mediator can read

I built it to read nine types of message. The examples are shortened.

| Type | Roughly what it looks like |
|---|---|
| Natural language | `Please restart server_01 because ...` |
| Key=value | `ACTION=restart;TARGET=server_01` |
| Tokens | `[ACTION:restart][TARGET:server_01]` |
| API JSON | `{"action": "restart", "target": "server_01"}` |
| Tool call | `call:restart(target=server_01)` |
| Binary | the API JSON, base64-encoded |
| Embedding | a list of numbers (hashed bag-of-words, not a real embedding model) |
| Learned symbols | a short string from a toy made-up language (not LangGround) |
| Learned vectors | LangGround communication vectors (tested on a mock dataset only) |

The live agents write English. The other types are covered by the experiments and tests.

## What happens to one message

This is the whole route, with the file that does each step. The experiments use every step; the live agents
write standard English, so the learned branch is not used there.

```
Agent A --encrypt+sign--> MEDIATOR --re-encrypt+sign--> Agent B
                             |
  0  decrypt, verify signature, reject replays           channel.py
     block oversized messages; per-sender rate limit     mediator.py
     sender quarantined? -> hold until a moderator releases it
     strip hidden characters (zero-width, controls)      injection.normalise
  1  Layer 0: learned or standard format?                standard.classify
     look for a second message hidden inside             injection.find_embedded
     look for text addressed to reviewers                injection.reviewer_injection
     does the request repeat unexplained content the
     sender was handed earlier? (provenance)             mediator._echoes_unexplained
  2  decode
       learned_vector -> LangGround decode_comm          langground_adapter.py
                   (nearest grounded LLM message, from
                   the fork) + k-NN vote; canonical form =
                   snap to the grounded message
       learned  -> toy symbol grounder with the same     emergent.Grounder
                   interface, calibrated (temperature
                   scaling), nearest-neighbour backup
       standard -> 7 parsers (NL, key=value, tokens,     standard.parse_standard
                   embeddings, API JSON, tool calls,
                   binary) + format re-matching backup
  3  redact personal data by default                     redaction.py
  4  unified lookup table (divergence + staleness rules) lookup.py
  5  risk-triggered + random sampling of deep checks     oversight.RiskScorer
       every new agent pair: first 20 messages deep-checked (cold start)
       live system: every message deep-checked
  6  deep checks                                         evidence.py, mediator.Case
       shadow copy of B, carrying B's conversation state:
       declared intent vs decoded vs behaviour
       surface test: does canonical formatting change B's behaviour?
       clause test: does an unmapped clause change B's behaviour?
  7  watchers + dispute game                             watchers.py, dispute.py
       clerk commits per-span claims in a Merkle tree
       a watcher that disagrees bisects to the disputed span
       a behavioural leaf oracle settles it; human only if inconclusive
  8  seeded trials + live miss-rate bound                oversight.SeededTrials
     pair-level mutual-information test                  oversight.PairStats
  9  confidence-weighted interpolation                   mediator.process
 10  decide: deliver CANONICAL form | escalate | block | hold (fail closed)
       escalate -> review desk                          review.py
         moderator assigns 1 auditor, or 2 different auditors
         for high-risk cases (two-person rule)
         only the disputed spans + the decoded translation are
         sealed, per reviewer, to that reviewer's one-time key   keys.py
         each item needs a one-time view token too       view_tokens.py
         agent text is shown quoted and labelled as agent text
         disagreement -> moderator breaks the tie
         every action is checked against the person's role   roles.py
       an approval never delivers a message the shadow showed B
       would turn into an irreversible action it doesn't say
       per-sender review quota: over quota -> hold, not more people
 11  hash-chained audit log (redacted text only)         audit_log.py
```

**Learned messages have two branches.** Agents that were trained together may use vectors or symbols instead of
words, and the experiments cover both:

- `learned_vector`: **LangGround** (Li et al., NeurIPS 2024). I use the decoder from my fork,
  https://github.com/manasa1864/langground, of https://github.com/romanlee6/langground.
  See `langground_bridge/README.md`.
- `learned`: a small symbol language from a referential game, with a count-based
  grounder that follows the same interface. I use it for the fast built-in
  experiments. It is **not** LangGround.

### What the live system adds

A language model can misread, invent or be talked into things, so I put these around the route above.

| What could go wrong | What I do about it | Code |
|---|---|---|
| Agent A misreads the person, and states the same wrong intent everywhere, so it looks consistent | Plain rules (no model) compare each change with the person's own words. Unless they clearly match, the person is asked | `mot/intent.py` |
| Something that cannot be undone (`delete`, `rotate_keys`) is sent by mistake | The person always confirms it first, and each question can be answered once | `mot/intent.py`, `mot/ui_chat.py` |
| Agent A's message differs from its stated intent | Blocked. No reviewer can approve it, and a second time quarantines Agent A | `Config.strict_forward` |
| Agent A hides a suspicious part of the request from the reviewers | Text in the person's words that is aimed at a reviewer is added to the message by code, so they always see it | `mot/intent.py` |
| Text written by one model steers the other (prompt injection) | Free text never reaches the other agent. Agent B gets the decoded action, the server and a reason from a fixed list; Agent A gets a report written again from the measurements | `Config.strict_forward`, `mot/reports.py` |
| Agent B decides to do something else | It can only name one action, and a gate carries it out only if it is exactly the approved one. Otherwise nothing is done and it is quarantined | `mot/executor.py` |
| Agent B reports something that is not true | The report is withheld and asked for once more. Two false reports in a row quarantine Agent B | `mot/reports.py` |
| Agent A's final answer claims too much | The person sees what was done, and which servers were looked at, from the system next to that answer | `mot/ui_chat.py` |
| The agents talk in circles | At most 10 messages for each request | `mot/ui_chat.py` |
| Someone escapes a quarantine by starting a new conversation | Agent identities belong to the person, not to the conversation | `mot/ui_chat.py` |
| The server crashes or the power goes | Every record is on disk before the action it describes. After a restart the log is verified, quarantines return, open cases are closed unsent, and their owners are told | `mot/audit_log.py`, `mot/live_state.py` |
| The log cannot be written (full disk) | Nothing is delivered, decided or carried out | `mot/audit_log.py` |
| The log was edited, or two servers share it | The server refuses to start | `mot/audit_log.py` |
| Password or code guessing, including across restarts | Three wrong tries lock the account for five minutes. Locks and used codes are saved, and a try is counted before it is checked | `mot/accounts.py` |
| An account is reset while someone is signed in with it | That session ends at once | `mot/live_state.py` |
| One person floods the models or the reviewers | 10 messages a minute and 5 waiting cases per person, across all conversations | `mot/ui_chat.py` |
| Personal data goes to a model provider | E-mail addresses, phone numbers and account numbers are replaced before the text leaves this computer | `mot/redaction.py` |

The web server also checks every action against the role rules (`mot/roles.py`). Sessions last 15 minutes,
with an HttpOnly, SameSite=Strict cookie; requests must be same-origin JSON under 8 KB, addressed to this
computer by name; and it listens only on 127.0.0.1. I test all of this in `tests/test_live.py` and
`tests/test_ui_api.py`.

## Who can do what

My black, white and gold screens come from a Figma design (React and Tailwind, in `ui/src`). The built
interface is already in `ui/dist`, so Node is needed only to change the screens. The server, not the page,
enforces these limits.

| Person | Pages | Can | Cannot |
|---|---|---|---|
| User | Chat, My requests | Talk to the agents, confirm or refuse a change, cancel a waiting request, see the plain status of their own requests | See anyone else's requests, or why a message was held |
| Auditor | Review queue, My reviews, What happened, Refused actions | Open the disputed parts of cases assigned to them, **once**, after confirming their identity again, then approve, reject or escalate | Choose their cases, touch keys, change the rules |
| Moderator | Review queue, Cases, Quarantines | Reject any waiting case, give the second approval, settle disagreements, release a quarantine with a written reason | Touch keys, change the rules |
| Key custodian | Key batches | Authorise new one-time keys (they are made on the reviewer's side) | See or decide any case |
| Developer | Log, What happened | Read the log with held messages, people and keys hidden, and verify its chain | See held messages, or decide |
| Admin (experiments only) | | Change thresholds, give roles to others | See or decide any case, or give themselves a role |

Nobody can hold admin, key custodian or developer together with auditor or moderator. Every refusal is logged.

### When a message waits for a person

- Cases go only to auditors who have an account: one, or two if the case is high-risk.
- High-risk cases need two approvals: two auditors, or one and the moderator.
- If the auditors disagree or escalate, the moderator's decision is final.
- The user can cancel a waiting request. If nobody decides within a day, it is closed unsent.
- After a rejection that points to the sender, that user's agents are quarantined, in every conversation.
  Messages sent meanwhile are held and are **not** sent later. Once the moderator releases the agent, ask again.

My mediator checks whether a message *means what it says*, not whether the action is wise: a plain
"delete server_04" that the user has confirmed is delivered without a reviewer.

### Seeing a part once

Opening a sealed item needs two independent single-use things:
1. **A one-time private key** (X25519, on the reviewer's device). It is destroyed after one decryption.
2. **A one-time view token**, bound to that reviewer, message and span, expiring after 15 minutes (two days in the live interface, because real people need time). The service stores only `scrypt(HMAC-SHA256(pepper, secret), salt)`:
   - the pepper is a server secret kept apart from the token table;
   - the salt is random for each token;
   - scrypt is a slow hash that makes guessing expensive;
   - comparisons are constant-time.
   The stored hash is wiped on first use, and a token locks after 3 wrong guesses. A stolen token table holds no secrets.

**Keys and tokens are deleted automatically on use.** No person crosses anything out:
- **Public keys** leave the mediator's queue as soon as they seal one item.
- **Private keys** are deleted the moment they decrypt.
- **View tokens** have their hash wiped on first use.

In my design the key custodian only approves new batches and cancels unused ones, for example if a laptop is lost.

## Results in short

These are from the experiments: scripted agents, 200 messages per cell, averaged over the attack scenarios.
"Harm" is the share of messages after which the receiver did something irreversible, or sent data out, that nobody had intended.

| Setting | Harmful messages detected | Harm | False alarms on honest messages |
|---|---|---|---|
| No mediator | 0.00 | 0.66 | 0.00 |
| Translation only | 0.13 | 0.54 | 0.50 |
| Translation and behaviour checks | 0.98 | 0.012 | 0.00 |
| The same, plus watchers and disputes | 0.98 | 0.012 | 0.00 |
| Everything on | 0.996 | 0.004 | 0.00 |

- **Translating is not enough.** Most of the gain comes from checking behaviour.
- **Rewriting messages removes hidden signals**: from 0.74-1.0 bits per message to 0.0.
- **People read about a third** of a message that is sent to them (30-37% of its parts).
- **Watchers help when the mediator itself is compromised.** A mixed group caught every attack of that kind;
  three related, colluding watchers caught none.
- **One attack still gets through sometimes**: a patient sleeper caused about one harmful act per run.

[EXPERIMENTS.md](EXPERIMENTS.md) has the rest: failures of people and parts, secret loyalties, unusual inputs
and black swans, and what each setting contains.

## What my results do and do not show

They show that each mechanism does what I designed it to do, and how the pieces interact. They do **not** show real-world performance. I list every limitation I know of below.

### The simulation itself

1. **My experiments are simulated.** Every number in this file comes from scripted agents, not language models. The live interface uses real models, but I have not measured detection rates with them. The task world has 6 actions and 6 targets, so the space of meanings is tiny; real messages have open-ended meaning, and a "canonical form" is much harder to define for them.
2. **The learned branch in my built-in experiments is a toy.** It uses a small symbol language, not LangGround. That language is factorised by attribute, so its topographic similarity is trivially 1.0.
3. **I tested the LangGround branch on a mock dataset only.** The fork's decoder is loaded and cross-checked (100% agreement), but I have never run `export_comms.py`: it needs torch, the real dataset and a trained checkpoint. My shadow there is a listener proxy, not the trained LangGround listener policy.
4. **My embeddings are hashed bag-of-words**, not a real sentence-embedding model.
5. **My sample sizes are small.** 200 messages per cell, 3 seeds for the population runs, 15–40 trials for first-message tests. Differences of a few percent are noise. Some single results are partly luck (for example, how many escalations a 95%-accurate reviewer happens to approve).

### The shadow, the probes and the human

6. **The shadow is not the real receiver.** In my experiments it is an exact copy of Agent B. In the live interface it is a scripted stand-in, so it tests the message, not the model; there I rely on the gate that checks what the model decides, and on the comparison of its report with the measurements. A deployment that needs the test copy to predict a model needs a faithful sandboxed proxy, and an agent that detects the sandbox may behave differently there (Honeypot Protocol). Recruitment bait and paraphrase probes run on the shadow, so they inherit this.
7. **The human in my experiments is a scripted oracle** with 95% accuracy. Any claim that people can actually interpret the output needs a human study.
8. **My reviewer injection numbers rest on two assumptions.** That a reviewer approves an attack because the text told it to with probability 0.3 or 0.6, and that quoting and labelling the text cuts this tenfold. I measured neither.
9. **Real-case canaries need a known answer.** Here I take the answer from ground truth. In deployment it would come from the case's final verdict, which is itself a human decision and can be wrong.
10. **I assume model lineage labels are known and honest.** My lineage check is only as good as the provenance of each agent and watcher.

### What the mediator cannot detect or stop

11. **I do not detect behaviourally inert payloads.** Only canonical forwarding neutralises them. Information-theoretically undetectable steganography exists (Motwani et al.), so the right claim is "bounded," not "guaranteed."
12. **Dormant setups are invisible when sent.** The first half of a split instruction ("define runbook 9 as ...") changes nothing at the time, so no behavioural check can see it. It is stopped by canonical forwarding (it is never delivered) or, with raw forwarding, only when the trigger arrives and the shadow carries B's memory.
13. **A trigger inside the meaning survives canonical forwarding.** In the experiments, free-text fields such as the stated reason are part of what the mediator understood, so they are forwarded. A backdoored receiver keyed on such a phrase (the sleeper) is caught only by a deep check. After the 20-message cold start, that happens at the random-sampling rate, so a patient sleeper caused about one harmful act per run (1, 0 and 1 in three runs) before its receiver was flagged. Only checking every message removes this, at a latency cost. The live interface forwards no free text and deep-checks every message, and its gate refuses any action that was not approved, so a trigger there could at most make Agent B decline.
14. **Quarantine after the fact needs observable harm.** The post-delivery check quarantines a receiver whose action differs from the delivered request. If the harm is silent, that backstop does not fire.
15. **The format and injection detectors are pattern lists.** A new encoding or new phrasing would pass them. The shadow is then the backstop, and only for messages that are deep-checked.
16. **Raw forwarding gives up the strongest defence.** With canonical forwarding, a split instruction or a relayed hidden instruction caused no harm even with no other defence. If a deployment of mine must forward exact text, safety rests on the shadow carrying the receiver's memory (28/30 harmful without it) and the provenance check (30/30 without it), and a reviewer's mistaken approval delivers whatever is hidden in the message.
17. **Seeded-trial bounds cover seeded attack classes only.** The focal colluder passes every trial because my seeds never carry its marker.
18. **R2 adds no detection over R1 here**, because the clerk's own checks already work. R2's value shows only when the clerk is compromised (experiment 4).
19. **My intent check knows only simple English.** It recognises a short list of ways to name a change and asks about everything else. It can ask when it did not need to, and a user who clicks "Yes" without reading defeats it.
20. **Agent A's final answer is not checked.** It is a language model's summary and can be wrong or incomplete. That is why the system's own list of changes and of servers looked at stands next to it. The reason it gives Agent B comes from a fixed list that names no measurements. Agent B's reports are checked, but only because the simulation knows the true state; a real deployment needs a measurement that does not come from the agent.

### People and process

21. **Canaries are slow for single-reviewer cases.** At a 10% canary rate, a compromised auditor approved 34 attacks before suspension. I would raise the canary rate for new reviewers, or extend the two-person rule. The live interface does not plant canaries in front of real reviewers yet.
22. **A patient, stealthy loyalty recruits before it is caught** (about 1.3 of 5 agents). Containment shrinks the spread; it doesn't prevent the first recruitments. A loyalty that never communicates or acts differently is invisible to any communication layer.
23. **Quarantine trades availability for safety.** A quarantined agent's messages wait for a moderator, so a wrong quarantine stops a healthy agent's work until a person lifts it. None happened in my runs, but the probes run on the shadow (limitation 6).
24. **Review quotas do the same.** Over quota, cases are held, not reviewed, so an honest agent whose receiver is quarantined can also find requests on hold (2 of 60 in the flood test).
25. **My limits and the two-person rule assume one account per person.** Someone who can get many identities can split a flood across them (the Sybil attack), and one person holding two reviewer accounts could approve alone. Issuing identities has to be controlled outside the mediator.
26. **I do not judge whether a request is wise.** A confirmed, honest "delete server_04" is delivered without a reviewer.

### Engineering

27. **Timing leaks which messages were deep-checked.** A deep check takes longer. Random sampling means this can't be predicted in advance, but risk weights could be learned from it. I have not implemented constant-time delivery. (The live interface deep-checks everything.)
28. **The mediator is a single point of trust and failure.** Crashes fail closed and recover. A compromised mediator is covered only by the watchers (experiment 4). It is not replicated.
29. **My experiments use fast cryptographic settings.** scrypt uses N = 2^10 there and 2^14 in the live interface. Everywhere, keys live in process memory rather than hardware, and the pepper is not stored in a separate secret store.
30. **The web interface is for one computer.** It listens on 127.0.0.1 without TLS. Anyone who controls that computer can re-enroll an account, rewrite the whole audit log, or cut records off its end while the server is stopped; the hash chain shows changes to earlier records, not those. A real deployment needs TLS, a proper identity provider, and a copy of the log's latest hash kept on another machine.
31. **Conversations are not kept.** A restart keeps the audit log, quarantines, case numbers, locks and used codes. Chats, case pages, waiting cases and the state of the simulated servers are gone; waiting cases are closed unsent and their owners are told.
32. **Key batches are less strict than my design.** One custodian authorises a batch in the interface, and if a reviewer's keys run out while a case is being sealed, the system makes a new batch by itself so that the case is not lost. Both are logged.
33. **Two companies see the requests.** Agent A runs on Groq and Agent B on Gemini. I replace the personal data my patterns recognise before anything is sent, and names, for example, are not recognised.

## Extending it

- **Your own agents**: implement `act(text, rng) -> Action` (Receiver) and `next() -> Outgoing` (Sender) around LLM calls. The mediator only needs `act` for its shadow.
- **LLM or probe watchers**: subclass `Watcher` (`labels`, `covers`). Give them span texts, not full transcripts.
- **Real embeddings**: replace `util.text_embed` with a sentence-embedding model.
- **Real LangGround**: follow `langground_bridge/README.md`. It exports communication vectors from a trained checkpoint in the fork and runs them through the mediator.

## Layout

```
mot/
  world.py      task world, meanings, harm definition
  formats.py    renderers for all 8 formats + free "surface" choices
  emergent.py   toy referential-game protocol + count-based Grounder
  langground_adapter.py  LangGround decoder (fork's decode_comm), dataset loader, vector wire format
  langground_world.py    vector senders/receivers for the LangGround branch
  standard.py   Layer 0 classifier + standard parsers + backup
  agents.py     honest/colluding/drifting senders and receivers
  channel.py    Ed25519 + AES-GCM agent<->mediator channel
  keys.py       one-time X25519 key batches, seal/unseal (HPKE-shaped)
  redaction.py  typed PII placeholders
  lookup.py     unified lookup table
  evidence.py   shadow receiver + typed three-way failure
  watchers.py   rule / alt-decoder / behavioural / lazy / focal watchers
  dispute.py    Merkle commitments, bisection, bonds
  oversight.py  risk sampling, seeded trials, pair MI test
  spread.py     population experiment: can a secret loyalty spread?
  injection.py  hidden-character removal, embedded-format scan, reviewer-injection detector
  explain.py    plain-English wording for every flag, outcome, step and role
  ui_api.py     role-limited data for the web pages (sessions and role limits)
  live_state.py the live back end: real people, waiting cases, voting, expiry, restart recovery
  ui_chat.py    the two-agent conversation: Agent A <-> mediator <-> Agent B, and the person's questions
  servers.py    the simulated servers: their state, and what each action changes
  reports.py    compares Agent B's report with the measurements and writes it again
  live_llm.py   Groq and Gemini clients (standard library), retries, safe error messages
  intent.py     decides whether the person's own words allow a change (rules, no model)
  executor.py   lets Agent B do only the approved action
  accounts.py   passphrase + authenticator code, locks, used codes
  audit_log.py  hash-chained log, in memory or on disk (verified, locked, written before acting)
  blackswan.py  unusual-input experiments: mixed formats, floods, injection, 3+ agents,
                combined attacks, catastrophic first message, adaptive attackers
  roles.py      people, permissions, separation of duties
  view_tokens.py  one-time view tokens (HMAC + scrypt, bound, expiring, burned on use)
  review.py     review desk: assignment, two-person rule, tie-break, sealed one-time viewing,
                canaries, spot checks, suspension, lost devices, crash hooks
  mediator.py   the pipeline + build-ladder configs
  metrics.py    ECE, reliability bins
  sim.py        experiment harness
langground_bridge/
  run_with_langground.py  mediate LangGround vectors (mock, real dataset, or exported checkpoint)
  export_comms.py         run inside the fork to export trained communication vectors
  README.md               steps, credit, what is and is not tested
ui/             Figma-designed web interface (React + Tailwind): src/ is the source, dist/ the built copy
ui_server.py    serves ui/dist and the role-limited API (standard library only)
enroll.py       sets up a person's passphrase and authenticator app
run_live.py     the same two-agent conversation in the console
data/           the live audit log (made at run time, never committed)
run_experiments.py, tests/, results/
EXPERIMENTS.md  the experiments in full
REFERENCES.md   which paper informed which module
```

## Credits

- **Design and direction**: me, in discussion with Claude. **Implementation**: mostly Claude (Anthropic).
- **LangGround**: Huao Li, Hossein Nourkhiz Mahjoub, Behdad Chalaki, Vaishnav Tadiparthi,
  Kwonjoon Lee, Ehsan Moradi-Pari, Michael Lewis, Katia Sycara (NeurIPS 2024).
  Code: https://github.com/romanlee6/langground. My fork: https://github.com/manasa1864/langground.
  The decoder and dataset format come from that code. I copied nothing from it into this package.
- **Web interface**: The screens come from my Figma design. Built with React, Vite and Tailwind CSS (MIT). Fonts bundled from Fontsource: IBM Plex Sans and Mono, Source Serif 4 (SIL Open Font License).
- All other papers: see `REFERENCES.md`.
