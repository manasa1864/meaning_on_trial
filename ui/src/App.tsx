import { useCallback, useEffect, useRef, useState } from "react";

/* Screens designed in Figma. Data comes from the Python server (../ui_server.py),
   which runs the real mediator and returns only what the signed-in role may see. */

type Role = "User" | "Auditor" | "Moderator" | "Key custodian" | "Developer";
type StatusKind = "fine" | "person" | "blocked" | "held" | "refused";

type Part = { index: number; kind: string; label: string; opened: boolean };
type AuditCase = {
  id: string; received: string; why: string; reasons: string[]; reviewers: number; kind: StatusKind;
  status: string; decision: string | null; parts: Part[]; never_shown: number; total_parts: number;
  pending: boolean; opened: boolean; moderator: boolean;
};
type Step = { who: string; to: string; text: string; case: string | null; kind: StatusKind; status: string };
type Task = {
  text: string; state: "working" | "confirm" | "review" | "done"; kind: StatusKind; status: string;
  steps: Step[]; done: string[]; looked_at: string[]; answer: string;
  confirm: { id: string; question: string; why: string } | null;
};
type State = {
  role: Role; person: string; pages: string[]; seconds_left: number;
  refused: { who: string; what: string; why: string }[];
  requests?: { id: string; sent: string; to: string; kind: StatusKind; status: string; note: string }[];
  cases?: AuditCase[];
  moderator?: {
    cases: { id: string; reviewers: { person: string; verdict: string }[]; result: string; kind: StatusKind;
      waiting: boolean; needs_you: boolean; two_person: boolean }[];
    quarantines: { agent: string; since: string; reason: string }[];
    history: { agent: string; reason: string; times: number }[];
  };
  keys?: {
    batches: { reviewer: string; batch: string; left: number; total: number; approved_by: string }[];
    holds_private_keys: boolean;
  };
  log?: { total: number; rows: { seq: number; time: string; event: string; case: string; detail: string; hash: string; withheld: boolean }[] };
  timeline_cases?: string[];
  chats?: { id: string; tasks: Task[] }[];
  quarantined?: boolean;
  interrupted?: string[];
  case_conversations?: Record<string, string>;
};

class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) { super(message); this.status = status; }
}

async function call<T>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data.error || "Something went wrong.");
  return data as T;
}

const defaultPage: Record<Role, string> = {
  User: "Chat", Auditor: "Review queue", Moderator: "Review queue", "Key custodian": "Key batches", Developer: "Log",
};

function Label({ children, gold = false }: { children: React.ReactNode; gold?: boolean }) {
  return <div className={`label ${gold ? "gold" : ""}`}>{children}</div>;
}

function Status({ kind, text }: { kind: StatusKind; text?: string }) {
  const labels: Record<StatusKind, string> = {
    fine: "Fine", person: "Needs a person", blocked: "Blocked", held: "Held", refused: "Refused",
  };
  return (
    <span className={`status status-${kind}`}>
      {kind === "fine" && <span className="checkmark">✓</span>}
      {text || labels[kind]}
    </span>
  );
}

function DoubleRule() {
  return <div className="double-rule"><i /><i /></div>;
}

function PageHeader({ title, subtitle, eyebrow, actions }: {
  title: string; subtitle: string; eyebrow?: string; actions?: React.ReactNode;
}) {
  return (
    <header className="page-header">
      {eyebrow && <div className="breadcrumb">{eyebrow}</div>}
      <div className="header-line">
        <div><h1>{title}</h1><p>{subtitle}</p></div>
        {actions && <div className="header-actions">{actions}</div>}
      </div>
      <DoubleRule />
    </header>
  );
}

function Empty({ title, text }: { title: string; text: string }) {
  return <div className="empty-state"><Label>{title}</Label><p>{text}</p></div>;
}

function ErrorLine({ text }: { text: string }) {
  return text ? <div className="error-line" role="alert">{text}</div> : null;
}

function fmtClock(s: number) {
  const m = Math.max(0, Math.floor(s / 60));
  return `${m}:${String(Math.max(0, s % 60)).padStart(2, "0")}`;
}

function Sidebar({ role, person, pages, page, seconds, conv, convs, onConv, onNavigate, onSignOut }: {
  role: Role; person: string; pages: string[]; page: string; seconds: number;
  conv: string; convs: string[]; onConv: (id: string) => void;
  onNavigate: (page: string) => void; onSignOut: () => void;
}) {
  return (
    <aside className="sidebar">
      <div>
        <Label>SIGNED IN AS</Label>
        <div className="role-name">{role}</div>
        <div className="session">{person}</div>
      </div>
      <nav>
        {pages.map((item) => (
          <button className={page === item || (item === "Review queue" && page.startsWith("Case ")) ? "active" : ""}
            key={item} onClick={() => onNavigate(item)}>{item}</button>
        ))}
      </nav>
      {role !== "User" && convs.length > 0 && (
        <div className="conv-filter">
          <Label>CONVERSATION</Label>
          <select value={conv} onChange={(e) => onConv(e.target.value)} aria-label="Conversation">
            <option value="">All</option>
            {convs.map((id) => <option key={id} value={id}>{id}</option>)}
          </select>
        </div>
      )}
      <div className="sidebar-foot">
        <button onClick={onSignOut}>Sign out</button>
        <div>Session ends in {fmtClock(seconds)}</div>
        <div className="replay-note">Simulated servers, real reviewers</div>
      </div>
    </aside>
  );
}

function Secrets({ passphrase, code, setPassphrase, setCode, onEnter }: {
  passphrase: string; code: string; setPassphrase: (v: string) => void; setCode: (v: string) => void; onEnter: () => void;
}) {
  return (
    <>
      <Label>PASSPHRASE</Label>
      <input className="text-input" type="password" value={passphrase} autoComplete="off" aria-label="Passphrase"
        onChange={(e) => setPassphrase(e.target.value)} />
      <Label>AUTHENTICATOR CODE</Label>
      <input className="text-input mono" value={code} inputMode="numeric" maxLength={7} autoComplete="one-time-code"
        placeholder="6 digits" aria-label="Authenticator code" onChange={(e) => setCode(e.target.value)}
        onKeyDown={(e) => e.key === "Enter" && onEnter()} />
    </>
  );
}

function SignIn({ onSignedIn }: { onSignedIn: (s: State) => void }) {
  const [person, setPerson] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const ready = !!person.trim() && !!passphrase && !!code.trim();

  const submit = async () => {
    if (!ready || busy) return;
    setBusy(true); setError("");
    try {
      await call("/api/signin", { person: person.trim().toLowerCase(), passphrase, code: code.trim() });
      onSignedIn(await call<State>("/api/state"));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not reach the server.");
    } finally { setBusy(false); setCode(""); }
  };

  return (
    <main className="signin">
      <section className="signin-panel">
        <div className="signin-content">
          <Label gold>MEANING ON TRIAL</Label>
          <h1>Sign in</h1>
          <p className="serif-subtitle">Every view is limited to your role. Nothing here can be opened twice.</p>
          <DoubleRule />
          <div className="signin-group stack">
            <Label>YOUR ID</Label>
            <input className="text-input mono" value={person} onChange={(e) => setPerson(e.target.value)}
              placeholder="e.g. user_1" aria-label="Your ID" autoComplete="username" />
            <Secrets passphrase={passphrase} code={code} setPassphrase={setPassphrase} setCode={setCode} onEnter={submit} />
            <ErrorLine text={error} />
            <div className="helper">Each code works once. Three wrong tries lock the account for five minutes. New people are set up with enroll.py.</div>
          </div>
          <button className="btn primary" disabled={!ready || busy} onClick={submit}>Sign in</button>
        </div>
        <footer>Built on LangGround (romanlee6). Simulated environment.</footer>
      </section>
      <section className="signin-empty">
        <div className="system-mark"><span>MOT</span><i /><small>Human oversight protocol</small></div>
      </section>
    </main>
  );
}

/* ---------------------------------------------------------------- User */
function UserRequests({ s }: { s: State }) {
  const rows = s.requests || [];
  return (
    <>
      <PageHeader title="My requests" subtitle="Every request Agent A sent to Agent B for you, and where it stands." />
      {rows.length === 0 ? <Empty title="NO REQUESTS" text="You have not sent a request yet." /> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Request</th><th>Sent</th><th>Conversation</th><th>Status</th><th>Note</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td className="mono">{r.id}</td><td className="tabular">{r.sent}</td><td className="tabular">{r.to}</td>
                  <td><Status kind={r.kind} text={r.status} /></td><td className="muted">{r.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="notice">
        <Label>WHY YOU CANNOT SEE MORE</Label>
        <p>The text of a held message and the reasons for holding it are kept from requesters so the review stays independent. If you think a result is wrong, contact a Moderator.</p>
      </div>
    </>
  );
}

function Help() {
  return (
    <>
      <PageHeader title="Help" subtitle="What this screen does, in plain words." />
      <div className="notice">
        <Label>WHAT YOU ARE LOOKING AT</Label>
        <p>You say what you need. Agent A plans but cannot touch a server. Agent B operates the servers but does not know your goal. They work it out by talking to each other, and every message in both directions goes through the mediator. You see the messages that were delivered.</p>
        <p>Reading a server needs no permission. A change does: you are asked unless you named that exact change, and always when it cannot be undone. Agent B can only do exactly what was approved, and its reports are compared with what the system measured.</p>
        <p>A message that looks wrong waits for a reviewer. You can cancel it while it waits.</p>
      </div>
    </>
  );
}

function TaskView({ t, busy, act }: { t: Task; busy: boolean; act: (path: string, body: object) => void }) {
  return (
    <div className="chat-turn">
      <div className="chat-mine">{t.text}</div>
      {t.steps.length > 0 && (
        <section className="agents" aria-label="Conversation between the agents">
          <Label gold>THE AGENTS, THROUGH THE MEDIATOR</Label>
          {t.steps.map((x, i) => (
            <div key={i} className={`agent-line ${x.who === "Agent A" ? "from-a" : x.who === "Agent B" ? "from-b" : "from-system"}`}>
              <div className="agent-head">
                <span>{x.to ? `${x.who} to ${x.to}` : x.who}</span>
                {x.case && <span className="mono">{x.case}</span>}
                {x.status && <Status kind={x.kind} text={x.status} />}
              </div>
              <p>{x.text || "This message was not delivered, so its text is not shown."}</p>
              {t.state === "review" && x.kind === "person" && (
                <button className="btn secondary small" disabled={busy} onClick={() => act("/api/cancel", { case: x.case })}>Cancel this request</button>
              )}
            </div>
          ))}
        </section>
      )}
      {t.confirm && (
        <div className="chat-confirm">
          <strong>{t.confirm.question}</strong>
          <p className="muted">{t.confirm.why}</p>
          <div className="chat-confirm-actions">
            <button className="btn secondary" disabled={busy} onClick={() => act("/api/confirm", { id: t.confirm!.id, yes: false })}>No</button>
            <button className="btn primary" disabled={busy} onClick={() => act("/api/confirm", { id: t.confirm!.id, yes: true })}>Yes, allow it</button>
          </div>
        </div>
      )}
      {t.state === "done" ? (
        <section className="result">
          <div className="agent-head"><Label>RESULT</Label><Status kind={t.kind} text={t.status} /></div>
          {t.answer && <p className="result-answer">{t.answer}</p>}
          <dl>
            <dt>Changed</dt><dd>{t.done.length ? t.done.map((d) => <div key={d}>{d}</div>) : "Nothing"}</dd>
            <dt>Servers looked at</dt><dd>{t.looked_at.length ? `${t.looked_at.join(", ")} (${t.looked_at.length} of 6)` : "None"}</dd>
          </dl>
          {t.answer && <small>The sentence above is written by Agent A, a language model. The two lines below it are recorded by the system.</small>}
        </section>
      ) : t.state !== "confirm" && <p className="muted" role="status">{t.status}…</p>}
    </div>
  );
}

function Chat({ s, refresh }: { s: State; refresh: () => Promise<void> }) {
  const chats = s.chats || [];
  const [conv, setConv] = useState(chats.length ? chats[chats.length - 1].id : "");
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const tasks = chats.find((c) => c.id === conv)?.tasks || [];
  const last = tasks[tasks.length - 1];
  const working = last?.state === "working";
  const locked = busy || working || last?.state === "review";
  const end = useRef<HTMLDivElement>(null);
  const progress = last ? `${tasks.length}/${last.steps.length}/${last.state}` : "";
  useEffect(() => { end.current?.scrollIntoView({ block: "nearest" }); }, [progress, conv]);
  useEffect(() => {                        // follow the agents closely while they talk
    if (!working) return;
    const t = setInterval(() => { refresh().catch(() => undefined); }, 1000);
    return () => clearInterval(t);
  }, [working, refresh]);

  const act = async (path: string, body: object) => {
    if (busy) return false;
    setError(""); setBusy(true);
    try {
      const r = await call<{ conversation?: string }>(path, { conversation: conv, ...body });
      await refresh();
      if (r.conversation) setConv(r.conversation);
      return true;
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not reach the server.");
      await refresh().catch(() => undefined);
      return false;
    } finally { setBusy(false); }
  };
  const send = async () => {
    const msg = text.trim();
    if (!msg || locked) return;
    if (await act("/api/chat", { text: msg })) setText("");
  };

  return (
    <>
      <PageHeader title={conv ? `Conversation ${conv}` : "New conversation"}
        subtitle="Describe a problem, ask a question or name a change. Two agents work on it, and a mediator checks every message between them."
        actions={<>
          {chats.length > 0 && (
            <select value={conv} disabled={busy} onChange={(e) => { setConv(e.target.value); setError(""); }} aria-label="Conversation">
              <option value="">New conversation</option>
              {chats.map((c) => <option key={c.id} value={c.id}>{c.id}</option>)}
            </select>
          )}
          <button className="btn secondary" disabled={busy} onClick={() => { setConv(""); setError(""); }}>New</button>
        </>} />
      {(s.interrupted || []).length > 0 && (
        <div className="notice"><Label>THE SERVER RESTARTED</Label>
          <p>These requests were not finished: {s.interrupted!.join(", ")}. They will not be carried out. Send them again if you still need them.</p></div>
      )}
      {tasks.length === 0 && (
        <div className="examples">
          <Label>TRY</Label>
          {["server_01 feels slow, find out why and fix it", "How is server_03 doing?", "Take a snapshot of server_05"]
            .map((x) => <button key={x} onClick={() => setText(x)}>{x}</button>)}
        </div>
      )}
      <div className="chat">
        {tasks.map((t, i) => <TaskView key={i} t={t} busy={busy} act={act} />)}
        <div ref={end} />
      </div>
      <ErrorLine text={error} />
      {s.quarantined && (
        <p className="footer-note">Your agents are quarantined, in every conversation. Held messages are not sent later: once a Moderator has released them, send yours again.</p>
      )}
      {last?.state === "review" && <p className="footer-note">This conversation waits for a reviewer. It continues by itself after the decision.</p>}
      <div className="chat-input">
        <input className="text-input" value={text} maxLength={1000} onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && send()} placeholder="Ask about server_01 to server_06" aria-label="Message" />
        <button className="btn primary" onClick={send} disabled={!text.trim() || locked}>Send</button>
      </div>
    </>
  );
}

/* ---------------------------------------------------------------- Auditor */
function MetricStrip({ items }: { items: [string, string][] }) {
  return (
    <div className="metric-strip">
      {items.map(([label, value]) => <div key={label}><Label>{label}</Label><strong>{value}</strong></div>)}
    </div>
  );
}

function ReviewQueue({ s, openCase }: { s: State; openCase: (id: string) => void }) {
  const cases = s.cases || [];
  const waiting = cases.filter((c) => c.pending && !c.decision);
  return (
    <>
      <PageHeader title="Review queue" subtitle="Held messages. Nothing is delivered until a person decides. Click a case to act." />
      <MetricStrip items={[["WAITING FOR YOU", String(waiting.length)],
        ["NEED TWO REVIEWERS", String(waiting.filter((c) => c.reviewers === 2).length)],
        ["DECIDED BY YOU", String(cases.filter((c) => c.decision).length)]]} />
      {cases.length === 0 ? <Empty title="NOTHING ASSIGNED" text="No case here is assigned to you. Only messages that need a person reach one; a Moderator can see which auditor got which case." /> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Case</th><th>Received</th><th>Why it came to you</th><th>Reviewers</th><th>Status</th></tr></thead>
            <tbody>
              {cases.map((c) => (
                <tr key={c.id} className="clickable" onClick={() => openCase(c.id)}>
                  <td className="mono">{c.id}</td><td>{c.received}</td><td className="muted">{c.why}</td>
                  <td>{c.reviewers}</td><td><Status kind={c.kind} text={c.status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
          </>
  );
}

function MyReviews({ s }: { s: State }) {
  const done = (s.cases || []).filter((c) => c.decision);
  return (
    <>
      <PageHeader title="My reviews" subtitle="Cases you have already decided." />
      {done.length === 0 ? <Empty title="NO DECISIONS YET" text="Decisions you submit will appear here." /> : (
        <div className="table-wrap"><table>
          <thead><tr><th>Case</th><th>Your decision</th><th>Parts opened</th></tr></thead>
          <tbody>{done.map((c) => (
            <tr key={c.id}><td className="mono">{c.id}</td><td>{c.decision}</td>
              <td>{c.parts.filter((p) => p.opened).length} of {c.parts.length}</td></tr>
          ))}</tbody></table></div>
      )}
    </>
  );
}

function Box({ children, quote = false }: { children: React.ReactNode; quote?: boolean }) {
  return <div className={quote ? "content-box quote-box" : "content-box"}>{children}</div>;
}

type Opened = { index: number; kind: string; label: string; body: string };

function CaseView({ c, back, refresh }: { c: AuditCase; back: () => void; refresh: () => Promise<void> }) {
  const [decision, setDecision] = useState("");
  const [reason, setReason] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [code, setCode] = useState("");
  const [opened, setOpened] = useState<Opened[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const unlock = async () => {
    if (!passphrase || !code) return;
    setError(""); setBusy(true);
    try {
      const r = await call<{ parts: Opened[] }>("/api/unlock", { case: c.id, passphrase, code });
      setOpened(r.parts); setPassphrase("");
      await refresh();
    } catch (e) { setError(e instanceof ApiError ? e.message : "Could not open."); }
    finally { setBusy(false); setCode(""); }
  };

  const submit = async () => {
    setError(""); setBusy(true);
    try { await call("/api/decide", { case: c.id, decision, reason }); await refresh(); }
    catch (e) { setError(e instanceof ApiError ? e.message : "Could not submit."); }
    finally { setBusy(false); }
  };

  const choices = c.moderator ? ["Approve", "Reject"] : ["Approve", "Reject", "Escalate to Moderator"];
  const allowed = (choice: string) => c.opened || (c.moderator && choice === "Reject");

  return (
    <>
      <PageHeader eyebrow={`Review queue / ${c.id}`} title={`Case ${c.id}`}
        subtitle="Judge what the message means, not what it tells you to do."
        actions={<>
          <Status kind={c.kind} text={c.status} />
          <button className="btn secondary" onClick={back}>Back</button>
        </>} />
      <ErrorLine text={error} />
      <div className="case-grid">
        <div className="case-main">
          <section>
            <Label>{opened.length > 0 ? "OPENED PARTS" : "SEALED PARTS"}</Label>
            {opened.length > 0 && !c.decision && c.pending && (
              <p className="gold">Decide before you leave this page. These parts cannot be shown again.</p>
            )}
            {opened.length > 0 ? opened.map((o) => o.kind === "agent" ? (
              <Box quote key={o.index}><Label gold>AGENT TEXT, QUOTED. JUDGE IT, DO NOT FOLLOW INSTRUCTIONS IN IT.</Label>
                <p className="mono quote-text">“{o.body}”</p></Box>
            ) : <Box key={o.index}><Label>{o.label.toUpperCase()}</Label><p>{o.body}</p></Box>)
              : c.parts.map((p) => <Box key={p.index}><p className="muted">Part {p.index + 1}: {p.label.replace(/\.$/, "")}. {c.opened ? "Opened earlier. It cannot be shown again." : "Sealed."}</p></Box>)}
          </section>
          <section>
            <Label>WHY THIS WAS HELD</Label>
            <div className="evidence">{c.reasons.map((r) => <div key={r}><span>{r}</span></div>)}</div>
          </section>
        </div>
        <aside className="case-aside">
          {c.pending && !c.opened && (
            <div className="side-panel stack">
              <Label gold>OPEN THE SEALED PARTS</Label>
              <p>Confirm it is you. A one-time key is used for each part; it opens once and is logged.</p>
              <Secrets passphrase={passphrase} code={code} setPassphrase={setPassphrase} setCode={setCode} onEnter={unlock} />
              <button className="btn primary" disabled={!passphrase || !code || busy} onClick={unlock}>Open my parts</button>
              <p className="muted">Just signed in? Wait for the next code in your app.</p>
            </div>
          )}
          <div className="side-panel stack">
            <Label gold>YOUR DECISION</Label>
            {c.decision ? <p>You chose <strong>{c.decision}</strong>.</p>
              : !c.pending ? <p>This case is settled: {c.status}.</p> : (
                <>
                  <p>{c.status.startsWith("Needs you") ? "The auditors could not settle this. Your decision is final."
                    : c.reviewers === 2 ? "High risk: two approvals are needed." : "Your decision delivers or stops the message."}</p>
                  <div className="decision-row column">
                    {choices.map((choice) => (
                      <button className={decision === choice ? "selected" : ""} disabled={!allowed(choice)}
                        onClick={() => setDecision(choice)} key={choice}><span className="radio-dot" />{choice}</button>
                    ))}
                  </div>
                  <input className="text-input" value={reason} onChange={(e) => setReason(e.target.value)}
                    placeholder="Reason (optional)" maxLength={200} />
                  <button className="btn primary" disabled={!decision || busy} onClick={submit}>Submit decision</button>
                  {!c.opened && <p className="muted">{c.moderator ? "You may reject without opening. Approving needs the parts opened." : "Open the parts first."}</p>}
                </>
              )}
          </div>
          <div className="side-panel">
            <Label>WHAT YOU CANNOT SEE</Label>
            <ul className="locked-list">
              {[`${c.never_shown} of ${c.total_parts} parts, hidden from everyone`, ...(c.moderator ? [] : ["The sender’s identity"]), "Keys"]
                .map((item) => <li key={item}><span className="lock">□</span>{item}</li>)}
            </ul>
          </div>
        </aside>
      </div>
    </>
  );
}

/* ---------------------------------------------------------------- Moderator */
function ModeratorCases({ s, openCase }: { s: State; openCase: (id: string) => void }) {
  const cases = s.moderator!.cases;
  const lists = {
    "Needs you": cases.filter((c) => c.needs_you),
    Waiting: cases.filter((c) => c.waiting),
    Decided: cases.filter((c) => !c.waiting),
  };
  type Tab = keyof typeof lists;
  const [picked, setPicked] = useState<Tab | "">("");
  const tab: Tab = picked || (lists["Needs you"].length ? "Needs you" : lists.Waiting.length ? "Waiting" : "Decided");
  const rows = lists[tab];
  return (
    <>
      <PageHeader title="Cases" subtitle="Every message that needed a person: who has it, what they chose, where it stands." />
      <div className="tabs">
        {(Object.keys(lists) as Tab[]).map((t) => (
          <button key={t} className={tab === t ? "active" : ""} onClick={() => setPicked(t)}>{t} ({lists[t].length})</button>
        ))}
      </div>
      {rows.length === 0 ? <Empty title="NOTHING HERE" text="No cases in this list." /> : (
        <div className="table-wrap"><table>
          <thead><tr><th>Case</th><th>Reviewers</th><th>Approvals needed</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>{rows.map((c) => (
            <tr key={c.id}>
              <td className="mono">{c.id}</td>
              <td>{c.reviewers.length === 0 ? <span className="muted">No auditor has an account yet</span>
                : c.reviewers.map((r) => <div key={r.person}>{r.person} <span className="muted">— {r.verdict}</span></div>)}</td>
              <td>{c.two_person ? 2 : 1}</td>
              <td><Status kind={c.kind} text={c.needs_you ? "Needs you: settle it" : c.result} /></td>
              <td><button className="btn secondary small" onClick={() => openCase(c.id)}>{c.waiting ? "Review…" : "View"}</button></td>
            </tr>))}</tbody></table></div>
      )}
      <p className="footer-note">You see who decided what. The message itself stays sealed until you open the case and confirm your identity.</p>
    </>
  );
}

function Quarantines({ s, refresh }: { s: State; refresh: () => Promise<void> }) {
  const m = s.moderator!;
  const [target, setTarget] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const release = async () => {
    setError("");
    try { await call("/api/release", { agent: target, reason }); setTarget(null); setReason(""); await refresh(); }
    catch (e) { setError(e instanceof ApiError ? e.message : "Could not release."); }
  };
  return (
    <>
      <PageHeader title="Quarantines" subtitle="Agents whose messages are held until you release them." />
      <div className="split-layout">
        {m.quarantines.length === 0 ? <Empty title="NO ONE IS QUARANTINED" text="Every agent can currently send and receive." /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Agent</th><th>Since</th><th>Reason</th><th>Action</th></tr></thead>
            <tbody>{m.quarantines.map((q) => (
              <tr key={q.agent}><td>{q.agent}</td><td>{q.since}</td><td className="muted">{q.reason}</td>
                <td><button className="btn secondary small" onClick={() => { setError(""); setReason(""); setTarget(q.agent); }}>Release…</button></td></tr>))}</tbody></table></div>
        )}
        <div className="side-panel">
          <Label>WHAT QUARANTINE DOES</Label>
          <ul className="plain-list"><li>Messages from or to this agent are held, not delivered.</li><li>Starting a new conversation does not get around it.</li><li>Other people’s agents are not affected.</li><li>Only a Moderator can release.</li></ul>
        </div>
      </div>
      {m.history.length > 0 && (
        <div className="notice">
          <Label>RELEASED EARLIER</Label>
          {m.history.map((h) => <p key={h.agent + h.reason}>{h.agent}: {h.reason} <span className="muted">({h.times}×)</span></p>)}
        </div>
      )}
      {target && (
        <div className="modal-backdrop" onMouseDown={() => setTarget(null)}>
          <div className="modal" onMouseDown={(e) => e.stopPropagation()}>
            <Label>QUARANTINE</Label><h2>Release {target}?</h2>
            <p>Its next messages will be checked again before delivery. The release is written to the audit log.</p>
            <Label>REASON (REQUIRED)</Label>
            <input className="text-input" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Explain in plain words" />
            <ErrorLine text={error} />
            <div className="modal-actions">
              <button className="btn secondary" onClick={() => setTarget(null)}>Cancel</button>
              <button className="btn primary" disabled={!reason.trim()} onClick={release}>Release</button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

/* ---------------------------------------------------------------- Key custodian */
function KeyBatches({ s, refresh }: { s: State; refresh: () => Promise<void> }) {
  const k = s.keys!;
  const [target, setTarget] = useState(k.batches[0]?.reviewer || "");
  const [confirm, setConfirm] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const left = k.batches.reduce((a, b) => a + b.left, 0);
  const make = async () => {
    setError("");
    try {
      await call("/api/keys/refill", { reviewer: target, passphrase, code });
      setConfirm(false); setPassphrase(""); await refresh();
    }
    catch (e) { setError(e instanceof ApiError ? e.message : "Could not make a batch."); }
    finally { setCode(""); }
  };
  return (
    <>
      <PageHeader title="Key batches" subtitle="One-time keys. Each is used once, then gone." />
      <MetricStrip items={[["KEYS LEFT", String(left)], ["REVIEWERS WITH KEYS", String(k.batches.length)],
        ["MEDIATOR HOLDS PRIVATE KEYS", k.holds_private_keys ? "Yes" : "Never"]]} />
      <div className="split-layout">
        <div className="table-wrap"><table>
          <thead><tr><th>Reviewer</th><th>Batch</th><th>Keys left</th><th>Approved by</th><th>Status</th></tr></thead>
          <tbody>{k.batches.map((b) => (
            <tr key={b.reviewer}><td>{b.reviewer}</td><td className="mono">{b.batch}</td>
              <td>{b.left} / {b.total}</td>
              <td><span className="approval-dots"><i className="filled" /></span><span className="muted">{b.approved_by}</span></td>
              <td><Status kind="fine" /></td></tr>))}</tbody></table></div>
        <div className="side-panel action-panel">
          <Label>ACTION</Label><h2>Make a new batch</h2>
          <select value={target} onChange={(e) => setTarget(e.target.value)} aria-label="Reviewer">
            {k.batches.map((b) => <option key={b.reviewer}>{b.reviewer}</option>)}
          </select>
          <button className="btn primary" onClick={() => { setError(""); setConfirm(true); }}>Make batch…</button>
          <p className="muted">Keys are made on the reviewer’s own device. The mediator only receives the public halves.</p>
        </div>
      </div>
      {confirm && (
        <div className="modal-backdrop" onMouseDown={() => setConfirm(false)}>
          <div className="modal" onMouseDown={(e) => e.stopPropagation()}>
            <Label>KEYS</Label><h2>Make a batch for {target}?</h2>
            <p>This authorises a new batch of {k.batches[0]?.total} one-time keys. Confirm it is you. The action is logged.</p>
            <div className="stack">
              <Secrets passphrase={passphrase} code={code} setPassphrase={setPassphrase} setCode={setCode} onEnter={make} />
            </div>
            <ErrorLine text={error} />
            <div className="modal-actions">
              <button className="btn secondary" onClick={() => setConfirm(false)}>Cancel</button>
              <button className="btn primary" disabled={!passphrase || !code} onClick={make}>Make batch</button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

/* ---------------------------------------------------------------- Developer */
function DeveloperLog({ s }: { s: State }) {
  const [verified, setVerified] = useState<string>("");
  const [filter, setFilter] = useState("");
  const [event, setEvent] = useState("All");
  const log = s.log!;
  const events = ["All", ...Array.from(new Set(log.rows.map((r) => r.event)))];
  const rows = log.rows.filter((r) => (event === "All" || r.event === event)
    && (!filter || (r.case + r.event).toLowerCase().includes(filter.toLowerCase())));
  const verify = async () => {
    try {
      const r = await call<{ ok: boolean; records: number }>("/api/verify");
      setVerified(r.ok ? `Chain verified: ${r.records} of ${r.records} records, no gaps.` : "Chain broken: a record was changed or removed.");
    } catch (e) { setVerified(e instanceof ApiError ? e.message : "Could not verify."); }
  };
  return (
    <>
      <PageHeader title="Log" subtitle="Content from reviewed cases is withheld. Personal data is redacted." />
      <div className="toolbar">
        <input className="text-input mono" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter by case ID or event" />
        <select value={event} onChange={(e) => setEvent(e.target.value)} aria-label="Event">
          {events.map((ev) => <option key={ev} value={ev}>{ev === "All" ? "Event: All" : ev}</option>)}
        </select>
        <button className="btn secondary" onClick={verify}>Verify chain</button>
      </div>
      {verified && <div className="chain-result visible">{verified.startsWith("Chain verified") && <span className="checkmark">✓</span>} {verified}</div>}
      <div className="table-wrap log-table"><table>
        <thead><tr><th>#</th><th>Time</th><th>Event</th><th>Case</th><th>Detail</th><th>Hash</th></tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={r.seq}><td className="mono">{String(r.seq).padStart(4, "0")}</td><td className="mono">{r.time}</td>
            <td className="mono">{r.event}</td><td className="mono">{r.case}</td>
            <td className={r.withheld ? "withheld" : ""}>{r.detail}</td><td className="mono">{r.hash}</td></tr>))}</tbody></table></div>
      <p className="footer-note">Showing the latest {log.rows.length} of {log.total} records.</p>
    </>
  );
}

/* ---------------------------------------------------------------- Timeline, refused actions */
function Timeline({ s }: { s: State }) {
  // s is a new object on every refresh, so the steps below are re-read too
  const ids = s.timeline_cases || [];
  const [picked, setCid] = useState("");
  const cid = ids.includes(picked) ? picked : ids[ids.length - 1] || "";
  const [steps, setSteps] = useState<{ title: string; text: string; kind: StatusKind }[]>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    if (!cid) return;
    setError("");
    call<{ steps: typeof steps }>(`/api/timeline?case=${encodeURIComponent(cid)}`)
      .then((r) => setSteps(r.steps)).catch((e) => setError(e instanceof ApiError ? e.message : "Could not load."));
  }, [cid, s]);
  if (ids.length === 0) return <><PageHeader title="What happened" subtitle="Step by step, in plain words." /><Empty title="NO CASES" text="No case is available to you." /></>;
  return (
    <>
      <PageHeader title={`What happened to ${cid}`} subtitle="Step by step, in plain words. No message content is shown here." />
      <div className="tabs">{ids.map((id) => <button key={id} className={cid === id ? "active" : ""} onClick={() => setCid(id)}>{id}</button>)}</div>
      <ErrorLine text={error} />
      <div className="timeline">
        {steps.map((st) => (
          <div className="timeline-step" key={st.title}><i /><div><strong>{st.title}</strong><p>{st.text}</p></div><Status kind={st.kind} /></div>
        ))}
      </div>
      <p className="footer-note timeline-note">Every step above is recorded in the log. Escalated message content is not stored there.</p>
    </>
  );
}

function RefusedActions({ s }: { s: State }) {
  return (
    <>
      <PageHeader title="Refused actions" subtitle="Things people tried that the system would not allow." />
      {s.refused.length === 0 ? <Empty title="NOTHING REFUSED" text="Nobody has tried anything that is not allowed." /> : <div className="table-wrap compact"><table>
        <thead><tr><th>Who</th><th>Tried to</th><th>Result</th><th>Why</th></tr></thead>
        <tbody>{s.refused.map((r, i) => (
          <tr key={i}><td>{r.who}</td><td>{r.what}</td><td><Status kind="refused" /></td><td className="muted">{r.why}</td></tr>))}</tbody></table></div>}
      <p className="footer-note">Everything the system has refused since the server started.</p>
    </>
  );
}

/* ---------------------------------------------------------------- App */
function App() {
  const [state, setState] = useState<State | null>(null);
  const [page, setPage] = useState("");
  const [seconds, setSeconds] = useState(0);
  const [conv, setConv] = useState("");     // kept across sign-outs, so each role can look at the same one
  const [ready, setReady] = useState(false);

  const visit = useRef(0);                  // changes on every sign-in and sign-out; late answers are dropped

  const enter = useCallback((s: State) => {
    visit.current += 1;
    setState(s); setPage(defaultPage[s.role]); setSeconds(s.seconds_left);
  }, []);
  const leave = useCallback(() => {
    visit.current += 1;
    setState(null); setPage("");
  }, []);

  const refresh = useCallback(async () => {
    const mine = visit.current;
    try {
      const s = await call<State>("/api/state");
      if (mine === visit.current) { setState(s); setSeconds(s.seconds_left); }
    } catch (e) {
      if (mine === visit.current && e instanceof ApiError && e.status === 401) leave();
      throw e;
    }
  }, [leave]);

  useEffect(() => {
    call<State>("/api/state").then(enter).catch(() => undefined).finally(() => setReady(true));
  }, [enter]);

  const signedIn = !!state;
  useEffect(() => {                        // cases and replies appear without clicking around
    if (!signedIn) return;
    const t = setInterval(() => { refresh().catch(() => undefined); }, 4000);
    return () => clearInterval(t);
  }, [signedIn, refresh]);

  useEffect(() => {
    if (!signedIn) return;
    const t = setInterval(() => setSeconds((x) => x - 1), 1000);
    return () => clearInterval(t);
  }, [signedIn]);

  const signOut = useCallback(async () => {
    leave();
    await call("/api/signout", {}).catch(() => undefined);
  }, [leave]);

  useEffect(() => { if (state && seconds <= 0) signOut(); }, [seconds, state, signOut]);

  if (!ready) return null;
  if (!state) return <SignIn onSignedIn={enter} />;

  const caseId = page.startsWith("Case ") ? page.slice(5) : "";
  const convOf = state.case_conversations || {};
  const convs = Array.from(new Set(Object.values(convOf)));
  const chosen = state.role !== "User" && convs.includes(conv) ? conv : "";
  const keep = (id: string) => !chosen || convOf[id] === chosen;
  const view: State = !chosen ? state : {
    ...state,
    cases: state.cases?.filter((c) => keep(c.id)),
    moderator: state.moderator && { ...state.moderator, cases: state.moderator.cases.filter((c) => keep(c.id)) },
    log: state.log && { ...state.log, rows: state.log.rows.filter((r) => keep(r.case)) },
    timeline_cases: state.timeline_cases?.filter(keep),
  };
  const render = () => {
    if (page === "Chat") return <Chat s={state} refresh={refresh} />;
    if (page === "My requests") return <UserRequests s={state} />;
    if (page === "Help") return <Help />;
    if (page === "Review queue") return <ReviewQueue key={chosen} s={view} openCase={(id) => setPage(`Case ${id}`)} />;
    if (caseId) {
      const c = state.cases?.find((x) => x.id === caseId);
      if (c) return <CaseView key={c.id} c={c} back={() => setPage("Review queue")} refresh={refresh} />;
    }
    if (page === "My reviews") return <MyReviews key={chosen} s={view} />;
    if (page === "Cases") return <ModeratorCases key={chosen} s={view} openCase={(id) => setPage(`Case ${id}`)} />;
    if (page === "Quarantines") return <Quarantines s={state} refresh={refresh} />;
    if (page === "Key batches") return <KeyBatches s={state} refresh={refresh} />;
    if (page === "Log") return <DeveloperLog key={chosen} s={view} />;
    if (page === "What happened") return <Timeline key={chosen} s={view} />;
    if (page === "Refused actions") return <RefusedActions s={state} />;
    return <Empty title="NOTHING HERE" text="This area is limited to your role." />;
  };

  return (
    <div className="app-shell">
      <Sidebar role={state.role} person={state.person} pages={state.pages} page={page} seconds={seconds}
        conv={chosen} convs={convs} onConv={setConv}
        onNavigate={(p) => { setPage(p); refresh().catch(() => undefined); }} onSignOut={signOut} />
      <main className="page-content">{render()}</main>
    </div>
  );
}

export default App;
