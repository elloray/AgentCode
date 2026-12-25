import AgentGuard.L1.Wire
import AgentGuard.L1.Ledger
import AgentGuard.L1.Workspace.Dispatch
import AgentGuard.L1.Examples.Dispatch

/-!
Production uses an event prefix and at most one open transaction. The
auditor starts from genesis and retains every operation. This file connects
the two algorithms for every certified prefix, including an incomplete one.
-/
namespace AgentGuard.L1.Closed
open AgentGuard.Protocol Monitor

/-- Only the historical distinction between an observation and a result is
forgotten. A pending ticket, its identity and every event field are retained. -/
def project (s : State) : State :=
  { s with journal := (events s.journal).map .fact }

theorem preserves_events (s : State) : events (project s).journal = events s.journal := by
  simp [project,events,List.map_map,Function.comp_def,Record.event]

theorem preserves_clock (s : State) : (project s).latest = s.latest := by
  simp [project,State.latest,events,Option.map_map,Function.comp_def,Record.event]

/-- Every input, including a refusal, gives the same answer across the
projection. The result states differ only by provenance of past evidence. -/
theorem commutes (rs : List Rule) (s : State) (op : Op) :
    (advance rs s op).map project = (advance rs (project s) op).map project := by
  have events_eq := preserves_events s
  have clock_eq := preserves_clock s
  have phase : (project s).phase = s.phase := rfl
  have fast : (project s).fast = s.fast := rfl
  have serial : (project s).serial = s.serial := rfl
  cases ph : s.phase <;> cases op <;>
    simp only [advance,phase,ph,clock_eq,events_eq,fast,serial]
  all_goals try rfl
  all_goals try split
  all_goals simp only [Option.map_some,Option.map_none,project,append,events,
    List.map_cons,List.map_map,Function.comp_def,Record.event]

theorem projected_eq {s t : State} (agree : project s = project t) (rs : List Rule) (op : Op) :
    (advance rs s op).map project = (advance rs t op).map project := by
  rw [commutes rs s op,commutes rs t op,agree]

def prefixOf (s : State) : Boundary.Prefix := ⟨events s.journal,s.serial⟩

theorem seed_eq {rs j s} (ok : Driver.recover rs j = some s) (idle : s.phase = .free) :
    Boundary.seed rs (prefixOf s) = project s := by
  simp [Boundary.seed,prefixOf,project,Driver.replay_cache ok,idle]

theorem idempotent (s : State) : project (project s) = project s := by
  simp [project,events,List.map_map,Function.comp_def,Record.event]

/-- A free transaction boundary is essential. Seeding from a sent or unknown
state would lose its outstanding receipt obligation. -/
theorem replay_eq {rs j s} (ok : Driver.recover rs j = some s) (idle : s.phase = .free)
    (recent : Driver.Journal) :
    (Boundary.restore rs (prefixOf s) recent).map project =
      (Driver.recover rs (recent ++ j)).map project := by
  induction recent with
  | nil => simp [Boundary.restore,seed_eq ok idle,idempotent,ok]
  | cons op _ ih =>
    rw [Boundary.restore,List.cons_append,Driver.recover]
    generalize Boundary.restore rs (prefixOf s) _ = a at ih ⊢
    generalize Driver.recover rs _ = b at ih ⊢
    cases a <;> cases b <;> simp only [Option.map_some,Option.map_none,Option.some.injEq] at ih
    · rfl
    · contradiction
    · contradiction
    · exact projected_eq ih rs op

theorem live_step_iff {rs j s} (ok : Driver.recover rs j = some s) (idle : s.phase = .free)
    (recent : Driver.Journal) (out : State) :
    (∃ next, Boundary.restore rs (prefixOf s) recent = some next ∧ project next = out) ↔
    (∃ next, Driver.recover rs (recent ++ j) = some next ∧ project next = out) := by
  rw [← Option.map_eq_some_iff,← Option.map_eq_some_iff,replay_eq ok idle]

/-- No transitory result or pre-existing approval is an assumption of this
theorem. The accepted wire transition implies the entire prefix checks. -/
theorem live_to_full {i : Codec.Input} {rs j s next req}
    (policy : Policy.install i.source i.reference i.loaded i.wire = some rs)
    (ok : Driver.recover rs j = some s) (idle : s.phase = .free)
    (issued : Boundary.execute (prefixOf s) i = some (next,some req)) :
    ∃ op full, i.next = some op ∧
      Driver.submit rs (i.journal ++ j) op = some (full,some req) ∧ project next = project full := by
  obtain ⟨_,_,t,now,_,_,send,_,fresh,_⟩ := Boundary.dispatch issued
  unfold Boundary.execute at issued
  rw [policy,Option.bind_some,send] at issued
  simp only [Option.map_eq_some_iff,Prod.mk.injEq] at issued
  obtain ⟨_,path,rfl,_⟩ := issued
  obtain ⟨full,replayed,eq⟩ := (live_step_iff ok idle _ _).mp ⟨_,path,rfl⟩
  refine ⟨_,full,send,?_,eq.symm⟩
  simp only [List.cons_append] at replayed
  simp [Driver.submit,replayed,emitted,fresh]

/-- All recorded dispatch cuts of a completed or incomplete session satisfy
the independently defined policy. The final state is not used as evidence. -/
theorem whole_prefix {p ref loaded wire rs j s}
    (policy : Policy.install p ref loaded wire = some rs)
    (cert : Driver.recover rs j = some s) (later earlier : Driver.Journal) (t : Ticket) (now : Nat)
    (cut : j = later ++ .dispatch t now :: earlier) :
    ∃ prior, Driver.recover rs earlier = some prior ∧ prior.phase = .held t ∧
      Policy.Means p (events prior.journal) (t.fresh now).req.call := by
  subst j
  obtain ⟨prior,path,held,allowed⟩ := Driver.every_dispatch later earlier t now cert
  exact ⟨prior,path,held,(Policy.compile_iff ..).mp (by rwa [← (Policy.installation policy).2.1])⟩

/-- A single specification for the *whole* session. All lists here are newest
first. The hypotheses on cuts merely locate the operation in the actual replay.
They do not require a separate proof that any specific step was authorized. -/
structure Certified (i : Codec.Input) (rs : List Rule) (s : State) : Prop where
  installed : Policy.install i.source i.reference i.loaded i.wire = some rs
  replay : Driver.recover rs i.journal = some s
  cache : s.fast = replayFast rs (events s.journal)
  receipts : Ledger.Balance i.journal s
  timeline : Ledger.Timeline s.journal ∧ Ledger.After s.latest s.phase
  dispatch : ∀ later earlier t now, i.journal = later ++ .dispatch t now :: earlier →
    ∃ prior, Driver.recover rs earlier = some prior ∧ prior.phase = .held t ∧
      Policy.Means i.source (events prior.journal) (t.fresh now).req.call
  once : ∀ newer between older t u p q,
    i.journal = newer ++ .dispatch u q :: (between ++ .dispatch t p :: older) → t.id < u.id
  result : ∀ newer t r older, s.journal = newer ++ .result t r :: older →
    Policy.Means i.source (events older) t.req.call
  blocked : ∀ t, s.phase = .sent t ∨ s.phase = .unknown t → ∀ u req now,
    Driver.submit rs i.journal (.reserve req) = none ∧
    Driver.submit rs i.journal (.release u) = none ∧
    Driver.submit rs i.journal (.dispatch u now) = none ∧
    Driver.submit rs i.journal (.stop now) = none
  closed : ∀ now, s.phase = .stopped now → Policy.Means i.source (events s.journal) (stopCall now)

/-- Assemble all the invariants from the validated program and its recovery. -/
theorem certify {i : Codec.Input} {rs s}
    (installed : Policy.install i.source i.reference i.loaded i.wire = some rs)
    (path : Driver.recover rs i.journal = some s) : Certified i rs s := by
  have eq := (Policy.installation installed).2.1
  refine ⟨installed,path,Driver.replay_cache path,
    Ledger.balance path,Ledger.chronological (Driver.recovered path),whole_prefix installed path,?_,?_,fun _ ph => Driver.restored_pending path ph,?_⟩
  · intro newer between older t u p q cut
    exact Driver.unique_dispatch newer between older t u p q (cut ▸ path)
  · intro newer t r older cut
    exact (Policy.compile_iff ..).mp (eq ▸ Driver.every_result path newer t r older cut)
  · intro now stopped
    exact (Policy.compile_iff ..).mp (eq ▸ Driver.closed path stopped)

/-- The only premise is an affirmative reply by the side-effect-free wire
checker. It also identifies the *exact* reply, version, policy and transcript. -/
theorem end_to_end (j : Json) (ok : (View.handle j).getObjVal? "ok" = .ok (.bool true)) :
    ∃ v i rs s, View.version j = .ok v ∧ Codec.parse j = .ok i ∧ i.next = none ∧
      View.handle j = View.render (Interface.snapshot v rs s) ∧ Certified i rs s := by
  obtain ⟨v,i,rs,s,version,parsed,audit,installed,path,reply⟩ := View.wire_verified j ok
  exact ⟨v,i,rs,s,version,parsed,audit,reply,certify installed path⟩

/-- With the reviewed workspace reference the conclusion can be stated
entirely in the nine event predicates, including the gate on normal exit. -/
theorem workspace_all {i rs s} (cert : Certified i rs s) (ref : i.reference = .workspace) :
    (∀ later earlier t now, i.journal = later ++ .dispatch t now :: earlier →
      ∃ prior, Driver.recover rs earlier = some prior ∧ prior.phase = .held t ∧
        Project.Intent.Permitted (events prior.journal) (t.fresh now).req.call) ∧
    (∀ now, s.phase = .stopped now → Project.Intent.Permitted (events s.journal) (stopCall now)) := by
  have eq : Policy.compile i.source = Project.workspace := by
    have facts := Policy.installation cert.installed
    rw [← facts.2.1,facts.2.2.2.2,ref]
    rfl
  have toIntent (h : List Event) (c : Call) (yes : Policy.Means i.source h c) :
      Project.Intent.Permitted h c :=
    (Project.workspace_iff ..).mp ((Spec.allowed_iff_meaning ..).mpr
      (eq ▸ (Policy.compile_iff ..).mpr yes))
  constructor
  · intro later earlier t now cut
    obtain ⟨prior,path,held,yes⟩ := cert.dispatch later earlier t now cut
    exact ⟨prior,path,held,toIntent _ _ yes⟩
  · exact fun now stop => toIntent _ _ (cert.closed now stop)

theorem sealed_receipts {i rs s now} (cert : Certified i rs s) (stop : s.phase = .stopped now) :
    i.journal.filterMap Ledger.sent = s.journal.filterMap Ledger.result ∧
    (s.journal.filterMap Ledger.result).Pairwise (fun a b => b.id < a.id) :=
  Ledger.settled cert.replay stop

theorem workspace_history {i rs s} (cert : Certified i rs s) (ref : i.reference = .workspace) :
    Project.Intent.Conforms (events s.journal) ∧
    (events s.journal).countP Project.Intent.charged ≤ 100 := by
  have eq := (Policy.installation cert.installed).2.2.2.2
  rw [ref,Policy.expected] at eq
  have reach : Reach Project.workspace s := eq ▸ Driver.recovered cert.replay
  exact ⟨(Project.run_iff_intent ..).mp (ProjectProof.committed_run reach),
    ProjectProof.committed_budget reach⟩

/-- Starting at a decoded NDJSON request on the actual read-only route,
an affirmative reply contains only the projection of a certified history. -/
theorem certified_line {line} (selector : Wire.selected line = .ok "protocolL1Snapshot")
    (ok : (Wire.reply line).getObjVal? "ok" = .ok (.bool true)) :
    ∃ j v i rs s, Json.parse line = .ok j ∧ View.version j = .ok v ∧ Codec.parse j = .ok i ∧
      i.next = none ∧ Wire.reply line = View.render (Interface.snapshot v rs s) ∧
      Certified i rs s := by
  obtain ⟨j,parse,route,_⟩ := Wire.snapshot selector
  rw [route] at ok
  obtain ⟨v,i,rs,s,version,parsed,audit,reply,cert⟩ := end_to_end j ok
  exact ⟨j,v,i,rs,s,parse,version,parsed,audit,route.trans reply,cert⟩

/-- Strict dispatch theorem relative to the *original* host records, without
a premise equating the host projection to the kernel operation sequence. -/
theorem session_dispatch {line} (selector : Wire.selected line = .ok "protocolL1Session")
    (ok : (Wire.reply line).getObjVal? "issued" = .ok (.bool true)) :
    ∃ j d i prior t now, Json.parse line = .ok j ∧ Audit.read j = .ok d ∧
      Codec.parse j = .ok i ∧ d.pin = some i.reference ∧ i.next = some (.dispatch t now) ∧
      Policy.install d.source i.reference i.loaded d.rules = some d.rules ∧
      Driver.recover d.rules d.journal = some prior ∧ prior.phase = .free ∧
      t.id = prior.serial + 1 ∧ t.req.call.ts ≤ now ∧
      (Wire.reply line).getObjVal? "binding" = .ok (.str t.req.raw) ∧
      Policy.Means d.source (events prior.journal) (t.fresh now).req.call ∧
      (Trail.ofLog j).map (List.filterMap Trail.event) = some (events prior.journal) := by
  obtain ⟨j,parse,cmd,eq⟩ := Wire.routed selector
  have route : Wire.reply line = Audit.submit j := by rw [eq,Wire.handleRequest,cmd]; rfl
  rw [route] at ok
  obtain ⟨d,i,raw,parsed,⟨source,rules,same,observed⟩,pinned,answer⟩ := Audit.issued ok
  rw [answer] at ok
  obtain ⟨input,s,req,_,_,p,run,_,_,_,binding⟩ := Codec.wire_issued j ok
  have : input = i := Except.ok.inj (p.symm.trans parsed)
  subst input
  rw [← Boundary.agrees] at run
  obtain ⟨rs,held,t,now,policy,path,dispatch,phase,rfl,time,yes,_⟩ := Boundary.dispatch run
  have eqRules : d.rules = rs := rules.symm.trans (Policy.installation policy).2.2.1
  subst rs
  rw [dispatch,Audit.before] at same
  rw [Boundary.restore_from_genesis,same,Driver.recover,Option.bind_eq_some_iff] at path
  obtain ⟨prior,history,reserve⟩ := path
  have idle : prior.phase = .free := by
    cases ph : prior.phase <;> simp [advance,ph] at reserve ⊢
  have form := Boundary.reserved idle reserve
  rw [form] at phase
  have serial := congrArg Ticket.id (Phase.held.inj phase)
  refine ⟨j,d,i,prior,t,now,parse,raw,parsed,pinned,dispatch,?_,history,idle,serial.symm,time,?_,?_,?_⟩
  · rwa [source,rules] at policy
  · rw [route,answer,binding]; rfl
  · rw [form,source] at yes
    exact yes
  · rw [observed,Option.map_some,Trail.events_eq,← (Ledger.balance history).records]

/-- The extension view is computed from the independently reconstructed log.
Both projections must agree on every operation, not just the final cache. -/
theorem certified_log {line} (selector : Wire.selected line = .ok "protocolL1Audit")
    (ok : (Wire.reply line).getObjVal? "ok" = .ok (.bool true)) :
    ∃ j d v i s, Json.parse line = .ok j ∧ Audit.read j = .ok d ∧ Codec.parse j = .ok i ∧
      i.source = d.source ∧ i.journal = d.journal ∧ i.next = none ∧
      Trail.ofLog j = some (d.journal.filterMap Trail.visible) ∧
      d.head = some v.head ∧ d.policy = v.policy ∧ View.version j = .ok v ∧
      Wire.reply line = View.render (Interface.snapshot v d.rules s) ∧ Certified i d.rules s := by
  obtain ⟨j,parse,cmd,eq⟩ := Wire.routed selector
  have route : Wire.reply line = Audit.inspect j := by rw [eq,Wire.handleRequest,cmd]; rfl
  rw [route] at ok
  obtain ⟨d,i,v,raw,parsed,⟨source,rules,same,observed⟩,version,head,hash,answer⟩ := Audit.verified ok
  rw [answer] at ok
  obtain ⟨v',i',rs,s,version',parsed',audit,reply,cert⟩ := end_to_end j ok
  have : i' = i := Except.ok.inj (parsed'.symm.trans parsed)
  subst i'
  have : v' = v := Except.ok.inj (version'.symm.trans version)
  subst v'
  have eqRules : d.rules = rs := rules.symm.trans (Policy.installation cert.installed).2.2.1
  subst rs
  simp [audit,Audit.before] at same
  exact ⟨j,d,v,i,s,parse,raw,parsed,source,same,audit,observed,head,hash,version,
    route.trans (answer.trans reply),cert⟩

/-- State the policy directly on a single raw issue and the committed facts
and results of strictly earlier rows. No caller-supplied cache, extracted
operation, Run, or prior authorization is a premise. -/
theorem every_record {line j later row earlier t}
    (selector : Wire.selected line = .ok "protocolL1Audit")
    (ok : (Wire.reply line).getObjVal? "ok" = .ok (.bool true))
    (input : Json.parse line = .ok j)
    (cut : Trail.rows j = some (later ++ row :: earlier))
    (issue : Trail.row row = some (.issue t)) :
    ∃ d, Audit.read j = .ok d ∧
      Policy.Means d.source ((earlier.filterMap Trail.row).filterMap Trail.event) t.req.call := by
  obtain ⟨obj,d,_,i,_,parsed,raw,_,source,journal,_,observed,_,_,_,_,cert⟩ :=
    certified_log selector ok
  have : obj = j := Except.ok.inj (parsed.symm.trans input)
  subst obj
  have visible := Option.some.inj (show some (i.journal.filterMap Trail.visible) =
      some (later.filterMap Trail.row ++ .issue t :: earlier.filterMap Trail.row) by
    rw [journal,← observed,Trail.ofLog,cut]
    simp [issue])
  have allowed := Trail.permitted cert.replay _ _ _ visible
  have eq := (Policy.installation cert.installed).2.1
  rw [source] at eq
  exact ⟨d,raw,(Policy.compile_iff ..).mp (eq ▸ allowed)⟩


/-- What the raw records attest, without trusting the Rust phase, counts,
cached event list or the assertion that the last row is a valid seal.
The observable items are newest first, like the underlying history. -/
structure Sealed (j : Json) (ref : Policy.Reference) (d : Audit.Log)
    (now : Nat) (items : List Trail.Item) : Prop where
  header : Audit.read j = .ok d
  fixed : d.pin = some ref
  rules : d.rules = Policy.expected d.source ref
  source : d.rules = Policy.compile d.source
  last : Seal.finalStop j = some now
  original : Trail.ofLog j = some items
  projection : items = d.journal.filterMap Trail.visible
  evidence : ∃ i s, Codec.parse j = .ok i ∧ i.reference = ref ∧ i.journal = d.journal ∧
    Certified i d.rules s ∧ s.phase = .stopped now ∧ items.filterMap Trail.event = events s.journal
  at_issue : ∀ later earlier t, items = later ++ .issue t :: earlier →
    Policy.Means d.source (earlier.filterMap Trail.event) t.req.call
  stop : Policy.Means d.source (items.filterMap Trail.event) (stopCall now)
  one_to_one : ((items.filterMap Trail.event).filter fun e => userCall e.call).map Event.call =
    (items.filterMap Trail.ticket).map fun t => t.req.call
  unique : (items.filterMap Trail.ticket).Pairwise (fun a b => b.id < a.id)

/-- The only premises concern the read-only request and its success. Its
policy pin, Stop time, dispatches and replies are extracted from the rows. -/
theorem sealed_log {line j ref}
    (selector : Wire.selected line = .ok "protocolL1Sealed")
    (ok : (Wire.reply line).getObjVal? "ok" = .ok (.bool true))
    (input : Json.parse line = .ok j) (requested : Codec.reference j = .ok ref) :
    ∃ d v now items, View.version j = .ok v ∧ d.head = some v.head ∧ d.policy = v.policy ∧
      Sealed j ref d now items := by
  obtain ⟨obj,parsed,cmd,eq⟩ := Wire.routed selector
  obtain rfl := Except.ok.inj (parsed.symm.trans input)
  have route : Wire.reply line = Seal.inspect obj := by rw [eq,Wire.handleRequest,cmd]; rfl
  rw [route] at ok
  obtain ⟨d,i,v,now,s,raw,p,⟨source,_,same,seen⟩,version,last,
    ⟨head,hash,pin,refEq,noneNext,install⟩,path,stopped,_⟩ := Seal.verified ok
  rw [requested,pin] at refEq
  have refIs : ref = i.reference := Option.some.inj refEq
  subst ref
  simp [noneNext,Audit.before] at same
  have cert := certify install path
  have compiled : d.rules = Policy.compile d.source := by rw [← source,(Policy.installation install).2.1]
  have observed : (d.journal.filterMap Trail.visible).filterMap Trail.event = events s.journal := by
    rw [← same,Trail.events_eq,← cert.receipts.records]
  obtain ⟨paired,ordered⟩ := sealed_receipts cert stopped
  refine ⟨d,v,now,_,version,head,hash,raw,pin,?_,compiled,last,seen,rfl,
    ⟨i,s,p,rfl,same,cert,stopped,observed⟩,?_,?_,?_,?_⟩
  · rw [← source]; exact (Policy.installation install).2.2.2.2
  · intro later earlier t cut
    rw [← same] at cut
    exact (Policy.compile_iff ..).mp (compiled ▸ Trail.permitted path later earlier t cut)
  · rw [observed,← source]; exact cert.closed now stopped
  · rw [observed,Trail.calls_eq s.journal cert.timeline.1,← same,Trail.tickets_eq,paired]
  · rwa [← same,Trail.tickets_eq,paired]

/-- End-to-end result for the reviewed workspace. The nine independent
assertions apply to every issue, the mixed raw history, and the final Stop. -/
theorem workspace_seal {line j}
    (selector : Wire.selected line = .ok "protocolL1Sealed")
    (ok : (Wire.reply line).getObjVal? "ok" = .ok (.bool true))
    (input : Json.parse line = .ok j) (requested : Codec.reference j = .ok .workspace) :
    ∃ d now items, Sealed j .workspace d now items ∧
      (∀ later earlier t, items = later ++ .issue t :: earlier →
        Project.Intent.Permitted (earlier.filterMap Trail.event) t.req.call) ∧
      Project.Intent.Conforms (items.filterMap Trail.event) ∧
      (items.filterMap Trail.event).countP Project.Intent.charged ≤ 100 ∧
      Project.Intent.Permitted (items.filterMap Trail.event) (stopCall now) := by
  obtain ⟨d,_,now,items,_,_,_,proof⟩ := sealed_log selector ok input requested
  have eq : Policy.compile d.source = Project.workspace := proof.source.symm.trans proof.rules
  have toIntent (h : List Event) (c : Call) (yes : Policy.Means d.source h c) :
      Project.Intent.Permitted h c :=
    (Project.workspace_iff ..).mp ((Spec.allowed_iff_meaning ..).mpr
      (eq ▸ (Policy.compile_iff ..).mpr yes))
  obtain ⟨i,s,_,ref,_,cert,_,observed⟩ := proof.evidence
  obtain ⟨past,budget⟩ := workspace_history cert ref
  exact ⟨d,now,items,proof,fun l r t cut => toIntent _ _ (proof.at_issue l r t cut),
    observed.symm ▸ past,observed.symm ▸ budget,toIntent _ _ proof.stop⟩

end AgentGuard.L1.Closed
