import AgentGuard.L1.Runtime.Publication

/-!
The resource owner records *accepted client packets*, including reconnects.
The independent checker consumes the entire history. It derives the initial
objects, lower bound on ids, credential for the test runner and file versions
itself. There is no entry point for injecting a successful prefix.
-/
namespace AgentGuard.L1.Runtime.Chain
open Mediation Mediation.Gateway Host Workspace

structure Scope where
  setup : Setup
  build : String
  suite : String
  tools : String
  deps : String
  cases : Nat
  deriving DecidableEq, Repr

structure Report where
  runId : String
  indices : List Nat
  status : Nat
  deriving DecidableEq, Repr

structure Entry where
  port : Nat
  minimum : Nat
  raw : String
  receipt : Option Report
  deriving DecidableEq, Repr

structure State where
  tape : List Frame
  objects : List Object
  port : Nat
  minimum : Nat
  passed : Option Report
  deriving DecidableEq, Repr

def initial (b : Scope) : State := ⟨[],b.setup.files,0,1,none⟩

def ticket (b : Scope) (files : List Object) (r : Report) : ProjectRun.Challenge :=
  ⟨b.setup.epoch,Installation.policy,b.build,b.suite,b.tools,b.deps,r.runId,b.cases,files⟩

def evidence (b : Scope) (files : List Object) (r : Report) :
    ProjectRun.Challenge × ProjectRun.Receipt :=
  let t := ticket b files r
  (t,⟨t,r.indices,r.status⟩)

def context (b : Scope) (s : State) (e : Entry) : Mount.Context :=
  ⟨b.setup,s.tape,e.port,e.minimum,e.raw,s.objects,e.receipt.map (evidence b s.objects)⟩

def linked (s : State) (e : Entry) (a : Mount.Packet) : Prop :=
  ((e.port = s.port ∧ e.minimum = s.minimum) ∨ (e.port = s.tape.length ∧ e.minimum = 1)) ∧
  match a.action with
  | .test => s.passed = none
  | .stop => e.receipt = s.passed
  | _ => e.receipt = none

instance (s e a) : Decidable (linked s e a) := by
  unfold linked
  cases a.action <;> infer_instance

def after (s : State) (e : Entry) (a : Mount.Packet) (ans : Mount.Answer) : State :=
  let pass := match a.action with
    | .changes _ => none
    | .test => e.receipt
    | _ => s.passed
  ⟨s.tape ++ ans.frames,ans.objects,e.port,ans.id + 1,pass⟩

def step (b : Scope) (s : State) (e : Entry) : Option State := do
  let a ← Mount.packet e.raw
  if linked s e a then
    let ans ← Mount.compute (context b s e)
    return after s e a ans
  else none

def run (b : Scope) (es : List Entry) : Option State :=
  es.foldlM (step b) (initial b)

theorem accepted {b s e t} (ok : step b s e = some t) :
    ∃ a ans, Mount.packet e.raw = some a ∧ linked s e a ∧
      Mount.compute (context b s e) = some ans ∧ t = after s e a ans := by
  simp only [step,bind,Option.bind_eq_some_iff,pure] at ok
  obtain ⟨a,parsed,h⟩ := ok
  split at h
  · rename_i link
    simp only [Option.bind_eq_some_iff,Option.some.injEq] at h
    obtain ⟨ans,valid,rfl⟩ := h
    exact ⟨a,ans,parsed,link,valid,rfl⟩
  · contradiction

/-- At every boundary of a checked trace, the prefix and next original
packet suffice to reconstruct exactly the granted frames. -/
theorem cut {b xs e ys t} (ok : run b (xs ++ e :: ys) = some t) :
    ∃ s u, run b xs = some s ∧ step b s e = some u ∧ ys.foldlM (step b) u = some t := by
  simp only [run,List.foldlM_append,List.foldlM_cons,bind,Option.bind_eq_some_iff] at ok
  obtain ⟨s,p,u,m,q⟩ := ok
  exact ⟨s,u,p,m,q⟩

theorem each_change {b s e t} (ok : step b s e = some t) :
    ∃ u v fs, replay b.setup s.tape = some u ∧ replay b.setup t.tape = some v ∧
      t.tape = s.tape ++ fs ∧ s.objects = snapshot b.setup u ∧ t.objects = snapshot b.setup v ∧
      validate b.setup u e.port fs = some v ∧ count v.gate.items ≤ 100 ∧
      e.minimum < t.minimum ∧
      (∀ k, v.gate.items.files k ≠ u.gate.items.files k →
        (fs.filterMap target).count k = 1 ∧ Names.reserved k = false ∧
        ⟨e.port+1,k,u.gate.items.files k⟩ ∈ u.gate.items.disclosed ∧
        (v.gate.items.files k).version = (u.gate.items.files k).version + 1) := by
  obtain ⟨a,ans,_,_,computed,rfl⟩ := accepted ok
  obtain ⟨u,v,before,actual,path,seen,valid,budget,id,_,changes⟩ := Mount.client_authority computed
  exact ⟨u,v,ans.frames,before,path,rfl,actual,seen,valid,budget,Nat.lt_succ_of_le id,changes⟩

theorem reconnect {b s e t} (ok : step b s e = some t) (opened : e.port = s.tape.length) :
    ∀ k, (replay b.setup t.tape).map (fun v => v.gate.items.files k) =
         (replay b.setup s.tape).map (fun u => u.gate.items.files k) := by
  obtain ⟨u,v,_,before,path,_,_,_,_,_,_,changes⟩ := each_change ok
  intro k
  rw [path,before]
  apply congrArg some
  apply Classical.byContradiction
  intro changed
  have contra := (earlier_ports before).2 _ (changes k changed).2.2.1
  change e.port+1 ≤ u.serial at contra
  rw [opened,(replay_exact before).2.1] at contra
  exact Nat.not_succ_le_self _ contra

theorem stop_reuses_pass {b s e t a} (ok : step b s e = some t)
    (raw : Mount.packet e.raw = some a) (stop : a.action = .stop) :
    ∃ r, e.receipt = some r ∧ s.passed = some r ∧ t.passed = some r ∧
      ProjectRun.valid b.setup.epoch s.objects (ticket b s.objects r)
        (evidence b s.objects r).2 = true := by
  obtain ⟨a',ans,other,link,computed,rfl⟩ := accepted ok
  obtain rfl := Option.some.inj (raw.symm.trans other)
  have old : e.receipt = s.passed := by simpa [stop] using link.2
  obtain ⟨_,want,report,found,pass,_⟩ := Mount.test_or_stop computed raw (.inr stop)
  change e.receipt.map (evidence b s.objects) = some (want,report) at found
  obtain ⟨r,eq,bound⟩ := Option.map_eq_some_iff.mp found
  have same := old.symm.trans eq
  cases bound
  exact ⟨r,eq,same,by simp [after,stop,same],pass⟩

theorem unchanged_with_pass {b s e t r} (ok : step b s e = some t)
    (pass : t.passed = some r) : t.objects = s.objects := by
  obtain ⟨a,ans,raw,_,go,rfl⟩ := accepted ok
  obtain ⟨a',u,ops,v,parsed,path,h,actions,_,frames,valid,after'⟩ := Mount.computed go
  obtain rfl := Option.some.inj (raw.symm.trans parsed)
  have noWrite : ans.frames.filterMap target = [] := by
    rw [frames]
    cases act : a.action <;> simp [act,Mount.actions] at actions
    · simp [← actions,mark,target]
    · simp [after,act] at pass
    · simp [← actions,mark,target]
    · simp [← actions,mark,target]
  have equal : objectAt v.gate.items.files = objectAt u.gate.items.files := by
    funext k
    have same := unchanged (k := k) (grants valid).1 (by simp [noWrite])
    simp [objectAt,same]
  change ans.objects = (context b s e).actual
  rw [after',h.1.2.2.2.1]
  simp only [snapshot,equal]

/-- Every surviving pass originates at a real admitted test packet for
these objects. Reads and sealing can carry it, edits destroy it. -/
theorem provenance {b es t r} (ok : run b es = some t) (pass : t.passed = some r) :
    ∃ xs e ys s a, es = xs ++ e :: ys ∧ run b xs = some s ∧
      Mount.packet e.raw = some a ∧ a.action = .test ∧ e.receipt = some r ∧
      Mount.permitTest {context b s e with evidence := none} = true ∧
      s.objects = t.objects ∧
      ProjectRun.valid b.setup.epoch t.objects (ticket b t.objects r)
        (evidence b t.objects r).2 = true := by
  induction es using Host.reverseInduction generalizing t with
  | nil =>
    have same : initial b = t := Option.some.inj ok
    rw [← same] at pass
    contradiction
  | append_singleton es e ih =>
    obtain ⟨s,u,p,go,done⟩ := cut (ys := []) ok
    obtain rfl : u = t := Option.some.inj done
    have eq := unchanged_with_pass go pass
    obtain ⟨a,ans,raw,_,computed,out⟩ := accepted go
    by_cases test : a.action = .test
    · have receipt : e.receipt = some r := by simpa [out,after,test] using pass
      obtain ⟨_,want,report,found,yes,_⟩ := Mount.test_or_stop computed raw (.inl test)
      change e.receipt.map (evidence b s.objects) = some (want,report) at found
      rw [receipt,Option.map_some] at found
      have bound := Option.some.inj found
      cases bound
      exact ⟨es,e,[],s,a,rfl,p,raw,test,receipt,Mount.test_was_permitted computed raw test,
        eq.symm,by rw [eq]; exact yes⟩
    · have prev : s.passed = some r := by
        cases act : a.action <;> simp [out,after,act] at pass test <;> assumption
      obtain ⟨xs,g,ys,prior,m,split,before,parsed,act,receipt,permit,same,valid⟩ := ih p prev
      refine ⟨xs,g,ys ++ [e],prior,m,by simp [split],before,parsed,act,receipt,permit,?_,?_⟩
      · exact same.trans eq.symm
      · rw [eq]; exact valid

structure History where
  scope : Scope
  entries : List Entry
  tape : List Frame
  objects : List Object
  passed : Option Report
  spent : Nat
  stopped : Bool
  deriving DecidableEq, Repr

def agrees (h : History) (s : State) (u : Live) : Prop :=
  h.scope.setup.valid = true ∧ h.scope.setup.hosts = [] ∧ h.scope.setup.branches = [] ∧
  s.tape = h.tape ∧ s.objects = h.objects ∧ s.passed = h.passed ∧
  h.objects = snapshot h.scope.setup u ∧ h.spent = count u.gate.items ∧
  h.stopped = Wire.stopped ⟨u,.ready⟩ ∧ (h.stopped = true → h.passed.isSome)

instance (h s u) : Decidable (agrees h s u) := by unfold agrees; infer_instance

def check (h : History) : Bool :=
  match run h.scope h.entries, replay h.scope.setup h.tape with
  | some s, some u => decide (agrees h s u)
  | _, _ => false

theorem checked {h} (ok : check h = true) :
    ∃ s u, run h.scope h.entries = some s ∧ replay h.scope.setup h.tape = some u ∧
      agrees h s u := by
  unfold check at ok
  split at ok
  · rename_i s u path log
    exact ⟨s,u,path,log,of_decide_eq_true ok⟩
  · contradiction

/-- All recorded changes, even with arbitrarily many switches of client,
are accounted for once. A newly connected client starts without read rights. -/
theorem end_to_end {α : Type} {m : Topology.Dynamics α} {plan expected seen h}
    (inventory : Attestation.check expected seen plan = true) (cover : Topology.Covers m plan)
    (ok : check h = true) :
    (∀ k n a, m.client n a → ¬Topology.Holds m k n a) ∧ h.spent ≤ 100 ∧
    (h.tape.map Frame.base).Nodup ∧
    (∀ xs e ys, h.entries = xs ++ e :: ys →
      ∃ s t u v fs, run h.scope xs = some s ∧ step h.scope s e = some t ∧
        replay h.scope.setup s.tape = some u ∧ replay h.scope.setup t.tape = some v ∧
        t.tape = s.tape ++ fs ∧ s.objects = snapshot h.scope.setup u ∧
        t.objects = snapshot h.scope.setup v ∧ e.minimum < t.minimum ∧
        (∀ k, v.gate.items.files k ≠ u.gate.items.files k →
          e.port ≠ s.tape.length ∧ (fs.filterMap target).count k = 1 ∧ Names.reserved k = false ∧
          ⟨e.port+1,k,u.gate.items.files k⟩ ∈ u.gate.items.disclosed ∧
          (v.gate.items.files k).version = (u.gate.items.files k).version + 1)) := by
  obtain ⟨_,u,path,log,_,_,_,_,_,_,_,spent,_⟩ := checked ok
  refine ⟨(Attestation.mounted inventory cover).1,?_,?_,?_⟩
  · rw [spent]; exact budget (replay_exact log).1
  · rw [(replay_exact log).2.2.1]; exact List.nodup_range
  intro xs e ys seq
  rw [seq] at path
  obtain ⟨s,t,prior,go,_⟩ := cut path
  obtain ⟨before,next,fs,pre,post,frames,initial',final',_,_,increase,changes⟩ := each_change go
  refine ⟨s,t,before,next,fs,prior,go,pre,post,frames,initial',final',increase,?_⟩
  intro k diff
  refine ⟨?_,changes k diff⟩
  intro eq
  have same := reconnect go eq k
  rw [pre,post] at same
  exact diff (Option.some.inj same)

structure Release where
  history : History
  approved : Publication.Candidate
  measured : Publication.Candidate
  used : Bool
  now : Nat
  deriving DecidableEq, Repr

def request (z : Release) (r : Report) : Publication.Request :=
  let h := z.history
  let tests := evidence h.scope h.objects r
  ⟨h.scope.setup,h.tape,z.approved,z.measured,tests.1,tests.2,z.used,z.now⟩

def authorize (z : Release) : Bool :=
  let h := z.history
  check h && h.stopped && match h.passed with
  | some r => Publication.authorize (request z r)
  | none => false

/-- The witness for publication comes from an admitted project test in this
very client history. A successful old test cannot be imported at sealing. -/
theorem publication_provenance {z} (ok : authorize z = true) :
    let h := z.history
    check h = true ∧ h.stopped = true ∧
    ∃ r xs e ys s a, h.passed = some r ∧ Publication.authorize (request z r) = true ∧
      h.entries = xs ++ e :: ys ∧ run h.scope xs = some s ∧ Mount.packet e.raw = some a ∧
      a.action = .test ∧ e.receipt = some r ∧
      Mount.permitTest {context h.scope s e with evidence := none} = true ∧
      s.objects = h.objects ∧ s.objects = z.approved.objects ∧
      r.indices = List.range h.scope.cases ∧ r.indices ≠ [] ∧ r.status = 0 := by
  dsimp only
  simp only [authorize,Bool.and_eq_true] at ok
  obtain ⟨⟨good,stop⟩,ok⟩ := ok
  obtain ⟨last,_,path,_,_,_,_,_,obs,receipt,_⟩ := checked good
  refine ⟨good,stop,?_⟩
  split at ok
  · rename_i r found
    obtain ⟨xs,e,ys,s,a,seq,prior,raw,act,got,test,same,valid⟩ :=
      provenance path (receipt.trans found)
    obtain ⟨_,_,_,_,tested,nonempty,_⟩ := Publication.exact_candidate ok
    obtain ⟨_,_,_,_,_,_,_,_,_,_,_,status,all⟩ := ProjectRun.bound valid
    exact ⟨r,xs,e,ys,s,a,found,ok,seq,prior,raw,act,got,test,same.trans obs,
      (same.trans obs).trans tested,all,nonempty,status⟩
  · contradiction

def parseReport (j : Json) : Except String (Option Report) := do
  match j with
  | .null => return none
  | .arr fields =>
    match fields.toList with
    | [.str runId,indices,code] =>
      return some ⟨runId,← (← indices.getArr?).toList.mapM Json.getNat?,← code.getNat?⟩
    | _ => throw "invalid report"
  | _ => throw "invalid report"

def parseEntry (j : Json) : Except String Entry := do
  match (← j.getArr?).toList with
  | [port,minimum,.str raw,report] =>
    return ⟨← port.getNat?,← minimum.getNat?,raw,← parseReport report⟩
  | _ => throw "invalid entry"

def parseScope (j : Json) : Except String Scope := do
  match (← j.getArr?).toList with
  | [b,.str build,.str suite,.str tools,.str deps,n] =>
    return ⟨← Wire.setup b,build,suite,tools,deps,← n.getNat?⟩
  | _ => throw "invalid scope"

def parse (j : Json) : Except String History := do
  match (← j.getArr?).toList with
  | [b,rows,log,files,r,n,.bool stopped] =>
    let entries ← (← rows.getArr?).toList.mapM fun block => do
      (← block.getArr?).toList.mapM parseEntry
    let frames ← (← log.getArr?).toList.mapM Mount.chunk
    return ⟨← parseScope b,entries.flatten,frames.flatten,← Mount.objects files,
      ← parseReport r,← n.getNat?,stopped⟩
  | _ => throw "invalid history"

def parseRelease (j : Json) : Except String Release := do
  match (← j.getArr?).toList with
  | [h,a,b,.bool used,now] =>
    return ⟨← parse h,← Publication.parseCandidate a,← Publication.parseCandidate b,used,← now.getNat?⟩
  | _ => throw "invalid protected publication"

end AgentGuard.L1.Runtime.Chain
