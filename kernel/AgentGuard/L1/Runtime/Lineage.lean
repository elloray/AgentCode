import AgentGuard.L1.Runtime.Delivery

/-!
Derive read-before-write from original client packets and output bytes.
A mark in the monitor's disclosure list is an intermediate lemma, not an
assumption that a client really requested the disclosed slot. No claim is
made that an untrusted process understood the bytes sent to it.
-/
namespace AgentGuard.L1.Runtime.Lineage
open Mediation Mediation.Gateway Host Workspace

theorem no_read_in_change {v op ops} (h : expand v op = some ops) (k) :
    Action.read k ∉ ops := by
  cases op <;> simp only [expand] at h <;> split at h <;> simp_all <;> simp [← h]

theorem no_read_in_batch {v} {ops : List (List Action)} {xs : List Change}
    (h : xs.mapM (expand v) = some ops) (k) : Action.read k ∉ ops.flatten := by
  induction xs generalizing ops with
  | nil => simp_all
  | cons x xs ih =>
    simp only [List.mapM_cons,bind,Option.bind_eq_some_iff,pure,Option.some.injEq] at h
    obtain ⟨ys,one,rest,later,rfl⟩ := h
    simpa [no_read_in_change one k] using ih later

theorem marked {ep p xs n f} (mem : f ∈ mark ep p n xs) :
    f.port = p ∧ ∃ a ∈ xs, f.source = .guest a := by
  induction xs generalizing n with
  | nil => contradiction
  | cons a xs ih =>
    rw [mark] at mem
    rcases List.mem_cons.mp mem with rfl | m
    · exact ⟨rfl,a,List.mem_cons_self,rfl⟩
    · obtain ⟨port,b,inside,src⟩ := ih m
      exact ⟨port,b,List.mem_cons_of_mem _ inside,src⟩

theorem read_packet {x ans a k f} (ok : Mount.compute x = some ans)
    (raw : Mount.packet x.raw = some a)
    (mem : f ∈ ans.frames) (src : f.source = .guest (.read k)) :
    a.action = .read k ∧ ans.frames = [f] ∧ f.port = x.port := by
  obtain ⟨p,s,ops,t,parsed,_,_,actions,_,frames,_⟩ := Mount.computed ok
  obtain rfl := Option.some.inj (raw.symm.trans parsed)
  rw [frames] at mem
  obtain ⟨port,b,inside,same⟩ := marked mem
  obtain rfl := Source.guest.inj (same.symm.trans src)
  cases eq : a.action <;> simp [eq,Mount.actions] at actions
  · subst ops
    simp at inside
    subst k
    simp only [mark,List.mem_singleton] at mem
    exact ⟨rfl,by rw [frames]; simp [mark,mem],port⟩
  · obtain ⟨parts,go,rfl⟩ := actions
    exact (no_read_in_batch go _ inside).elim
  · simp [← actions] at inside
  · simp [← actions] at inside

theorem new_disclosure {b s t f p k cell} (go : grant b s f = some t)
    (mem : (⟨p+1,k,cell⟩ : Exposure) ∈ t.gate.items.disclosed)
    (fresh : (⟨p+1,k,cell⟩ : Exposure) ∉ s.gate.items.disclosed) :
    f.port = p ∧ f.source = .guest (.read k) ∧ s.gate.items.files k = cell := by
  rw [(committed (granted go).2.1).2.2] at mem
  cases src : f.source with
  | approval => simp [Frame.input,src,applyIO,fresh] at mem
  | guest a =>
    cases a <;> simp [Frame.input,src,Action.input,applyIO,fresh] at mem
    obtain ⟨rfl,rfl,rfl⟩ := mem
    simp

theorem disclosure_step {b s t p k cell} {fs : List Frame}
    (go : fs.foldlM (grant b) s = some t)
    (mem : (⟨p+1,k,cell⟩ : Exposure) ∈ t.gate.items.disclosed)
    (fresh : (⟨p+1,k,cell⟩ : Exposure) ∉ s.gate.items.disclosed) :
    ∃ f ∈ fs, f.port = p ∧ f.source = .guest (.read k) := by
  induction fs generalizing s with
  | nil =>
    obtain rfl := Option.some.inj go
    contradiction
  | cons f fs ih =>
    simp only [List.foldlM_cons,bind,Option.bind_eq_some_iff] at go
    obtain ⟨u,first,tail⟩ := go
    by_cases prior : (⟨p+1,k,cell⟩ : Exposure) ∈ u.gate.items.disclosed
    · obtain ⟨port,read,_⟩ := new_disclosure first prior fresh
      exact ⟨f,List.mem_cons_self,port,read⟩
    · obtain ⟨g,inside,h⟩ := ih tail prior
      exact ⟨g,List.mem_cons_of_mem _ inside,h⟩

/-- Every exposure has an earlier *original* read on this very port.
In particular, expanding a sequence of changes can never manufacture it. -/
theorem read_origin {b es t v p k cell}
    (path : Chain.run b es = some t) (rolled : replay b.setup t.tape = some v)
    (exposed : (⟨p+1,k,cell⟩ : Exposure) ∈ v.gate.items.disclosed) :
    ∃ xs e ys s a u, es = xs ++ e :: ys ∧ Chain.run b xs = some s ∧
      Mount.packet e.raw = some a ∧ a.action = .read k ∧ e.port = p ∧
      replay b.setup s.tape = some u ∧ u.gate.items.files k = cell := by
  induction es using Host.reverseInduction generalizing t v with
  | nil =>
    obtain rfl : Chain.initial b = t := Option.some.inj path
    obtain rfl : origin b.setup = v := Option.some.inj rolled
    contradiction
  | append_singleton es e ih =>
    obtain ⟨s,w,prior,go,done⟩ := Chain.cut (ys := []) path
    obtain rfl : w = t := Option.some.inj done
    obtain ⟨a,ans,raw,_,computed,out⟩ := Chain.accepted go
    obtain ⟨u,last,before,_,after,_,valid,_⟩ := Mount.client_authority computed
    have same : w.tape = s.tape ++ ans.frames := by rw [out]; rfl
    change replay b.setup (s.tape ++ ans.frames) = some last at after
    rw [same,after] at rolled
    obtain rfl := Option.some.inj rolled
    by_cases old : (⟨p+1,k,cell⟩ : Exposure) ∈ u.gate.items.disclosed
    · obtain ⟨xs,g,ys,pre,q,first,seq,h⟩ := ih prior before old
      exact ⟨xs,g,ys ++ [e],pre,q,first,by simp [seq],h⟩
    · have fold := (grants valid).1
      obtain ⟨f,mem,port,read⟩ := disclosure_step fold exposed old
      obtain ⟨op,one,id⟩ := read_packet computed raw mem read
      rw [one] at fold
      have grant' : grant b.setup u f = some last := by simpa [Chain.context] using fold
      exact ⟨es,e,[],s,a,u,rfl,prior,raw,op,id.symm.trans port,before,
        (new_disclosure grant' exposed old).2.2⟩

theorem public_read {h rs xs e ys s u a k} (outputs : Delivery.responses h rs = true)
    (atRead : h.entries = xs ++ e :: ys)
    (prior : Chain.run h.scope xs = some s) (path : replay h.scope.setup s.tape = some u)
    (parsed : Mount.packet e.raw = some a) (read : a.action = .read k) :
    ∃ p raw q r, rs = p ++ raw :: q ∧ p.length = xs.length ∧ Delivery.parse raw = some r ∧
      r.id = a.id ∧ r.ok = true ∧ r.result = .file k (u.gate.items.files k).version
        (material (u.gate.items.files k)) := by
  obtain ⟨s',_,p,raw,q,r,_,start,_,seq,n,seen,grant',_,matches'⟩ := Delivery.every_reply outputs atRead
  obtain rfl := Option.some.inj (prior.symm.trans start)
  obtain ⟨live,_,init,exact',_⟩ := Mount.client_authority grant'
  obtain rfl := Option.some.inj (path.symm.trans init)
  unfold Delivery.matchesPacket at matches'
  change Mount.packet (Chain.context h.scope s e).raw = some a at parsed
  rw [parsed] at matches'
  obtain ⟨fields,view⟩ := Bool.and_eq_true_iff.mp matches'
  obtain ⟨id,yes,_⟩ := of_decide_eq_true fields
  refine ⟨p,raw,q,r,seq,n,seen,id,yes,?_⟩
  cases result : r.result <;> simp only [result,read,Delivery.reflects] at view <;> try contradiction
  rename_i key ver text
  obtain ⟨rfl,present,mem⟩ := of_decide_eq_true view
  rw [exact'] at mem
  obtain ⟨j,_,cell⟩ := List.mem_map.mp mem
  obtain rfl : j = k := congrArg Object.key cell
  have v := congrArg Object.version cell
  have bytes := congrArg Object.text cell
  simp only [objectAt] at v bytes
  rw [v]
  cases text <;> simp [material,bytes] at present ⊢
  assumption

def observed (b : Chain.Scope) (es : List Chain.Entry) (o : Object) : Prop :=
  ∃ s, Chain.run b es = some s ∧ o ∈ s.objects

theorem member {b u o} (mem : o ∈ snapshot b u) :
    o = objectAt u.gate.items.files o.key := by
  obtain ⟨_,_,rfl⟩ := List.mem_map.mp mem
  rfl

def bytes (o : Object) := if o.text = vacant then none else some o.text

/-- The witness both identifies the earlier client request unconditionally
and locates its exact public response whenever a reply trace is available. -/
def ReadBefore (h : Chain.History) (xs : List Chain.Entry) (port : Nat) (o : Object) : Prop :=
  ∃ before e after a, xs = before ++ e :: after ∧ e.port = port ∧
    Mount.packet e.raw = some a ∧ a.action = .read o.key ∧
    observed h.scope before o ∧
    ∀ rs, Delivery.responses h rs = true → ∃ p raw q r,
      rs = p ++ raw :: q ∧ p.length = before.length ∧ Delivery.parse raw = some r ∧
      r.id = a.id ∧ r.ok = true ∧ r.result = .file o.key o.version (bytes o)

theorem earlier_read {h : Chain.History} {xs e ys s u o}
    (cut : h.entries = xs ++ e :: ys)
    (prior : Chain.run h.scope xs = some s) (path : replay h.scope.setup s.tape = some u)
    (cell : o = objectAt u.gate.items.files o.key)
    (exposed : (⟨e.port+1,o.key,u.gate.items.files o.key⟩ : Exposure) ∈ u.gate.items.disclosed) :
    ReadBefore h xs e.port o := by
  obtain ⟨pre,g,post,w,a,v,seq,start,raw,act,port,rolled,found⟩ :=
    read_origin prior path exposed
  have full : h.entries = pre ++ g :: (post ++ e :: ys) := by simp [cut,seq]
  obtain ⟨z,_,prev,go,_⟩ := Chain.cut (b := h.scope) (xs := pre) (e := g) (ys := post)
    (by rw [← seq]; exact prior)
  obtain rfl := Option.some.inj (start.symm.trans prev)
  obtain ⟨v',_,_,seen,_,_,actual,_,valid,_⟩ := Chain.each_change go
  obtain rfl := Option.some.inj (rolled.symm.trans seen)
  have old : objectAt v.gate.items.files o.key = o := by
    exact Eq.trans (by simp [objectAt,found] : objectAt v.gate.items.files o.key =
      objectAt u.gate.items.files o.key) cell.symm
  have inside : o.key ∈ h.scope.setup.keys := by
    obtain ⟨p,ans,packet,_,comp,out⟩ := Chain.accepted go
    obtain rfl := Option.some.inj (raw.symm.trans packet)
    obtain ⟨p',_,ops,_,parsed,_,_,request,_,frames,accepted',_⟩ := Mount.computed comp
    obtain rfl := Option.some.inj (raw.symm.trans parsed)
    simp [act,Mount.actions] at request
    rw [frames,← request] at accepted'
    have one := (grants accepted').1
    simp only [mark,List.foldlM_cons,List.foldlM_nil,bind,Option.bind_eq_some_iff] at one
    obtain ⟨_,issue,_⟩ := one
    have scope := (granted issue).1.2.2.2
    simpa [inScope,Chain.context] using scope
  refine ⟨pre,g,post,a,seq,port,raw,act,⟨w,start,?_⟩,?_⟩
  · rw [actual]
    exact List.mem_map.mpr ⟨o.key,inside,old⟩
  · intro rs outputs
    obtain ⟨p,r,q,reply,split,n,parsed,id,yes,payload⟩ :=
      public_read outputs full start rolled raw act
    have version := congrArg Object.version old
    have text := congrArg Object.text old
    simp only [objectAt] at version text
    refine ⟨p,r,q,reply,split,n,parsed,id,yes,?_⟩
    simp only [payload,version,bytes,material,text]

/-- Start with consecutive *observed objects*, rather than a chosen
dispatch. Find the exact write and the preceding read in the raw client
history, for vacant, created, moved, removed and unchanged-byte writes. -/
theorem explained {h : Chain.History} {xs e ys old new}
    (ok : Chain.check h = true) (cut : h.entries = xs ++ e :: ys)
    (before : observed h.scope xs old) (after : observed h.scope (xs ++ [e]) new)
    (key : new.key = old.key) (delta : new ≠ old) :
    Names.reserved old.key = false ∧ new.version = old.version + 1 ∧
    ReadBefore h xs e.port old ∧
    ∃ s ans f v, Chain.run h.scope xs = some s ∧
      Mount.compute (Chain.context h.scope s e) = some ans ∧
      (ans.frames.filterMap target).count old.key = 1 ∧ f ∈ ans.frames ∧
      f.port = e.port ∧ f.source = .guest (.edit old.key old.version new.text) ∧
      replay h.scope.setup (s.tape ++ ans.frames) = some v ∧
      (∀ j, validate h.scope.setup v j ans.frames = none) ∧
      ∃ l r u, ans.frames = l ++ f :: r ∧ replay h.scope.setup (s.tape ++ l) = some u ∧
        Project.Intent.Permitted (history u.gate.monitor) (describe (f.base+1) f.input) := by
  obtain ⟨_,_,path,_⟩ := Chain.checked ok
  rw [cut] at path
  obtain ⟨s,t,prior,go,_⟩ := Chain.cut path
  obtain ⟨s',pre,was⟩ := before
  obtain rfl := Option.some.inj (prior.symm.trans pre)
  obtain ⟨t',post,now⟩ := after
  obtain ⟨_,_,a,b,done⟩ := Chain.cut (ys := []) post
  obtain rfl := Option.some.inj (prior.symm.trans a)
  obtain rfl := Option.some.inj (go.symm.trans b)
  obtain rfl : t = t' := Option.some.inj done
  obtain ⟨_,ans,_,_,comp,out⟩ := Chain.accepted go
  obtain ⟨u,v,path,from',rolled,to',valid,_,_,ports,_⟩ := Mount.client_authority comp
  change s.objects = snapshot h.scope.setup u at from'
  rw [from'] at was
  have final : t.objects = snapshot h.scope.setup v := by rw [out]; exact to'
  rw [final] at now
  have oldEq := member was
  have newEq := member now
  rw [key] at newEq
  have changed : v.gate.items.files old.key ≠ u.gate.items.files old.key := by
    intro same
    have eq : objectAt v.gate.items.files old.key = objectAt u.gate.items.files old.key :=
      by simp [objectAt,same]
    exact delta (newEq.trans (eq.trans oldEq.symm))
  obtain ⟨once,safe,exposure,_⟩ := batch_change_explained path valid changed
  obtain ⟨inc,f,inside,put⟩ := single_visibility path valid changed
  have ver := congrArg Object.version oldEq
  have ver' := congrArg Object.version newEq
  have text := congrArg Object.text newEq
  simp only [objectAt] at ver ver' text
  refine ⟨safe,by rw [ver',ver,inc],earlier_read cut prior path oldEq exposure,
    s,ans,f,v,prior,comp,once,inside,(ports f inside).1,by rw [ver,text]; exact put,
    rolled,(batch_no_replay path valid).2,?_⟩
  obtain ⟨l,r,split⟩ := List.mem_iff_append.mp inside
  obtain ⟨live,_,prior',_,_,_,allowed,_⟩ := each_effect path valid split
  exact ⟨l,r,live,split,prior',allowed⟩

/-- Explicit platform premise for one client-caused file change. The
platform must account for *every* such effect, even if later undone. A
raw path needs a power (including through a deputy); a broker path only
states which two consecutive snapshots were seen. Neither alternative
assumes a read, write grant, freshness or policy compliance. -/
def Accounts {α : Type} (m : Topology.Dynamics α) (h : Chain.History)
    (n : Nat) (actor : α) (old new : Object) : Prop :=
  (∃ power, Topology.Holds m power n actor) ∨
  ∃ xs e ys, h.entries = xs ++ e :: ys ∧
    observed h.scope xs old ∧ observed h.scope (xs ++ [e]) new

theorem no_bypass {α : Type} {m : Topology.Dynamics α} {plan expected seen}
    {h n actor old new}
    (inventory : Attestation.check expected seen plan = true)
    (coverage : Topology.Covers m plan) (ok : Chain.check h = true)
    (client : m.client n actor) (routes : Accounts m h n actor old new)
    (key : new.key = old.key) (delta : new ≠ old) :
    (∀ k, ¬Topology.Holds m k n actor) ∧ h.spent ≤ 100 ∧
    Names.reserved old.key = false ∧ new.version = old.version + 1 ∧
    ∃ xs e ys s ans f, h.entries = xs ++ e :: ys ∧ ReadBefore h xs e.port old ∧
      Chain.run h.scope xs = some s ∧ Mount.compute (Chain.context h.scope s e) = some ans ∧
      (ans.frames.filterMap target).count old.key = 1 ∧ f ∈ ans.frames ∧
      f.port = e.port ∧ f.source = .guest (.edit old.key old.version new.text) ∧
      ∃ l r u, ans.frames = l ++ f :: r ∧ replay h.scope.setup (s.tape ++ l) = some u ∧
        Project.Intent.Permitted (history u.gate.monitor) (describe (f.base+1) f.input) := by
  obtain ⟨closed,budget,_⟩ := Chain.end_to_end inventory coverage ok
  have none : ∀ k, ¬Topology.Holds m k n actor := fun k => closed k n actor client
  rcases routes with ⟨k,held⟩ | ⟨xs,e,ys,cut,before,after⟩
  · exact (none k held).elim
  obtain ⟨safe,ver,read,s,ans,f,_,path,go,once,mem,port,edit,_,_,policy⟩ :=
    explained ok cut before after key delta
  exact ⟨none,budget,safe,ver,xs,e,ys,s,ans,f,cut,read,path,go,once,mem,port,edit,policy⟩

end AgentGuard.L1.Runtime.Lineage
