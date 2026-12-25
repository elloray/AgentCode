import AgentGuard.L1.Runtime.Lineage

/-!
For any two cuts of a checked history, order the visible versions and
the accepted connection generations. A key and its old version identify
one change across the entire history, even across a move, deletion and
later recreation. The clock below relates real observations to this
history. Stuttering is allowed. The physical premises do not postulate
unique writes, version increments, prior reads or legal requests.
-/
namespace AgentGuard.L1.Runtime.Serial
open Mediation Mediation.Gateway Host Workspace Lineage

def version (b : Chain.Scope) (s : Chain.State) (k : Key) : Nat :=
  ((replay b.setup s.tape).map fun v => (v.gate.items.files k).version).getD 0

theorem monotone_step {b s e t} (ok : Chain.step b s e = some t) (k) :
    version b s k ≤ version b t k := by
  obtain ⟨u,v,_,start,done,_,_,_,_,_,_,changes⟩ := Chain.each_change ok
  simp only [version,start,done,Option.map_some,Option.getD_some]
  by_cases eq : v.gate.items.files k = u.gate.items.files k
  · rw [eq]; exact Nat.le_refl _
  · rw [(changes k eq).2.2.2]; exact Nat.le_succ _

theorem prefix_versions {b s t xs ys} (p : xs <+: ys)
    (start : Chain.run b xs = some s) (done : Chain.run b ys = some t) (k) :
    version b s k ≤ version b t k := by
  obtain ⟨zs,rfl⟩ := p
  have rest : zs.foldlM (Chain.step b) s = some t := by
    simpa only [Chain.run,List.foldlM_append,show xs.foldlM (Chain.step b) (Chain.initial b) = some s
      from start,bind,Option.bind_some] using done
  clear start done
  induction zs generalizing s with
  | nil =>
    obtain rfl : s = t := Option.some.inj rest
    exact Nat.le_refl _
  | cons e zs ih =>
    simp only [List.foldlM_cons,bind,Option.bind_eq_some_iff] at rest
    obtain ⟨u,go,path⟩ := rest
    exact Nat.le_trans (monotone_step go k) (ih path)

theorem port_step {b s e t} (ok : Chain.step b s e = some t)
    (bound : s.port ≤ s.tape.length) :
    t.port = e.port ∧ s.port ≤ t.port ∧ t.port < t.tape.length ∧
    (s.port < s.tape.length → e.port = s.tape.length → s.port < t.port) := by
  obtain ⟨a,ans,_,link,_,out⟩ := Chain.accepted ok
  obtain ⟨u,v,fs,_,_,tape,_,_,valid,_⟩ := Chain.each_change ok
  have bigger : s.tape.length < t.tape.length := by
    rw [tape,List.length_append]
    exact Nat.lt_add_of_pos_right (List.length_pos_iff.mpr (grants valid).2.1)
  have port : t.port = e.port := by rw [out]; rfl
  rcases link.1 with ⟨eq,_⟩ | ⟨eq,_⟩ <;> omega

theorem port_bound {b xs s} (ok : Chain.run b xs = some s) :
    s.port ≤ s.tape.length ∧ (xs ≠ [] → s.port < s.tape.length) := by
  induction xs using Host.reverseInduction generalizing s with
  | nil =>
    obtain rfl : Chain.initial b = s := Option.some.inj ok
    simp [Chain.initial]
  | append_singleton xs e ih =>
    obtain ⟨r,t,path,go,done⟩ := Chain.cut (ys := []) ok
    obtain rfl : t = s := Option.some.inj done
    have lt := (port_step go (ih path).1).2.2.1
    exact ⟨Nat.le_of_lt lt,fun _ => lt⟩

theorem prefix_ports {b s t xs ys} (p : xs <+: ys)
    (start : Chain.run b xs = some s) (done : Chain.run b ys = some t) :
    s.port ≤ t.port := by
  have bound := (port_bound start).1
  obtain ⟨zs,rfl⟩ := p
  have rest : zs.foldlM (Chain.step b) s = some t := by
    simpa only [Chain.run,List.foldlM_append,show xs.foldlM (Chain.step b) (Chain.initial b) = some s
      from start,bind,Option.bind_some] using done
  clear start done
  induction zs generalizing s with
  | nil =>
    obtain rfl : s = t := Option.some.inj rest
    exact Nat.le_refl _
  | cons e zs ih =>
    simp only [List.foldlM_cons,bind,Option.bind_eq_some_iff] at rest
    obtain ⟨u,go,path⟩ := rest
    obtain ⟨_,le,lt,_⟩ := port_step go bound
    exact Nat.le_trans le (ih (Nat.le_of_lt lt) path)

/-- Once an accepted message on a new channel follows a nonempty prefix,
no later accepted packet can reuse the previous channel. -/
theorem retired {b s xs e ys t} (prior : Chain.run b xs = some s)
    (nonempty : xs ≠ []) (fresh : e.port = s.tape.length)
    (done : Chain.run b (xs ++ e :: ys) = some t) : s.port < t.port := by
  obtain ⟨u,v,start,go,_⟩ := Chain.cut done
  obtain rfl := Option.some.inj (prior.symm.trans start)
  obtain ⟨bound,positive⟩ := port_bound prior
  have lt := (port_step go bound).2.2.2 (positive nonempty) fresh
  have next : Chain.run b (xs ++ [e]) = some v := by
    simp only [Chain.run,List.foldlM_append,show xs.foldlM (Chain.step b) (Chain.initial b) = some s
      from prior,List.foldlM_cons,bind,Option.bind_some,go,List.foldlM_nil,pure]
  exact Nat.lt_of_lt_of_le lt (prefix_ports ⟨ys,by simp⟩ next done)

structure ChangeAt (h : Chain.History) (xs : List Chain.Entry) (e : Chain.Entry)
    (old new : Object) : Prop where
  cut : ∃ ys, h.entries = xs ++ e :: ys
  before : observed h.scope xs old
  after : observed h.scope (xs ++ [e]) new
  key : new.key = old.key
  delta : new ≠ old

theorem endpoints {h xs e old new} (ok : Chain.check h = true)
    (change : ChangeAt h xs e old new) :
    ∃ s t, Chain.run h.scope xs = some s ∧ Chain.run h.scope (xs ++ [e]) = some t ∧
      version h.scope s old.key = old.version ∧ version h.scope t old.key = old.version + 1 := by
  obtain ⟨ys,cut⟩ := change.cut
  have inc := (explained ok cut change.before change.after change.key change.delta).2.1
  obtain ⟨s,start,was⟩ := change.before
  obtain ⟨t,done,now⟩ := change.after
  obtain ⟨u,v,pre,go,final⟩ := Chain.cut (ys := []) done
  obtain rfl := Option.some.inj (start.symm.trans pre)
  obtain rfl : v = t := Option.some.inj final
  obtain ⟨a,b,_,left,right,_,first,last,_⟩ := Chain.each_change go
  rw [first] at was
  rw [last] at now
  have before := congrArg Object.version (member was)
  have after := congrArg Object.version (member now)
  simp only [objectAt,change.key] at before after
  refine ⟨s,v,start,done,?_,?_⟩
  · simpa only [version,left,Option.map_some,Option.getD_some] using before.symm
  · simpa only [version,right,Option.map_some,Option.getD_some] using after.symm.trans inc

theorem later_version {h xs e old new zs f first last}
    (ok : Chain.check h = true) (a : ChangeAt h xs e old new)
    (b : ChangeAt h zs f first last) (same : first.key = old.key)
    (lt : xs.length < zs.length) : old.version < first.version := by
  obtain ⟨ys,p⟩ := a.cut
  obtain ⟨ws,q⟩ := b.cut
  have pre : xs ++ [e] <+: zs := by
    rcases List.append_eq_append_iff.mp (p.symm.trans q) with ⟨r,rfl,tail⟩ | ⟨r,rfl,_⟩
    · cases r with
      | nil => simp at lt
      | cons x r =>
        obtain ⟨rfl,_⟩ := List.cons.inj tail
        exact ⟨r,by simp⟩
    · simp only [List.length_append] at lt; omega
  obtain ⟨_,t,_,post,_,step⟩ := endpoints ok a
  obtain ⟨u,_,prior,_,base,_⟩ := endpoints ok b
  rw [same] at base
  have le := prefix_versions pre post prior old.key
  rw [step,base] at le
  exact le

theorem unique_change {h xs e old new zs f first last}
    (ok : Chain.check h = true) (a : ChangeAt h xs e old new)
    (b : ChangeAt h zs f first last) (same : first.key = old.key)
    (version_eq : first.version = old.version) : xs = zs ∧ e = f := by
  obtain ⟨ys,p⟩ := a.cut
  obtain ⟨ws,q⟩ := b.cut
  have n : xs.length = zs.length := by
    rcases Nat.lt_trichotomy xs.length zs.length with lt | eq | gt
    · exact (Nat.ne_of_lt (later_version ok a b same lt) version_eq.symm).elim
    · exact eq
    · exact (Nat.ne_of_lt (later_version ok b a same.symm gt) version_eq).elim
  have both := p.symm.trans q
  exact ⟨List.append_inj_left both n,(List.cons.inj (List.append_inj_right both n)).1⟩

/-- The external reference clock numbers visible packet boundaries.
It may stand still during denials, staging, idle periods and crashes.
The authenticated principal of an accepted port is a deployment fact. -/
structure Clock (α : Type) where
  position : Nat → Nat
  ordered : ∀ i j, i ≤ j → position i ≤ position j
  owner : Nat → α

def Routed {α : Type} (m : Topology.Dynamics α) (h : Chain.History) (c : Clock α)
    (n : Nat) (actor : α) (old new : Object) : Prop :=
  (∃ power, Topology.Holds m power n actor) ∨
    ∃ xs e, c.position n = xs.length ∧ c.position (n+1) = xs.length+1 ∧
      c.owner e.port = actor ∧ ChangeAt h xs e old new

theorem same_record {b s u left right} (files : s = snapshot b u)
    (a : left ∈ s) (d : right ∈ s) (same : right.key = left.key) : left = right := by
  rw [files] at a d
  have eq := member d
  rw [same] at eq
  exact (member a).trans eq.symm

theorem same_change {h xs e old new first last}
    (a : ChangeAt h xs e old new) (b : ChangeAt h xs e first last)
    (same : first.key = old.key) : old = first ∧ new = last := by
  obtain ⟨s,start,left⟩ := a.before
  obtain ⟨t,done,right⟩ := a.after
  obtain ⟨u,prior,left'⟩ := b.before
  obtain ⟨v,post,right'⟩ := b.after
  obtain rfl := Option.some.inj (start.symm.trans prior)
  obtain rfl := Option.some.inj (done.symm.trans post)
  obtain ⟨p,q,pre,go,final⟩ := Chain.cut (ys := []) done
  obtain rfl := Option.some.inj (start.symm.trans pre)
  obtain rfl : q = t := Option.some.inj final
  obtain ⟨_,_,_,_,_,_,before,after,_⟩ := Chain.each_change go
  exact ⟨same_record before left left' same,
    same_record after right right' (b.key.trans (same.trans a.key.symm))⟩

theorem time_once {α : Type} {c : Clock α} {i j pos}
    (first : c.position i = pos) (next : c.position (i+1) = pos+1)
    (other : c.position j = pos) (after : c.position (j+1) = pos+1) : i = j := by
  rcases Nat.lt_trichotomy i j with lt | eq | gt
  · have := c.ordered (i+1) j lt
    omega
  · exact eq
  · have := c.ordered (j+1) i gt
    omega

/-- Two claims about the same key and old version must refer to the
same visible change, at the same time and by the same principal.
No global uniqueness is assumed for the object versions or for ticks. -/
theorem one_use {α : Type} {m : Topology.Dynamics α} {plan expected seen}
    {h c i j a b old new first last}
    (inventory : Attestation.check expected seen plan = true)
    (coverage : Topology.Covers m plan) (ok : Chain.check h = true)
    (one : m.client i a) (two : m.client j b)
    (fromA : Routed m h c i a old new) (fromB : Routed m h c j b first last)
    (same : first.key = old.key) (ver : first.version = old.version) :
    i = j ∧ a = b ∧ old = first ∧ new = last := by
  have closed := (Chain.end_to_end inventory coverage ok).1
  rcases fromA with ⟨k,held⟩ | ⟨xs,e,start,next,owner,left⟩
  · exact (closed k i a one held).elim
  rcases fromB with ⟨k,held⟩ | ⟨ys,f,other,after,owns,right⟩
  · exact (closed k j b two held).elim
  obtain ⟨rfl,rfl⟩ := unique_change ok left right same ver
  exact ⟨time_once start next other after,owner.symm.trans owns,same_change left right same⟩

/-- The record at this exact client tick is tied to the authenticated
issuer and to an earlier raw read by that issuer. Each target has just
one write inside the packet and one responsible packet across history. -/
theorem authorized {α : Type} {m : Topology.Dynamics α} {plan expected seen}
    {h c n actor old new}
    (inventory : Attestation.check expected seen plan = true)
    (coverage : Topology.Covers m plan) (ok : Chain.check h = true)
    (client : m.client n actor) (route : Routed m h c n actor old new) :
    h.spent ≤ 100 ∧ Names.reserved old.key = false ∧ new.version = old.version + 1 ∧
    ∃ xs e s ans f, ChangeAt h xs e old new ∧
      c.position n = xs.length ∧ c.position (n+1) = xs.length+1 ∧ c.owner e.port = actor ∧
      (∀ zs g first last, ChangeAt h zs g first last → first.key = old.key →
        first.version = old.version → xs = zs ∧ e = g) ∧
      ReadBefore h xs e.port old ∧
      (∃ before q after a, xs = before ++ q :: after ∧ c.owner q.port = actor ∧
        Mount.packet q.raw = some a ∧ a.action = .read old.key ∧ observed h.scope before old) ∧
      Chain.run h.scope xs = some s ∧ Mount.compute (Chain.context h.scope s e) = some ans ∧
      (ans.frames.filterMap target).count old.key = 1 ∧ f ∈ ans.frames ∧
      f.port = e.port ∧ f.source = .guest (.edit old.key old.version new.text) ∧
      ∃ l r u, ans.frames = l ++ f :: r ∧ replay h.scope.setup (s.tape ++ l) = some u ∧
        Project.Intent.Permitted (history u.gate.monitor) (describe (f.base+1) f.input) := by
  obtain ⟨closed,budget,_⟩ := Chain.end_to_end inventory coverage ok
  rcases route with ⟨k,held⟩ | ⟨xs,e,start,next,owner,change⟩
  · exact (closed k n actor client held).elim
  obtain ⟨ys,cut⟩ := change.cut
  obtain ⟨safe,ver,read,s,ans,f,_,path,go,once,mem,port,edit,_,_,policy⟩ :=
    explained ok cut change.before change.after change.key change.delta
  refine ⟨budget,safe,ver,xs,e,s,ans,f,change,start,next,owner,?_,read,?_,path,go,once,mem,
    port,edit,policy⟩
  · intro zs g first last other same version_eq
    exact unique_change ok change other same version_eq
  · obtain ⟨pre,q,post,a,seq,eq,raw,op,seen,_⟩ := read
    exact ⟨pre,q,post,a,seq,by rw [eq,owner],raw,op,seen⟩

end AgentGuard.L1.Runtime.Serial
