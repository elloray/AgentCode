import AgentGuard.L1.Runtime.Client

/-!
A mounted workspace is a finite collection of permanent object identities.
A vacant slot still has a version, and is readable. Erasure never reuses
a version. A move consumes two read capabilities and the old source bytes.
The pointer to a reader-visible generation changes once for a whole batch.
-/
namespace AgentGuard.L1.Runtime.Workspace
open Mediation Mediation.Gateway Mediation.Gateway.Isolated Host

def vacant : String := "--AgentCode-L1-absent-slot:v1--"

def material (c : Cell) : Option String :=
  if c.data = vacant then none else some c.data

inductive Change where
  | create (key : String) (version : Nat) (text : String)
  | edit (key : String) (version : Nat) (text : String)
  | delete (key : String) (version : Nat)
  | rename (key : String) (version : Nat) (dest : String) (targetVersion : Nat)
  deriving DecidableEq, Repr

def expand (v : Volume) : Change → Option (List Action)
  | .create k n x =>
    if (v k).data = vacant ∧ x ≠ vacant then some [.edit k n x] else none
  | .edit k n x =>
    if (v k).data ≠ vacant ∧ x ≠ vacant then some [.edit k n x] else none
  | .delete k n =>
    if (v k).data ≠ vacant then some [.edit k n vacant] else none
  | .rename k n z m =>
    if k.toLower ≠ z.toLower ∧ (v k).data ≠ vacant ∧ (v z).data = vacant then
      some [.edit k n vacant, .edit z m (v k).data]
    else none

theorem rename_exact {v k n z m xs} (ok : expand v (.rename k n z m) = some xs) :
    k.toLower ≠ z.toLower ∧ material (v k) = some (v k).data ∧ material (v z) = none ∧
    xs = [.edit k n vacant, .edit z m (v k).data] := by
  simp only [expand,Option.ite_none_right_eq_some,Option.some.injEq] at ok
  obtain ⟨⟨diff,present,absent⟩,rfl⟩ := ok
  simp [material,present,absent,diff]

theorem create_fresh {v k n x xs} (ok : expand v (.create k n x) = some xs) :
    material (v k) = none ∧ x ≠ vacant ∧ xs = [.edit k n x] := by
  simp only [expand,Option.ite_none_right_eq_some,Option.some.injEq] at ok
  obtain ⟨⟨absent,good⟩,rfl⟩ := ok
  simp [material,absent,good]

theorem delete_present {v k n xs} (ok : expand v (.delete k n) = some xs) :
    material (v k) = some (v k).data ∧ xs = [.edit k n vacant] := by
  simp only [expand,Option.ite_none_right_eq_some,Option.some.injEq] at ok
  obtain ⟨present,rfl⟩ := ok
  simp [material,present]

def mark (e : String) (port : Nat) : Nat → List Action → List Frame
  | _, [] => []
  | i, a :: as => ⟨e,i,port,.guest a⟩ :: mark e port (i+1) as

def target (f : Frame) : Option String :=
  match f.source with
  | .guest (.edit k ..) => some k
  | _ => none

def portLimited (p : Nat) (f : Frame) : Bool :=
  f.port == p && match f.source with
  | .guest a => Client.localAction a
  | _ => false

def checkedWrites (s : Live) (p : Nat) (f : Frame) : Bool :=
  match f.source with
  | .guest (.edit k n _) => decide (
      s.gate.items.seen (p+1) k = some (s.gate.items.files k) ∧
      (s.gate.items.files k).version = n ∧ Names.reserved k = false)
  | _ => true

/-- Nonempty related operations, restricted to one port. Every edit must
already have its read witness at entry, even an edit late in a batch. -/
def validate (b : Setup) (s : Live) (p : Nat) (fs : List Frame) : Option Live :=
  if fs ≠ [] ∧ fs.length ≤ 64 ∧ (fs.filterMap target).Nodup ∧
     ((fs.filterMap target).map String.toLower).Nodup ∧
     fs.all (portLimited p) = true ∧ fs.all (checkedWrites s p) = true then
    fs.foldlM (grant b) s
  else none

theorem grants {b s p fs t} (ok : validate b s p fs = some t) :
    fs.foldlM (grant b) s = some t ∧ fs ≠ [] ∧ fs.length ≤ 64 ∧
    (fs.filterMap target).Nodup ∧ ((fs.filterMap target).map String.toLower).Nodup ∧
    ∀ f ∈ fs, portLimited p f = true ∧ checkedWrites s p f = true := by
  unfold validate at ok
  split at ok
  · rename_i h
    obtain ⟨ne,size,once,alias,port,seen⟩ := h
    exact ⟨ok,ne,size,once,alias,fun f m => ⟨List.all_eq_true.mp port f m,List.all_eq_true.mp seen f m⟩⟩
  · contradiction

theorem extends_history {b s p fs t xs} (start : replay b xs = some s)
    (ok : validate b s p fs = some t) :
    replay b (xs ++ fs) = some t := by
  unfold replay at *
  rw [List.foldlM_append,start]
  exact (grants ok).1

theorem every_cut {b s p fs t xs} (start : replay b xs = some s)
    (ok : validate b s p fs = some t) {ys zs} (cut : fs = ys ++ zs) :
    ∃ u, replay b (xs ++ ys) = some u ∧ zs.foldlM (grant b) u = some t ∧
      count u.gate.items ≤ 100 ∧ ((xs ++ ys).map Frame.base).Nodup ∧
      (∀ k, Project.Intent.protectedPath (some (.str k)) → u.gate.items.files k = b.volume k) := by
  have full := extends_history start ok
  rw [cut,← List.append_assoc] at full
  unfold replay at full
  rw [List.foldlM_append] at full
  cases h : List.foldlM (grant b) (origin b) (xs ++ ys) with
  | none => rw [h] at full; contradiction
  | some u =>
    rw [h] at full
    have path : replay b (xs ++ ys) = some u := h
    have safe := replay_exact path
    refine ⟨u,path,full,budget safe.1,?_,constant safe.1⟩
    rw [safe.2.2.1]
    exact List.nodup_range

theorem each_effect {b s p fs t xs} (start : replay b xs = some s)
    (ok : validate b s p fs = some t) {ys zs f} (atFrame : fs = ys ++ f :: zs) :
    ∃ u w, replay b (xs ++ ys) = some u ∧ grant b u f = some w ∧
      f.port = p ∧ Client.Limited f ∧
      Project.Intent.Permitted (history u.gate.monitor) (describe (f.base+1) f.input) ∧
      snapshot b w = backend (snapshot b u) f.source ∧
      count w.gate.items ≤ 100 := by
  obtain ⟨u,path,tail,_⟩ := every_cut start ok atFrame
  have belongs : f ∈ fs := by simp [atFrame]
  have scope := ((grants ok).2.2.2.2.2 f belongs).1
  obtain ⟨port,localOK⟩ := Bool.and_eq_true_iff.mp scope
  have only : Client.Limited f := by
    cases eq : f.source with
    | approval => simp [eq] at localOK
    | guest a => exact ⟨a,eq,by simpa [eq] using localOK⟩
  rw [List.foldlM_cons] at tail
  cases g : grant b u f with
  | none => rw [g] at tail; contradiction
  | some w =>
    have possible := (replay_exact path).1
    have c := (granted g).2.1
    exact ⟨u,w,path,g,eq_of_beq port,only,permitted possible c,finite_refines g,budget (.next possible c)⟩

theorem visible_edit {b s f t k n x}
    (go : grant b s f = some t) (write : f.source = .guest (.edit k n x)) :
    t.gate.items.files = updateVolume s.gate.items.files k x ∧
    (t.gate.items.files k).version = n + 1 ∧
    t.gate.items.seen (f.port+1) k = none ∧
    (∀ z, z ≠ k → t.gate.items.files z = s.gate.items.files z) := by
  obtain ⟨allowed,_,step⟩ := committed (granted go).2.1
  simp only [Frame.input,write,Action.input,inputOK,decide_eq_true_eq] at allowed
  rw [step]
  simp [Frame.input,write,Action.input,applyIO,updateVolume,put,allowed.2]
  intros
  contradiction

theorem rename_result {b s f g u t k n z m}
    (first : grant b s f = some u) (last : grant b u g = some t)
    (write : f.source = .guest (.edit k n vacant))
    (move : g.source = .guest (.edit z m (s.gate.items.files k).data))
    (diff : k ≠ z) (present : (s.gate.items.files k).data ≠ vacant) :
    material (t.gate.items.files k) = none ∧
    material (t.gate.items.files z) = material (s.gate.items.files k) ∧
    (t.gate.items.files k).version = n+1 ∧ (t.gate.items.files z).version = m+1 ∧
    ∀ a, a ≠ k → a ≠ z → t.gate.items.files a = s.gate.items.files a := by
  obtain ⟨a,nv,_,other⟩ := visible_edit first write
  obtain ⟨d,mv,_,remain⟩ := visible_edit last move
  refine ⟨?_,?_,(congrArg Cell.version (remain k diff)).trans nv,mv,
    fun j hk hz => (remain j hz).trans (other j hk)⟩
  · rw [remain k diff,a]
    simp [material,updateVolume,put]
  · rw [d]
    simp [material,updateVolume,put,present]

theorem unchanged {b s fs t k} (go : List.foldlM (grant b) s fs = some t)
    (absent : k ∉ fs.filterMap target) :
    t.gate.items.files k = s.gate.items.files k := by
  induction fs generalizing s with
  | nil => obtain rfl := Option.some.inj go; rfl
  | cons f fs ih =>
    rw [List.foldlM_cons] at go
    cases g : grant b s f with
    | none => rw [g] at go; contradiction
    | some u =>
      rw [g] at go
      have skipped : k ∉ fs.filterMap target := fun h =>
        absent (List.mem_filterMap.mpr (by
          obtain ⟨z,m,eq⟩ := List.mem_filterMap.mp h
          exact ⟨z,List.mem_cons_of_mem _ m,eq⟩))
      rw [ih go skipped,(committed (granted g).2.1).2.2]
      cases tag : f.source with
      | approval => simp [Frame.input,tag,applyIO]
      | guest a =>
        cases a with
        | edit q v data =>
          have different : k ≠ q := by
            rintro rfl
            exact absent (List.mem_filterMap.mpr ⟨f,by simp,by simp [target,tag]⟩)
          simp [Frame.input,tag,Action.input,applyIO,updateVolume,put,different]
        | _ => simp [Frame.input,tag,Action.input,applyIO]

/-- Begin from an observed change (including a version-only change).
It has exactly one destination in this batch and a real read of the
old bytes by the same port before any batch effect became visible. -/
theorem batch_change_explained {b s p fs t xs k} (start : replay b xs = some s)
    (ok : validate b s p fs = some t) (diff : t.gate.items.files k ≠ s.gate.items.files k) :
    (fs.filterMap target).count k = 1 ∧ Names.reserved k = false ∧
    ⟨p+1,k,s.gate.items.files k⟩ ∈ s.gate.items.disclosed ∧
    ∃ f ∈ fs, ∃ x, f.source = .guest (.edit k (s.gate.items.files k).version x) := by
  obtain ⟨fold,_,_,unique,_,all⟩ := grants ok
  have member : k ∈ fs.filterMap target := by
    by_cases h : k ∈ fs.filterMap target
    · exact h
    · exact (diff (unchanged fold h)).elim
  obtain ⟨f,m,eq⟩ := List.mem_filterMap.mp member
  have freshRead := (all f m).2
  unfold target at eq
  split at eq
  · rename_i q v text tag
    obtain rfl := Option.some.inj eq
    simp only [checkedWrites,tag,decide_eq_true_eq] at freshRead
    obtain ⟨seen,version,reserved⟩ := freshRead
    refine ⟨unique.count_of_mem member,reserved,
      (seen_before (replay_exact start).1 _ _ _ seen).2,f,m,text,?_⟩
    rw [version,tag]
  · contradiction

theorem final_bytes {b s p fs t xs f k n x} (start : replay b xs = some s)
    (ok : validate b s p fs = some t) (inside : f ∈ fs)
    (write : f.source = .guest (.edit k n x)) :
    (s.gate.items.files k).version = n ∧ t.gate.items.files k = ⟨n+1,x⟩ := by
  obtain ⟨ys,zs,atFrame⟩ := List.mem_iff_append.mp inside
  obtain ⟨_,_,_,unique,_,all⟩ := grants ok
  have check := (all f inside).2
  simp only [checkedWrites,write,decide_eq_true_eq] at check
  have version := check.2.1
  have once : k ∉ zs.filterMap target := by
    have same : target f = some k := by simp [target,write]
    rw [atFrame,List.filterMap_append,List.filterMap_cons,same] at unique
    exact (List.nodup_cons.mp (List.nodup_append.mp unique).2.1).1
  obtain ⟨u,_,tail,_⟩ := every_cut start ok atFrame
  rw [List.foldlM_cons] at tail
  cases g : grant b u f with
  | none => rw [g] at tail; contradiction
  | some w =>
    rw [g] at tail
    obtain ⟨data,v,_,_⟩ := visible_edit g write
    rw [unchanged (s := w) tail once]
    rw [data] at v ⊢
    simp [updateVolume,put] at v ⊢
    exact ⟨version,v⟩

theorem single_visibility {b s p fs t xs k} (start : replay b xs = some s)
    (ok : validate b s p fs = some t) (diff : t.gate.items.files k ≠ s.gate.items.files k) :
    (t.gate.items.files k).version = (s.gate.items.files k).version + 1 ∧
    ∃ f ∈ fs, f.source = .guest (.edit k (s.gate.items.files k).version (t.gate.items.files k).data) := by
  obtain ⟨_,_,_,f,mem,x,write⟩ := batch_change_explained start ok diff
  rw [(final_bytes start ok mem write).2]
  exact ⟨rfl,f,mem,write⟩

/-- An operation cannot be replayed against the new generation.
The external supervisor also binds the prior authenticated head. -/
theorem batch_no_replay {b s p fs t xs} (start : replay b xs = some s)
    (ok : validate b s p fs = some t) :
    (t.serial > s.serial) ∧ (∀ q, validate b t q fs = none) := by
  have endPath := extends_history start ok
  have advances : t.serial > s.serial := by
    rw [(replay_exact start).2.1,(replay_exact endPath).2.1,List.length_append]
    have pos := List.length_pos_iff.mpr (grants ok).2.1
    omega
  refine ⟨advances,fun q => ?_⟩
  cases eq : validate b t q fs with
  | none => rfl
  | some u =>
    have twice := extends_history endPath eq
    have unique : ((xs ++ fs ++ fs).map Frame.base).Nodup := by
      rw [(replay_exact twice).2.2.1]
      exact List.nodup_range
    rw [List.map_append,List.map_append] at unique
    cases fs with
    | nil => exact ((grants ok).2.1 rfl).elim
    | cons f tail =>
      exact ((List.nodup_append.mp unique).2.2 f.base (by simp) f.base (by simp) rfl).elim

end AgentGuard.L1.Runtime.Workspace
