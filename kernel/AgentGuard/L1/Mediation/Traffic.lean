import AgentGuard.L1.Mediation.Gateway

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor
namespace Gateway
open Project.Intent

/-- The witness is a disclosure of the concrete cell to a particular
client. Neither a claimed read nor an unverified flag is an exposure. -/
theorem exposed {b s} (r : Possible b s) :
    ∀ x ∈ s.items.disclosed, sensitive (some (.str x.object)) →
      ∃ e ∈ history s.monitor, secretRead e := by
  induction r with
  | start => simp [start,empty]
  | @next s t a ts path ok ih =>
    obtain ⟨_,go,effect⟩ := committed ok
    have hist := (transition (reachable path) go).2.1
    intro x inside sensitiveX
    rw [effect] at inside
    rw [hist]
    have old (mem : x ∈ s.items.disclosed) :
        ∃ e ∈ extend (history s.monitor) ts a, secretRead e := by
      obtain ⟨e,member,secret⟩ := ih _ mem sensitiveX
      cases a <;> exact ⟨_,by simp [extend,member],secret⟩
    cases a with
    | client p c =>
      cases c with
      | read k =>
        rcases List.mem_cons.mp inside with eq|prior
        · subst x
          exact ⟨_,List.mem_cons_self,⟨rfl,rfl,sensitiveX⟩⟩
        · exact old prior
      | _ => exact old inside
    | _ => exact old inside

theorem frozen {b s t a ts} (r : Possible b s) (ok : commit s a ts = some t)
    (leak : ∃ x ∈ s.items.disclosed, sensitive (some (.str x.object))) :
    t.items.packets = s.items.packets ∧ t.items.pushes = s.items.pushes := by
  obtain ⟨x,yes,secret⟩ := leak
  have blocked := exposed r x yes secret
  have clean := (permitted r ok).2.2.2.2.2.2.1
  rw [(committed ok).2.2]
  cases a with
  | client p c =>
    cases c with
    | send => exact False.elim (clean (by simp only [describe,outbound,network]; decide +kernel) blocked)
    | push => exact False.elim (clean (by simp only [describe,outbound,network]; decide +kernel) blocked)
    | _ => exact ⟨rfl,rfl⟩
  | _ => exact ⟨rfl,rfl⟩

/-- A new message, not a purported request, identifies the receiver. -/
theorem web {b s t a ts} (r : Possible b s) (ok : commit s a ts = some t)
    (delta : t.items.packets ≠ s.items.packets) :
    ∃ p host body, a = .client p (.send host body) ∧
      t.items.packets = ⟨host,body⟩ :: s.items.packets ∧
      (host = "api.github.com" ∨ host = "docs.rs") ∧
      ¬∃ x ∈ s.items.disclosed, sensitive (some (.str x.object)) := by
  have noSecret := fun leak => delta (frozen r ok leak).1
  have listed := (permitted r ok).2.2.2.2.2.2.2.1
  rw [(committed ok).2.2] at delta ⊢
  cases a with
  | client p c =>
    cases c with
    | send host body =>
      refine ⟨p,host,body,rfl,rfl,?_,noSecret⟩
      specialize listed (List.Mem.head _)
      change among (some (.str host)) _ at listed
      simpa [among] using listed
    | _ => exact False.elim (delta rfl)
  | _ => exact False.elim (delta rfl)

/-- Once a sensitive cell was exposed, all later output queues remain
constant even when other agents join, change files or invoke the operator. -/
def batch (s : Box) (xs : List (Input × Nat)) :=
  xs.foldl (fun w e => attempt w e.1 e.2) s

theorem suffix_freezes {b s} (r : Possible b s)
    (leak : ∃ x ∈ s.items.disclosed, sensitive (some (.str x.object)))
    (xs : List (Input × Nat)) :
    (batch s xs).items.packets = s.items.packets ∧
      (batch s xs).items.pushes = s.items.pushes := by
  induction xs generalizing s with
  | nil => exact ⟨rfl,rfl⟩
  | cons pair rest ih =>
    obtain ⟨a,ts⟩ := pair
    change (batch (attempt s a ts) rest).items.packets = _ ∧
           (batch (attempt s a ts) rest).items.pushes = _
    cases go : commit s a ts with
    | none => simpa [attempt,go] using ih r leak
    | some v =>
      have old := frozen r go leak
      have still : ∃ x ∈ v.items.disclosed, sensitive (some (.str x.object)) := by
        obtain ⟨x,mem,isSecret⟩ := leak
        refine ⟨x,?_,isSecret⟩
        rw [(committed go).2.2]
        cases a with
        | client p c =>
          cases c with
          | read => exact List.mem_cons_of_mem _ mem
          | _ => exact mem
        | _ => exact mem
      obtain ⟨out,refs⟩ := ih (.next r go) still
      simp only [attempt,go,Option.getD_some,out,refs,old,and_self]

end Gateway
end Mediation
