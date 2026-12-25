import AgentGuard.L1.Mediation.Device

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

namespace Device

theorem sender {port a now p o job n ts t}
    (eq : Resource.stamp now (identify port a) = .fire ⟨p,o,job⟩ n ts t) :
    p = port + 1 ∧ t = now := by
  cases a <;> simp [identify,Resource.stamp] at eq
  · rename_i c
    cases c <;> simp at eq
  · exact ⟨eq.1.1.symm,eq.2.2.2.symm⟩

/-- No hypothesis about the truth or coverage of any log, which clients
may appear, what privileges they claim, what clock they send or whether
they try to use a raw descriptor. Every change produces an entry. -/
theorem accounted (b : Disk) (ttl xs port p now o) :
    let v := run b ttl xs
    let u := submit ttl v port p now
    u.root.world.disk o ≠ v.root.world.disk o →
      ∃ h x n ts, Mediation.Run wiring b h v.root.world ∧
        Accounted h v.root.world (Resource.stamp now (identify port p.command))
          u.root.world o (port+1) x n ts now ∧
        now ≤ ts + ttl ∧ p.base = v.root.revision ∧
        u.root.revision = v.root.revision + 1 ∧
        u.log = .dispatch (ticket ⟨port+1,o,.write (v.root.world.disk o).version x⟩ n ts) now
          :: v.log := by
  intro v u delta
  have inv : Consistent b v := invariant b ttl xs
  have yes : Resource.publish wiring ttl v.root (attributeTo port p) now = some u.root ∧
      u.log = prepend (Resource.stamp now (identify port p.command)) v.log := by
    simp only [u,submit,implementation inv] at delta ⊢
    cases a : Resource.publish wiring ttl v.root (attributeTo port p) now with
    | none => rw [a] at delta; exact False.elim (delta rfl)
    | some => exact ⟨rfl,rfl⟩
  obtain ⟨base,_,timely,rev,_,go⟩ := Resource.accepted yes.1
  obtain ⟨h,path,_⟩ := inv
  obtain ⟨id,x,n,ts,t,proof⟩ := (no_bypass_iff ..).mpr isolated _ _ _ _ _ path go delta
  have act := proof.sent
  simp only [attributeTo] at act timely
  obtain ⟨who,time⟩ := sender act
  subst id t
  rw [act] at timely
  refine ⟨h,x,n,ts,path,proof,(of_decide_eq_true timely).2,base,rev,?_⟩
  rw [yes.2,act]
  rfl

/-- Read-only attestation of the current in-device log. Unsigned transport
data are untrusted here. A matching input cannot substitute another command
history. Device identity / policy epoch / freshness of the root remain
outside the interface; it never grants permission. -/
def matchesLog (v : Vault) (line : String) : Bool :=
  match Wire.selected line,(Wire.reply line).getObjVal? "ok",AgentGuard.Json.parse line with
  | .ok "protocolL1Sealed",.ok (.bool true),.ok j =>
      match Codec.reference j,Audit.read j with
      | .ok .workspace,.ok d => decide (d.journal = v.log)
      | _,_ => false
  | _,_,_ => false

theorem binds {v line} (ok : matchesLog v line = true) :
    Wire.selected line = .ok "protocolL1Sealed" ∧
    (Wire.reply line).getObjVal? "ok" = .ok (.bool true) ∧
    ∃ j d, AgentGuard.Json.parse line = .ok j ∧ Codec.reference j = .ok .workspace ∧
      Audit.read j = .ok d ∧ d.journal = v.log := by
  unfold matchesLog at ok
  split at ok
  · rename_i j sel reply parse
    split at ok
    · rename_i d ref log
      exact ⟨sel,reply,j,d,parse,ref,log,of_decide_eq_true ok⟩
    · contradiction
  · contradiction

/-- A sealed verdict about any request stream from boot. Only the result
of a computable check on *this* device is a premise. -/
theorem current (b : Disk) (ttl xs line) :
    let v := run b ttl xs
    let w := v.root.world
    matchesLog v line = true →
      (∀ o, Project.Intent.protectedPath (some (.str o)) → w.disk o = b o) ∧
      (w.disk ≠ b → validData w.disk) ∧
      ∃ now, w.guardState.phase = .stopped now ∧
        Project.Intent.Conforms (events w.guardState.journal) ∧
        (events w.guardState.journal).countP Project.Intent.charged ≤ 100 ∧
        Project.Intent.Permitted (events w.guardState.journal) (stopCall now) := by
  intro v w ok
  obtain ⟨sel,reply,j,d,parse,ref,log,same⟩ := binds ok
  obtain ⟨_,path,actual⟩ := invariant b ttl xs
  exact (from_seal isolated path sel reply parse ref log (same.trans actual)).2

end Device
end Mediation
