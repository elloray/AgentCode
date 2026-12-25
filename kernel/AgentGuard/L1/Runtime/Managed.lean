import AgentGuard.L1.Runtime.Serial

namespace AgentGuard.L1.Runtime.Managed

/-- Only the operator can reach this stateless verifier. Replies carry no
effect authority on the runtime channel. Approval is rechecked per frame. -/
def verdict (good : Bool) : Option String := if good then some "true" else none

def recoveryRequest (j : Json) : Option (Publication.Candidate × Publication.Candidate × String) := do
  let xs ← j.getArr?.toOption
  let [a,b,.str ref] := xs.toList | none
  return (← (Publication.parseCandidate a).toOption,← (Publication.parseCandidate b).toOption,ref)

def recovered (j : Json) : Bool :=
  match recoveryRequest j with
  | some (c,obs,ref) => decide (Publication.reconcile c obs ref = .recorded)
  | none => false

def dispatch (line : String) : Option String := do
  let j ← (Text.parse line).toOption
  let args ← j.getArr?.toOption
  match args.toList with
  | [.str "test-permit",ctx] => verdict (Mount.requestTest ctx)
  | [.str "plan",ctx] => Mount.transmit ctx
  | [.str "confirm",ctx] => verdict (Pointer.accept ctx)
  | [.str "reply",ctx] => verdict (Delivery.accept ctx)
  | [.str "refuse",ctx] => verdict (Delivery.refusal ctx)
  | [.str "mount",ctx] => verdict (Attestation.accept ctx)
  | [.str "history",ctx] => verdict (Chain.check (← (Chain.parse ctx).toOption))
  | [.str "publish",ctx] => verdict (Chain.authorize (← (Chain.parseRelease ctx).toOption))
  | [.str "reconcile",ctx] => verdict (recovered ctx)
  | _ => none

def evaluate (line : String) : String := (dispatch line).getD "null"

theorem decision {line ctx} (parsed : Text.parse line = .ok (.arr #[.str "plan",ctx]))
    (accepted : evaluate line ≠ "null") :
    ∃ x ans, (Mount.parseContext ctx).toOption = some x ∧ Mount.compute x = some ans ∧
      Mount.readback (evaluate line) = some ans := by
  have eq : dispatch line = Mount.transmit ctx := by rw [dispatch,parsed]; rfl
  unfold evaluate at *
  rw [eq] at accepted ⊢
  cases h : Mount.transmit ctx with
  | none => rw [h] at accepted; exact (accepted rfl).elim
  | some text => exact Mount.serialized h

theorem confirmed {line j} (parsed : Text.parse line = .ok (.arr #[.str "confirm",j]))
    (accepted : evaluate line = "true") :
    ∃ o, (Pointer.parse j).toOption = some o ∧ Pointer.confirm o = true := by
  have eq : dispatch line = verdict (Pointer.accept j) := by rw [dispatch,parsed]; rfl
  unfold evaluate at accepted
  rw [eq] at accepted
  unfold Pointer.accept at accepted
  split at accepted
  · rename_i o found
    refine ⟨o,found,?_⟩
    cases v : Pointer.confirm o <;> simp [v,verdict] at accepted ⊢
  · contradiction

theorem reply {line j} (parsed : Text.parse line = .ok (.arr #[.str "reply",j]))
    (accepted : evaluate line = "true") :
    ∃ o r, Delivery.delivery j = some (o,r) ∧ Delivery.check o r = true := by
  have eq : dispatch line = verdict (Delivery.accept j) := by rw [dispatch,parsed]; rfl
  unfold evaluate at accepted
  rw [eq] at accepted
  unfold Delivery.accept at accepted
  split at accepted
  · rename_i o r found
    refine ⟨o,r,found,?_⟩
    cases v : Delivery.check o r <;> simp [v,verdict] at accepted ⊢
  · contradiction

theorem refusal {line j} (parsed : Text.parse line = .ok (.arr #[.str "refuse",j]))
    (accepted : evaluate line = "true") : Delivery.refusal j = true := by
  have eq : dispatch line = verdict (Delivery.refusal j) := by rw [dispatch,parsed]; rfl
  unfold evaluate at accepted
  rw [eq] at accepted
  cases v : Delivery.refusal j <;> simp [v,verdict] at accepted ⊢

theorem published {line j} (parsed : Text.parse line = .ok (.arr #[.str "publish",j]))
    (accepted : evaluate line = "true") :
    ∃ q, (Chain.parseRelease j).toOption = some q ∧ Chain.authorize q = true := by
  have eq : dispatch line = (Chain.parseRelease j).toOption.bind (fun q => verdict (Chain.authorize q)) := by
    rw [dispatch,parsed]; rfl
  unfold evaluate at accepted
  rw [eq] at accepted
  cases h : (Chain.parseRelease j).toOption with
  | none => rw [h] at accepted; contradiction
  | some q =>
    refine ⟨q,rfl,?_⟩
    cases v : Chain.authorize q <;> simp [h,v,verdict] at accepted ⊢

theorem history_checked {line j} (parsed : Text.parse line = .ok (.arr #[.str "history",j]))
    (accepted : evaluate line = "true") :
    ∃ h, (Chain.parse j).toOption = some h ∧ Chain.check h = true := by
  have eq : dispatch line = (Chain.parse j).toOption.bind (fun h => verdict (Chain.check h)) := by
    rw [dispatch,parsed]; rfl
  unfold evaluate at accepted
  rw [eq] at accepted
  cases e : (Chain.parse j).toOption with
  | none => rw [e] at accepted; contradiction
  | some h =>
    refine ⟨h,rfl,?_⟩
    cases v : Chain.check h <;> simp [e,v,verdict] at accepted ⊢

theorem mounted {line j} (parsed : Text.parse line = .ok (.arr #[.str "mount",j]))
    (accepted : evaluate line = "true") : Attestation.accept j = true := by
  have eq : dispatch line = verdict (Attestation.accept j) := by rw [dispatch,parsed]; rfl
  unfold evaluate at accepted
  rw [eq] at accepted
  cases v : Attestation.accept j <;> simp [v,verdict] at accepted ⊢

theorem test_permit {line j} (parsed : Text.parse line = .ok (.arr #[.str "test-permit",j]))
    (accepted : evaluate line = "true") :
    ∃ x, (Mount.parseContext j).toOption = some x ∧ Mount.permitTest x = true := by
  have eq : dispatch line = verdict (Mount.requestTest j) := by rw [dispatch,parsed]; rfl
  unfold evaluate at accepted
  rw [eq] at accepted
  unfold Mount.requestTest at accepted
  split at accepted
  · rename_i x found
    refine ⟨x,found,?_⟩
    cases v : Mount.permitTest x <;> simp [v,verdict] at accepted ⊢
  · contradiction

theorem recovered_only {line j} (parsed : Text.parse line = .ok (.arr #[.str "reconcile",j]))
    (accepted : evaluate line = "true") :
    ∃ c obs ref, recoveryRequest j = some (c,obs,ref) ∧ c = obs ∧ ref = c.commitId ∧
      Publication.reconcile c obs ref = .recorded := by
  have eq : dispatch line = verdict (recovered j) := by rw [dispatch,parsed]; rfl
  unfold evaluate at accepted
  rw [eq] at accepted
  have ok : recovered j = true := by cases v : recovered j <;> simp [v,verdict] at accepted ⊢
  unfold recovered at ok
  split at ok
  · rename_i c obs ref found
    have match' := of_decide_eq_true ok
    have agree := (Publication.recovery_read_only _ _ _).1.mp match'
    exact ⟨c,obs,ref,found,agree.1,agree.2,match'⟩
  · contradiction

end AgentGuard.L1.Runtime.Managed
