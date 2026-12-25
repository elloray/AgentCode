import AgentGuard.L1.Mediation.Endpoint

/-!
A concrete isolated device for the object service. Channel 0 belongs to
the service. Arbitrarily many callers can arrive on ports i, whose
authenticated subjects are i+1. Origin and time are supplied by the
delivery mechanism, not decoded from client bytes.

Unlike the abstract service, the raw handlers below only check possession
of a handle. They neither consult a trusted list nor the monitor. Every
destination is permitted, so an isolation failure would be observable.
An accepted managed operation updates the durable journal in the same
linearization as the resource state. The journal is computed in the
device, not supplied by an outside witness.
-/
namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

namespace Device

def wiring : Layout := ⟨[0],[],[0]⟩

theorem isolated : check wiring = true := by decide +kernel

structure Vault where
  root : Resource.Root
  log : Driver.Journal

def init (b : Disk) : Vault := ⟨Resource.start wiring b,[]⟩

def identify (port : Nat) : Action → Action
  | .direct _ k x => .direct (port+1) k x
  | .drop _ => .drop (port+1)
  | .copy _ dst => .copy (port+1) dst
  | .manage (.reserve q ts) => .manage (.reserve {q with client := port+1} ts)
  | .fire q n ts hint => .fire {q with client := port+1} n ts hint
  | a => a

def attributeTo (port : Nat) (p : Resource.Proposal) : Resource.Proposal :=
  {p with command := identify port p.command}

def tryCommit (ttl : Nat) (r : Resource.Root) (port : Nat)
    (p : Resource.Proposal) (now : Nat) : Option Resource.Root :=
  match p.command with
  | .direct _ o x =>
      if port+1 ∈ r.world.keys then
        some {r with world := {r.world with disk := put r.world.disk o x}}
      else none
  | .copy _ dst =>
      if port+1 ∈ r.world.keys then
        some {r with world := {r.world with keys := dst::r.world.keys}}
      else none
  | _ => Resource.publish wiring ttl r (attributeTo port p) now

def prepend (a : Action) (xs : Driver.Journal) : Driver.Journal :=
  match recorded a with
  | none => xs
  | some op => op::xs

def submit (ttl : Nat) (v : Vault) (port : Nat)
    (p : Resource.Proposal) (now : Nat) : Vault :=
  match tryCommit ttl v.root port p now with
  | none => v
  | some r => ⟨r,prepend (Resource.stamp now (identify port p.command)) v.log⟩

inductive Delivery where
  | arrive (port : Nat) (p : Resource.Proposal) (now : Nat)
  | crash
  | noReply
  deriving Repr

def serve (ttl : Nat) (v : Vault) : Delivery → Vault
  | .arrive port p now => submit ttl v port p now
  | .crash | .noReply => v

def run (b : Disk) (ttl : Nat) (xs : List Delivery) : Vault :=
  xs.foldl (serve ttl) (init b)

def Consistent (b : Disk) (v : Vault) : Prop :=
  ∃ h, Mediation.Run wiring b h v.root.world ∧ v.log = journal h

theorem port_empty {b v} (inv : Consistent b v) (i : Nat) : i + 1 ∉ v.root.world.keys := by
  obtain ⟨_,path,_⟩ := inv
  intro key
  have inside := (check_iff wiring).mp isolated _ (holders path _ key)
  simp [wiring] at inside

/-- All raw handlers are unreachable by capability conservation; the
device implements the same accepted steps as the abstract endpoint. -/
theorem implementation {b v} (inv : Consistent b v) (ttl port p now) :
    tryCommit ttl v.root port p now =
      Resource.publish wiring ttl v.root (attributeTo port p) now := by
  have no := port_empty inv port
  cases p with
  | mk base a =>
    cases a <;> try rfl
    all_goals simp [tryCommit,Resource.publish,attributeTo,identify,Resource.stamp,step,no]

theorem keeps {b v} (inv : Consistent b v) (ttl e) : Consistent b (serve ttl v e) := by
  cases e with
  | arrive port p now =>
    simp only [serve,submit,implementation inv]
    cases yes : Resource.publish wiring ttl v.root (attributeTo port p) now with
    | none => exact inv
    | some u =>
      obtain ⟨h,path,same⟩ := inv
      obtain ⟨_,_,_,_,_,go⟩ := Resource.accepted yes
      refine ⟨_,.next path go,?_⟩
      simp only [prepend,same,journal,List.filterMap_cons,attributeTo]
      cases recorded (Resource.stamp now (identify port p.command)) <;> rfl
  | _ => exact inv

theorem invariant (b : Disk) (ttl xs) : Consistent b (run b ttl xs) := by
  have all (v : Vault) (h : Consistent b v) (ys : List Delivery) :
      Consistent b (ys.foldl (serve ttl) v) := by
    induction ys generalizing v with
    | nil => exact h
    | cons e l ih => exact ih _ (keeps h ttl e)
  exact all (init b) ⟨[],.start,rfl⟩ xs

theorem faithful (b : Disk) (ttl xs) :
    let v := run b ttl xs
    Driver.recover Project.workspace v.log = some v.root.world.guardState ∧
    ∀ o, Project.Intent.protectedPath (some (.str o)) → v.root.world.disk o = b o := by
  obtain ⟨h,path,same⟩ := invariant b ttl xs
  exact ⟨same.symm ▸ always_replays path, (immutable_iff ..).mpr isolated _ _ path⟩

end Device
end Mediation
