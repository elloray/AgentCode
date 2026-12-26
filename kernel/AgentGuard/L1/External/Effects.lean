import AgentGuard.L1.External.Authority

/-! Composition with the actual L1 execution semantics. A hostile machine can
reinstall itself, synthesize requests and candidates, choose any schedule and
break either (but not both) of two isolated validators per decision. The
desktop cannot assign the authority's disk or impersonate its observation
ports. Disjoint ownership and the linearization point are premises. -/
namespace AgentGuard.L1.Runtime.External.Effects
open AgentGuard.L1.Runtime AgentGuard.L1.Runtime.Owner
open AgentGuard.L1.Runtime.Owner.Machine
open Mediation Mediation.Gateway Host

inductive Input where
  | rewriteDesktop (arbitrary : String)
  | openChannel (assigned : String)
  | disconnect
  | stage (x : Image)
  | propose (c : Capture) (b : Bid) (fault : Fault)
  | send (toPeer : String)

structure State where
  localBytes : String
  store : Media

/-- On a successful vote, only advance the selector and populate a mailbox
for this connection. The recomputation is in the validator, not in this
primitive. A rejected vote does not even drain an existing mailbox. -/
def applyStore (s : Media) : Input → Media
  | .rewriteDesktop _ => s
  | .openChannel peer => connect s peer (revision s)
  | .disconnect => crash s
  | .stage x => staged s x
  | .propose c b f =>
    if wins s c b f then advanced s b.request.connection b.reply else s
  | .send peer => ((drain s peer).map Prod.fst).getD s

def act (s : State) (e : Input) : State :=
  ⟨match e with | .rewriteDesktop v => v | _ => s.localBytes, applyStore s.store e⟩

def project (s : Media) : Input → Machine.Event
  | .rewriteDesktop _ => .wait
  | .openChannel peer => .openPeer peer
  | .disconnect => .close
  | .stage x => .prepare x
  | .propose c b f => if wins s c b f then .commit b.request b.command else .wait
  | .send peer => .deliver peer

theorem refines (s : Media) (e : Input) : applyStore s e = Machine.step s (project s e) := by
  cases e with
  | propose c b f =>
    simp only [applyStore,project]
    split
    · rename_i ok
      rw [Machine.step,sound ok]
      rfl
    · rfl
  | _ => rfl

theorem attributed {s e q cmd} (h : project s e = .commit q cmd) :
    ∃ c b f, e = .propose c b f ∧ b.request = q ∧ b.command = cmd ∧
      c.packet = q.wire ∧ c.active = true ∧ c.domain = b.domain ∧
      c.generation = b.generation ∧ c.handle = b.handle ∧ s.cursor = b.sequence.toNat ∧
      (∃ page, (Gate.parsePage q.bytes).toOption = some page ∧
        page.evidence = c.result ∧ Gate.valid q page = true) ∧
      cas s q cmd = some (advanced s q.connection b.reply) := by
  cases e with
  | propose c b f =>
    simp only [project] at h
    split at h
    · rename_i ok
      cases h
      obtain ⟨gen,seq,handle,active,valid⟩ := fresh ok
      obtain ⟨domain,raw,evidence,exactStep⟩ := checked valid
      exact ⟨c,b,f,rfl,rfl,rfl,raw,active,domain,gen,handle,seq,evidence,exactStep⟩
    · contradiction
  | _ => contradiction

theorem sent {s e peer} (h : project s e = .deliver peer) : e = .send peer := by
  cases e with
  | propose c b f => simp only [project] at h; split at h <;> contradiction
  | send => simp_all [project]
  | _ => contradiction

structure System where
  seed : Machine.Execution
  desktop : String
  /-- All schedules, including those chosen adaptively from the whole state. -/
  choose : Nat → State → Input

def atTime (r : System) : Nat → State
  | 0 => ⟨r.desktop,Machine.initial r.seed.image⟩
  | n+1 => act (atTime r n) (r.choose n (atTime r n))

def event (r : System) (n : Nat) : Input := r.choose n (atTime r n)
def disk (r : System) (n : Nat) : Media := (atTime r n).store
def files (r : System) (n : Nat) := objects (current (disk r n))

def asExecution (r : System) : Machine.Execution :=
  {r.seed with events := fun n => project (disk r n) (event r n)}

theorem simulated (r : System) (n : Nat) :
    disk r n = media (asExecution r) n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    change applyStore (disk r n) (event r n) = Machine.step (media (asExecution r) n) _
    rw [refines,← ih]
    rfl

theorem visible_eq (r : System) (n : Nat) : files r n = visible (asExecution r) n := by
  rw [files,simulated]; rfl

theorem local_reset (s : State) (anything : String) :
    (act s (.rewriteDesktop anything)).store = s.store ∧
    (act s (.rewriteDesktop anything)).localBytes = anything := ⟨rfl,rfl⟩

/-- A fixed sequence of external inputs has the same effect for every
desktop image. This is not a confidentiality or progress theorem. -/
theorem desktop_erasure (x y : State) (same : x.store = y.store) (es : List Input) :
    (es.foldl act x).store = (es.foldl act y).store := by
  induction es generalizing x y with
  | nil => exact same
  | cons e rest ih =>
    apply ih
    change applyStore x.store e = applyStore y.store e
    rw [same]

theorem protected_key {r : System} {o : Object} (h : o ∈ files r 0)
    (key : Names.reserved o.key = true) (n : Nat) :
    o ∈ files r n ∧ ∀ x ∈ files r n, x.key.toLower = o.key.toLower → x = o := by
  rw [visible_eq] at h
  rw [visible_eq]
  exact protected_forever h key n

theorem history_checked (r : System) (n : Nat) :
    ∃ page, load (current (disk r n)) = some page ∧
      Chain.check page.history = true ∧ page.history.spent ≤ 100 ∧
      page.history.entries.length = (disk r n).cursor := by
  rw [simulated]
  have rep := refinement (asExecution r) n
  obtain ⟨page,got,eq⟩ := rep.selected
  have good : Chain.check page.history = true := eq.symm ▸ rep.accepted
  refine ⟨page,got,good,?_,by rw [eq,rep.number,rep.linked.1]⟩
  obtain ⟨_,u,_,log,_,_,_,_,_,_,_,spent,_⟩ := Chain.checked good
  rw [spent]; exact budget (replay_exact log).1

theorem stays (r : System) {i j : Nat} (le : i ≤ j) :
    Retains (disk r i) (disk r j) := by
  rw [simulated,simulated]
  exact durable_prefix le

theorem replay_blocked {r : System} {i j c b f}
    (proposal : event r i = .propose c b f) (grant : wins (disk r i) c b f = true)
    (later : i < j) (c' : Capture) (f' : Fault) :
    wins (disk r j) c' b f' = false := by
  have now : (disk r (i+1)).cursor = (disk r i).cursor + 1 := by
    change (applyStore (disk r i) (event r i)).cursor = _
    simp [proposal,applyStore,grant,advanced]
  have grow := (stays r (show i + 1 ≤ j from later)).grows
  have seq := (fresh grant).2.1
  apply stale
  omega

/-- Genuine effects in the lower machine, including the intervening
single-use reply and the observed request on the original connection.
The desktop may still intentionally issue a completely legal edit. -/
theorem original_read {r : System} {i : Nat} {old new : Object}
    (before : old ∈ files r i) (after : new ∈ files r (i+1))
    (key : new.key = old.key) (diff : new ≠ old) :
    Names.reserved old.key = false ∧ new.version = old.version + 1 ∧
    ∃ j k c b f rc rb rf out reply packet,
      j < k ∧ k < i ∧ event r i = .propose c b f ∧ event r j = .propose rc rb rf ∧
      event r k = .send rb.request.connection ∧
      c.packet = b.request.wire ∧ rc.packet = rb.request.wire ∧
      b.request.connection = rb.request.connection ∧ rb.request.port = b.request.port ∧
      (∀ n, j ≤ n → n ≤ i → (disk r n).live = some (b.request.connection,b.request.port)) ∧
      Mount.packet rc.packet = some packet ∧ packet.action = .read old.key ∧ old ∈ files r j ∧
      drain (disk r k) rb.request.connection = some (disk r (k+1),out) ∧
      Delivery.parse out = some reply ∧ reply.ok = true ∧
      reply.result = .file old.key old.version (Lineage.bytes old) := by
  rw [visible_eq] at before after
  obtain ⟨safe,ver,_⟩ := no_bypass before after key diff
  obtain ⟨j,k,q,cmd,prior,pf,pkt,out,reply,jk,ki,seen,delivered,saved,
          conn,port,live,raw,action,mem,release,parsed,_,_,ok,body⟩ :=
    read_before_change before after key diff
  obtain ⟨c,b,f,w,wb,_,packet,_⟩ := attributed
    (show project (disk r i) (event r i) = .commit q cmd from saved)
  obtain ⟨rc,rb,rf,read,readQ,_,readPacket,_⟩ := attributed
    (show project (disk r j) (event r j) = .commit prior pf from seen)
  have flush := sent (show project (disk r k) (event r k) = .deliver prior.connection from delivered)
  subst q; subst prior
  refine ⟨safe,ver,j,k,c,b,f,rc,rb,rf,out,reply,pkt,jk,ki,w,read,flush,packet,
    readPacket,conn,port,?_,by rw [readPacket]; exact raw,action,?_,?_,parsed,ok,body⟩
  · intro n lo hi
    rw [simulated]; exact live n lo hi
  · rw [visible_eq]; exact mem
  · rw [simulated,simulated]; exact release

end AgentGuard.L1.Runtime.External.Effects
