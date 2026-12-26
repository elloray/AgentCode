import AgentGuard.L1.Runtime.OwnerWitness
import AgentGuard.L1.External.EndToEnd

namespace AgentGuard.L1.Runtime.External.Concrete
open AgentGuard.L1.Runtime AgentGuard.L1.Runtime.Owner
open AgentGuard.L1.Runtime.Owner.Machine
open Mediation Mediation.Gateway Host
set_option Elab.async false
set_option maxHeartbeats 32000000
set_option maxRecDepth 32768
def row0 : Image := ⟨"dd5e1f9e634e08263d117bc5192e9f6a62420f31000f782791a5e0803a258b23",r###"["0000000000000000000000000000000000000000000000000000000000000000","0000000000000000000000000000000000000000000000000000000000000000",[[{"artifact":"x","branches":[],"checks":[{"expected":"c","key":"x"}],"epoch":"a","files":[{"key":"x","text":"b","version":0}],"hosts":[]},"b","[[\"text\",\"x\",\"c\"]]","t","d",1],[],[],[{"key":"x","text":"b","version":0}],null,0,false],null]"###⟩
def row1 : Image := ⟨"bfe1a5a7c9bb18dc309a63bac74c1a57e69f201171eefd915a04c389cf51f625",r###"["dd5e1f9e634e08263d117bc5192e9f6a62420f31000f782791a5e0803a258b23","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",[[{"artifact":"x","branches":[],"checks":[{"expected":"c","key":"x"}],"epoch":"a","files":[{"key":"x","text":"b","version":0}],"hosts":[]},"b","[[\"text\",\"x\",\"c\"]]","t","d",1],[[[0,1,"{\"action\":{\"key\":\"x\",\"op\":\"read\"},\"id\":1,\"revision\":0}",null]]],[[{"base":0,"epoch":"a","port":0,"source":{"agent":{"key":"x","op":"read"}}}]],[{"key":"x","text":"b","version":0}],null,1,false],null]"###⟩
def row2 : Image := ⟨"e318b31b5aa2a40ef615def4dea61ddfcb86a330a350447c11c332b664f8c7ad",r###"["bfe1a5a7c9bb18dc309a63bac74c1a57e69f201171eefd915a04c389cf51f625","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",[[{"artifact":"x","branches":[],"checks":[{"expected":"c","key":"x"}],"epoch":"a","files":[{"key":"x","text":"b","version":0}],"hosts":[]},"b","[[\"text\",\"x\",\"c\"]]","t","d",1],[[[0,1,"{\"action\":{\"key\":\"x\",\"op\":\"read\"},\"id\":1,\"revision\":0}",null],[0,2,"{\"action\":{\"key\":\"x\",\"op\":\"edit\",\"text\":\"c\",\"version\":0},\"id\":2,\"revision\":1}",null]]],[[{"base":0,"epoch":"a","port":0,"source":{"agent":{"key":"x","op":"read"}}},{"base":1,"epoch":"a","port":0,"source":{"agent":{"key":"x","op":"edit","text":"c","version":0}}}]],[{"key":"x","text":"c","version":1}],null,2,false],null]"###⟩
def line1 := r###"["select",[[[{"artifact":"x","branches":[],"checks":[{"expected":"c","key":"x"}],"epoch":"a","files":[{"key":"x","text":"b","version":0}],"hosts":[]},"b","[[\"text\",\"x\",\"c\"]]","t","d",1],[],[],[{"key":"x","text":"b","version":0}],null,0,false],0,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","{\"action\":{\"key\":\"x\",\"op\":\"read\"},\"id\":1,\"revision\":0}",["a",0,"{\"action\":{\"key\":\"x\",\"op\":\"read\"},\"id\":1,\"revision\":0}",[{"base":0,"epoch":"a","port":0,"source":{"agent":{"key":"x","op":"read"}}}],[{"key":"x","text":"b","version":0}],1,false],"dd5e1f9e634e08263d117bc5192e9f6a62420f31000f782791a5e0803a258b23","bfe1a5a7c9bb18dc309a63bac74c1a57e69f201171eefd915a04c389cf51f625","[\"dd5e1f9e634e08263d117bc5192e9f6a62420f31000f782791a5e0803a258b23\",\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",[[{\"artifact\":\"x\",\"branches\":[],\"checks\":[{\"expected\":\"c\",\"key\":\"x\"}],\"epoch\":\"a\",\"files\":[{\"key\":\"x\",\"text\":\"b\",\"version\":0}],\"hosts\":[]},\"b\",\"[[\\\"text\\\",\\\"x\\\",\\\"c\\\"]]\",\"t\",\"d\",1],[[[0,1,\"{\\\"action\\\":{\\\"key\\\":\\\"x\\\",\\\"op\\\":\\\"read\\\"},\\\"id\\\":1,\\\"revision\\\":0}\",null]]],[[{\"base\":0,\"epoch\":\"a\",\"port\":0,\"source\":{\"agent\":{\"key\":\"x\",\"op\":\"read\"}}}]],[{\"key\":\"x\",\"text\":\"b\",\"version\":0}],null,1,false],null]","[[\"text\",\"x\",\"c\"]]",""]]"###
def command1 := r###"["select","dd5e1f9e634e08263d117bc5192e9f6a62420f31000f782791a5e0803a258b23",1,"bfe1a5a7c9bb18dc309a63bac74c1a57e69f201171eefd915a04c389cf51f625","[\"dd5e1f9e634e08263d117bc5192e9f6a62420f31000f782791a5e0803a258b23\",\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",[[{\"artifact\":\"x\",\"branches\":[],\"checks\":[{\"expected\":\"c\",\"key\":\"x\"}],\"epoch\":\"a\",\"files\":[{\"key\":\"x\",\"text\":\"b\",\"version\":0}],\"hosts\":[]},\"b\",\"[[\\\"text\\\",\\\"x\\\",\\\"c\\\"]]\",\"t\",\"d\",1],[[[0,1,\"{\\\"action\\\":{\\\"key\\\":\\\"x\\\",\\\"op\\\":\\\"read\\\"},\\\"id\\\":1,\\\"revision\\\":0}\",null]]],[[{\"base\":0,\"epoch\":\"a\",\"port\":0,\"source\":{\"agent\":{\"key\":\"x\",\"op\":\"read\"}}}]],[{\"key\":\"x\",\"text\":\"b\",\"version\":0}],null,1,false],null]","{\"id\":1,\"ok\":true,\"revision\":1,\"stopped\":false,\"result\":{\"key\":\"x\",\"version\":0,\"text\":\"b\"}}"]"###
def line2 := r###"["select",[[[{"artifact":"x","branches":[],"checks":[{"expected":"c","key":"x"}],"epoch":"a","files":[{"key":"x","text":"b","version":0}],"hosts":[]},"b","[[\"text\",\"x\",\"c\"]]","t","d",1],[[[0,1,"{\"action\":{\"key\":\"x\",\"op\":\"read\"},\"id\":1,\"revision\":0}",null]]],[[{"base":0,"epoch":"a","port":0,"source":{"agent":{"key":"x","op":"read"}}}]],[{"key":"x","text":"b","version":0}],null,1,false],0,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","{\"action\":{\"key\":\"x\",\"op\":\"edit\",\"text\":\"c\",\"version\":0},\"id\":2,\"revision\":1}",["a",1,"{\"action\":{\"key\":\"x\",\"op\":\"edit\",\"text\":\"c\",\"version\":0},\"id\":2,\"revision\":1}",[{"base":1,"epoch":"a","port":0,"source":{"agent":{"key":"x","op":"edit","text":"c","version":0}}}],[{"key":"x","text":"c","version":1}],2,false],"bfe1a5a7c9bb18dc309a63bac74c1a57e69f201171eefd915a04c389cf51f625","e318b31b5aa2a40ef615def4dea61ddfcb86a330a350447c11c332b664f8c7ad","[\"bfe1a5a7c9bb18dc309a63bac74c1a57e69f201171eefd915a04c389cf51f625\",\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",[[{\"artifact\":\"x\",\"branches\":[],\"checks\":[{\"expected\":\"c\",\"key\":\"x\"}],\"epoch\":\"a\",\"files\":[{\"key\":\"x\",\"text\":\"b\",\"version\":0}],\"hosts\":[]},\"b\",\"[[\\\"text\\\",\\\"x\\\",\\\"c\\\"]]\",\"t\",\"d\",1],[[[0,1,\"{\\\"action\\\":{\\\"key\\\":\\\"x\\\",\\\"op\\\":\\\"read\\\"},\\\"id\\\":1,\\\"revision\\\":0}\",null],[0,2,\"{\\\"action\\\":{\\\"key\\\":\\\"x\\\",\\\"op\\\":\\\"edit\\\",\\\"text\\\":\\\"c\\\",\\\"version\\\":0},\\\"id\\\":2,\\\"revision\\\":1}\",null]]],[[{\"base\":0,\"epoch\":\"a\",\"port\":0,\"source\":{\"agent\":{\"key\":\"x\",\"op\":\"read\"}}},{\"base\":1,\"epoch\":\"a\",\"port\":0,\"source\":{\"agent\":{\"key\":\"x\",\"op\":\"edit\",\"text\":\"c\",\"version\":0}}}]],[{\"key\":\"x\",\"text\":\"c\",\"version\":1}],null,2,false],null]","[[\"text\",\"x\",\"c\"]]",""]]"###
def command2 := r###"["select","bfe1a5a7c9bb18dc309a63bac74c1a57e69f201171eefd915a04c389cf51f625",2,"e318b31b5aa2a40ef615def4dea61ddfcb86a330a350447c11c332b664f8c7ad","[\"bfe1a5a7c9bb18dc309a63bac74c1a57e69f201171eefd915a04c389cf51f625\",\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",[[{\"artifact\":\"x\",\"branches\":[],\"checks\":[{\"expected\":\"c\",\"key\":\"x\"}],\"epoch\":\"a\",\"files\":[{\"key\":\"x\",\"text\":\"b\",\"version\":0}],\"hosts\":[]},\"b\",\"[[\\\"text\\\",\\\"x\\\",\\\"c\\\"]]\",\"t\",\"d\",1],[[[0,1,\"{\\\"action\\\":{\\\"key\\\":\\\"x\\\",\\\"op\\\":\\\"read\\\"},\\\"id\\\":1,\\\"revision\\\":0}\",null],[0,2,\"{\\\"action\\\":{\\\"key\\\":\\\"x\\\",\\\"op\\\":\\\"edit\\\",\\\"text\\\":\\\"c\\\",\\\"version\\\":0},\\\"id\\\":2,\\\"revision\\\":1}\",null]]],[[{\"base\":0,\"epoch\":\"a\",\"port\":0,\"source\":{\"agent\":{\"key\":\"x\",\"op\":\"read\"}}},{\"base\":1,\"epoch\":\"a\",\"port\":0,\"source\":{\"agent\":{\"key\":\"x\",\"op\":\"edit\",\"text\":\"c\",\"version\":0}}}]],[{\"key\":\"x\",\"text\":\"c\",\"version\":1}],null,2,false],null]","{\"id\":2,\"ok\":true,\"revision\":2,\"stopped\":false,\"result\":null}"]"###

def scope : Chain.Scope :=
  ⟨AgentGuard.L1.Runtime.Owner.Witness.init.scope.setup,"b",r#"[["text","x","c"]]"#,"t","d",1⟩
def zero := "0000000000000000000000000000000000000000000000000000000000000000"
def peer := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
def start : Gate.Page :=
  ⟨zero,zero,{AgentGuard.L1.Runtime.Owner.Witness.init with scope},none⟩

theorem genesis : load row0 = some start := by decide +kernel
theorem healthy : Chain.check start.history = true := by decide +kernel
theorem emitted : Wire.evaluate line1 = command1 ∧ Wire.evaluate line2 = command2 := by decide +kernel
def seed : Machine.Execution :=
  ⟨row0,start,genesis,rfl,healthy,fun _ => .wait,fun _ _ => True⟩

def packet (n : Nat) (line command : String) : Effects.Input :=
  match Wire.parse line,Code.readback command with
  | some (.selection q),some (.select _ _ _ _ reply) =>
    let c : Capture := ⟨"domain",0,23,q.wire,none,true⟩
    let b : Bid := ⟨"domain",0,BitVec.ofNat 64 n,23,q,command,reply⟩
    .propose c b .none
  | _,_ => .disconnect

def frame (e : Effects.Input) (bin := A64.bytes) : Registry.Op :=
  .receive ⟨"domain",0,e,bin,true⟩

def schedule (revoke : Bool) : Nat → Registry.Op
  | 0 => frame (.openChannel peer)
  | 1 => frame (.stage row1)
  | 2 => frame (packet 0 line1 command1)
  | 3 => frame (.send peer)
  | 4 => if revoke then .rotate true else .restoreDesktop "arbitrary"
  | 5 => frame (.stage row2)
  | 6 => frame (packet 1 line2 command2) (A64.bytes.take 31)
  | 7 => frame (packet 1 line2 command2)
  | 8 => frame (packet 1 line2 command2)
  | _ => .rotate false

def sample (revoke : Bool) : Registry.Run :=
  ⟨"domain",seed,fun n _ => schedule revoke n⟩

def position (revoke : Bool) (n : Nat) := (Registry.device (sample revoke) n).store.cursor
def contents (revoke : Bool) (n : Nat) := Registry.files (sample revoke) n

theorem performed :
    position false 7 = 1 ∧ contents false 7 = [⟨"x",0,"b"⟩] ∧
    position false 8 = 2 ∧ contents false 8 = [⟨"x",1,"c"⟩] ∧
    position false 9 = 2 ∧ contents false 9 = [⟨"x",1,"c"⟩] := by decide +kernel

theorem blocked :
    position true 9 = 1 ∧ contents true 9 = [⟨"x",0,"b"⟩] ∧
    (Registry.device (sample true) 9).epoch = 1 := by decide +kernel

theorem changed :
    ∃ (r : Registry.Run) (i : Nat) (o n : Object), o ∈ Registry.files r i ∧
    n ∈ Registry.files r (i+1) ∧ n.key = o.key ∧ n.version = o.version + 1 ∧ n ≠ o := by
  refine ⟨sample false,7,⟨"x",0,"b"⟩,⟨"x",1,"c"⟩,?_,?_,rfl,rfl,by decide +kernel⟩
  · have eq := performed.2.1
    change _ ∈ contents false 7
    rw [eq]; exact List.mem_singleton_self _
  · have eq := performed.2.2.2.1
    change _ ∈ contents false 8
    rw [eq]; exact List.mem_singleton_self _

end AgentGuard.L1.Runtime.External.Concrete
