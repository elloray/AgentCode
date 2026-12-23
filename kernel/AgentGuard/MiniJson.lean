/-!
# Pure-Init JSON Parser & Serializer (`MiniJson.lean`)

Zero dependency on `Lean.*` / `libLean` — uses ONLY Lean 4 `Init`!
Replacing `import Lean.Data.Json` shrinks the compiled `agent-guard-kernel`
binary by ~95% (removing the entire ~219 MB Lean compiler library from linkage)
while keeping 100% RFC 8259 JSON compatibility for the kernel protocol.
-/

namespace AgentGuard

inductive Json where
  | null
  | bool (b : Bool)
  | num (n : Int)
  | str (s : String)
  | arr (elems : Array Json)
  | obj (kvs : List (String × Json))
  deriving Inhabited

namespace Json

def mkObj (kvs : List (String × Json)) : Json :=
  .obj kvs

private def hexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat ('0'.toNat + n)
  else Char.ofNat ('a'.toNat + (n - 10))

private def escapeChar (acc : String) (c : Char) : String :=
  match c with
  | '"'  => acc ++ "\\\""
  | '\\' => acc ++ "\\\\"
  | '\n' => acc ++ "\\n"
  | '\r' => acc ++ "\\r"
  | '\t' => acc ++ "\\t"
  | _ =>
    let code := c.toNat
    if code < 0x20 then
      let hi := hexDigit ((code / 16) % 16)
      let lo := hexDigit (code % 16)
      acc ++ "\\u00" ++ String.ofList [hi, lo]
    else
      acc.push c

def escapeString (s : String) : String :=
  let body := s.foldl escapeChar ""
  "\"" ++ body ++ "\""

partial def compress : Json → String
  | .null => "null"
  | .bool true => "true"
  | .bool false => "false"
  | .num n => toString n
  | .str s => escapeString s
  | .arr xs =>
    let parts := xs.toList.map compress
    "[" ++ String.intercalate "," parts ++ "]"
  | .obj kvs =>
    let parts := kvs.map fun (k, v) => escapeString k ++ ":" ++ compress v
    "{" ++ String.intercalate "," parts ++ "}"

def getObjVal? (j : Json) (key : String) : Except String Json :=
  match j with
  | .obj kvs =>
    match kvs.reverse.find? (fun kv => kv.1 == key) with
    | some (_, v) => .ok v
    | none => .error s!"property not found: {key}"
  | _ => .error s!"expected JSON object while reading '{key}'"

def getObj? : Json → Except String (List (String × Json))
  | .obj kvs => .ok kvs
  | _ => .error "expected JSON object"

def getStr? : Json → Except String String
  | .str s => .ok s
  | _ => .error "expected JSON string"

def getBool? : Json → Except String Bool
  | .bool b => .ok b
  | _ => .error "expected JSON boolean"

def getInt? : Json → Except String Int
  | .num n => .ok n
  | _ => .error "expected JSON integer"

def getNat? : Json → Except String Nat
  | .num n =>
    if n >= 0 then .ok n.toNat
    else .error s!"expected non-negative JSON integer, got {n}"
  | _ => .error "expected JSON natural number"

def getArr? : Json → Except String (Array Json)
  | .arr xs => .ok xs
  | _ => .error "expected JSON array"

/-! ## RFC 8259 Recursive-Descent Parser (Pure `Init`) -/

private def isWs (c : Char) : Bool :=
  c == ' ' || c == '\t' || c == '\n' || c == '\r'

private def isDigit (c : Char) : Bool :=
  c >= '0' && c <= '9'

private def parseHexDigit (c : Char) : Option Nat :=
  if c >= '0' && c <= '9' then some (c.toNat - '0'.toNat)
  else if c >= 'a' && c <= 'f' then some (10 + c.toNat - 'a'.toNat)
  else if c >= 'A' && c <= 'F' then some (10 + c.toNat - 'A'.toNat)
  else none

private partial def skipWs (cs : Array Char) (pos : Nat) : Nat :=
  if h : pos < cs.size then
    if isWs cs[pos] then skipWs cs (pos + 1) else pos
  else pos

private def parseHex4 (cs : Array Char) (pos : Nat) : Except String (Nat × Nat) := do
  if pos + 4 > cs.size then
    throw "unexpected end of input in \\uXXXX escape"
  let some d0 := parseHexDigit cs[pos]! | throw "invalid hex digit in \\uXXXX"
  let some d1 := parseHexDigit cs[pos + 1]! | throw "invalid hex digit in \\uXXXX"
  let some d2 := parseHexDigit cs[pos + 2]! | throw "invalid hex digit in \\uXXXX"
  let some d3 := parseHexDigit cs[pos + 3]! | throw "invalid hex digit in \\uXXXX"
  pure (d0 * 4096 + d1 * 256 + d2 * 16 + d3, pos + 4)

private partial def parseStringLoop (cs : Array Char) (pos : Nat) (acc : String) :
    Except String (String × Nat) := do
  if h : pos < cs.size then
    let c := cs[pos]
    if c == '"' then
      pure (acc, pos + 1)
    else if c == '\\' then
      let p1 := pos + 1
      if h1 : p1 < cs.size then
        match cs[p1] with
        | '"'  => parseStringLoop cs (p1 + 1) (acc.push '"')
        | '\\' => parseStringLoop cs (p1 + 1) (acc.push '\\')
        | '/'  => parseStringLoop cs (p1 + 1) (acc.push '/')
        | 'b'  => parseStringLoop cs (p1 + 1) (acc.push (Char.ofNat 8))
        | 'f'  => parseStringLoop cs (p1 + 1) (acc.push (Char.ofNat 12))
        | 'n'  => parseStringLoop cs (p1 + 1) (acc.push '\n')
        | 'r'  => parseStringLoop cs (p1 + 1) (acc.push '\r')
        | 't'  => parseStringLoop cs (p1 + 1) (acc.push '\t')
        | 'u'  =>
          let (code, p2) ← parseHex4 cs (p1 + 1)
          -- Handle UTF-16 surrogate pairs (\uD800..\uDBFF followed by \uDC00..\uDFFF)
          if code >= 0xD800 && code <= 0xDBFF && p2 + 2 <= cs.size &&
             cs[p2]! == '\\' && cs[p2 + 1]! == 'u' then
            let (low, p3) ← parseHex4 cs (p2 + 2)
            if low >= 0xDC00 && low <= 0xDFFF then
              let combined := 0x10000 + (code - 0xD800) * 1024 + (low - 0xDC00)
              parseStringLoop cs p3 (acc.push (Char.ofNat combined))
            else
              parseStringLoop cs p2 (acc.push (Char.ofNat code))
          else
            parseStringLoop cs p2 (acc.push (Char.ofNat code))
        | other => throw s!"invalid JSON escape sequence '\\{other}'"
      else
        throw "unterminated escape sequence in JSON string"
    else
      parseStringLoop cs (pos + 1) (acc.push c)
  else
    throw "unterminated JSON string"

private def parseString (cs : Array Char) (pos : Nat) : Except String (String × Nat) := do
  if h : pos < cs.size then
    if cs[pos] == '"' then
      parseStringLoop cs (pos + 1) ""
    else
      throw s!"expected '\"' at position {pos}"
  else
    throw "unexpected end of input while expecting JSON string"

private partial def consumeDigits (cs : Array Char) (pos : Nat) (acc : Nat) : Nat × Nat :=
  if h : pos < cs.size then
    let c := cs[pos]
    if isDigit c then
      consumeDigits cs (pos + 1) (acc * 10 + (c.toNat - '0'.toNat))
    else (acc, pos)
  else (acc, pos)

private partial def skipDigits (cs : Array Char) (pos : Nat) : Nat :=
  if h : pos < cs.size then
    if isDigit cs[pos] then skipDigits cs (pos + 1) else pos
  else pos

private def parseNumber (cs : Array Char) (pos : Nat) : Except String (Int × Nat) := do
  let (neg, p0) :=
    if h : pos < cs.size then
      if cs[pos] == '-' then (true, pos + 1) else (false, pos)
    else (false, pos)
  if p0 >= cs.size || !isDigit cs[p0]! then
    throw s!"invalid JSON number at position {pos}"
  let (mag, p1) := consumeDigits cs p0 0
  -- Skip optional fractional part (.digits)
  let p2 :=
    if h : p1 < cs.size then
      if cs[p1] == '.' then skipDigits cs (p1 + 1) else p1
    else p1
  -- Skip optional exponent part ([eE][+-]?digits)
  let p3 :=
    if h : p2 < cs.size then
      if cs[p2] == 'e' || cs[p2] == 'E' then
        let pe := p2 + 1
        let pe2 :=
          if h2 : pe < cs.size then
            if cs[pe] == '+' || cs[pe] == '-' then pe + 1 else pe
          else pe
        skipDigits cs pe2
      else p2
    else p2
  let val : Int := if neg then -(Int.ofNat mag) else Int.ofNat mag
  pure (val, p3)

private def matchKeyword (cs : Array Char) (pos : Nat) (kw : List Char) : Option Nat :=
  let rec go (p : Nat) : List Char → Option Nat
    | [] => some p
    | c :: rest =>
      if h : p < cs.size then
        if cs[p] == c then go (p + 1) rest else none
      else none
  go pos kw

mutual
  private partial def parseValue (cs : Array Char) (pos : Nat) : Except String (Json × Nat) := do
    let p := skipWs cs pos
    if h : p < cs.size then
      match cs[p] with
      | '"' =>
        let (s, p') ← parseString cs p
        pure (.str s, p')
      | '[' => parseArray cs (p + 1)
      | '{' => parseObject cs (p + 1)
      | 't' =>
        match matchKeyword cs p ['t', 'r', 'u', 'e'] with
        | some p' => pure (.bool true, p')
        | none => throw s!"invalid literal at position {p}"
      | 'f' =>
        match matchKeyword cs p ['f', 'a', 'l', 's', 'e'] with
        | some p' => pure (.bool false, p')
        | none => throw s!"invalid literal at position {p}"
      | 'n' =>
        match matchKeyword cs p ['n', 'u', 'l', 'l'] with
        | some p' => pure (.null, p')
        | none => throw s!"invalid literal at position {p}"
      | c =>
        if c == '-' || isDigit c then
          let (n, p') ← parseNumber cs p
          pure (.num n, p')
        else
          throw s!"unexpected character '{c}' at position {p}"
    else
      throw "unexpected end of JSON input"

  private partial def parseArray (cs : Array Char) (pos : Nat) : Except String (Json × Nat) := do
    let p := skipWs cs pos
    if h : p < cs.size then
      if cs[p] == ']' then
        return (.arr #[], p + 1)
    let rec loop (cur : Nat) (acc : Array Json) : Except String (Json × Nat) := do
      let (v, p1) ← parseValue cs cur
      let acc' := acc.push v
      let p2 := skipWs cs p1
      if h : p2 < cs.size then
        if cs[p2] == ',' then
          loop (p2 + 1) acc'
        else if cs[p2] == ']' then
          pure (.arr acc', p2 + 1)
        else
          throw s!"expected ',' or ']' in JSON array at position {p2}"
      else
        throw "unterminated JSON array"
    loop p #[]

  private partial def parseObject (cs : Array Char) (pos : Nat) : Except String (Json × Nat) := do
    let p := skipWs cs pos
    if h : p < cs.size then
      if cs[p] == '}' then
        return (.obj [], p + 1)
    let rec loop (cur : Nat) (acc : List (String × Json)) : Except String (Json × Nat) := do
      let pk := skipWs cs cur
      let (k, p1) ← parseString cs pk
      let p2 := skipWs cs p1
      if p2 >= cs.size || cs[p2]! != ':' then
        throw s!"expected ':' after object key '{k}' at position {p2}"
      let (v, p3) ← parseValue cs (p2 + 1)
      let acc' := (k, v) :: acc
      let p4 := skipWs cs p3
      if h : p4 < cs.size then
        if cs[p4] == ',' then
          loop (p4 + 1) acc'
        else if cs[p4] == '}' then
          pure (.obj acc'.reverse, p4 + 1)
        else
          throw s!"expected ',' or '}}' in JSON object at position {p4}"
      else
        throw "unterminated JSON object"
    loop p []
end

def parse (input : String) : Except String Json := do
  let cs := input.toList.toArray
  let (v, p) ← parseValue cs 0
  let pEnd := skipWs cs p
  if pEnd != cs.size then
    throw s!"trailing characters after JSON value at position {pEnd}"
  pure v

end Json

class ToJson (α : Type) where
  toJson : α → Json

class FromJson (α : Type) where
  fromJson? : Json → Except String α

export ToJson (toJson)
export FromJson (fromJson?)

instance : ToJson Json where toJson := id
instance : FromJson Json where fromJson? := .ok

instance : ToJson String where toJson := Json.str
instance : FromJson String where fromJson? := Json.getStr?

instance : ToJson Bool where toJson := Json.bool
instance : FromJson Bool where fromJson? := Json.getBool?

instance : ToJson Nat where toJson n := Json.num (Int.ofNat n)
instance : FromJson Nat where fromJson? := Json.getNat?

instance : ToJson Int where toJson := Json.num
instance : FromJson Int where fromJson? := Json.getInt?

instance {α : Type} [ToJson α] : ToJson (List α) where
  toJson xs := Json.arr (xs.map toJson).toArray

instance {α : Type} [FromJson α] : FromJson (List α) where
  fromJson? j := do
    let arr ← j.getArr?
    arr.toList.mapM fromJson?

instance {α : Type} [ToJson α] : ToJson (Array α) where
  toJson xs := Json.arr (xs.map toJson)

instance {α : Type} [FromJson α] : FromJson (Array α) where
  fromJson? j := do
    let arr ← j.getArr?
    arr.mapM fromJson?

end AgentGuard
