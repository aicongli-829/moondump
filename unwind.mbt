// Copyright 2026 aicongli-829
// Licensed under the Apache-2.0

///! Deterministic stack-unwind evaluation for Breakpad symbol rules.
///!
///! Authority: Google Breakpad `docs/symbol_files.md`,
///! `src/processor/cfi_frame_info.cc`, `src/processor/postfix_evaluator-inl.h`,
///! and `src/processor/stackwalker_x86.cc`. Breakpad symbol files contain a
///! postfix expression language, not DWARF expression bytecode. Unsupported
///! constructs fail at the exact frame where they occur; no scan result is
///! substituted for a failed deterministic step.

///|
priv struct UnwindRegisters {
  values : Array[UInt64]
  known : Array[Bool]
}

///|
priv struct UnwindState {
  registers : UnwindRegisters
  /// Address reported for this frame.
  ip : UInt64
  ip_known : Bool
  /// Address used to select this frame's unwind rule. The initial CONTEXT
  /// uses its exact PC; recovered x86/amd64 return addresses use PC-1 and
  /// recovered arm64 return addresses use PC-4.
  lookup_ip : UInt64
  sp : UInt64
  /// Parameter size of the callee immediately inside this frame. The context
  /// frame has no callee; WIN's `.cbCalleeParams` uses this value.
  callee_parameter_size : UInt64
  mut cfa_rule : Array[String]?
  mut ra_rule : Array[String]?
  /// Last definition wins. The third field records the dereference that
  /// supplied a recovered value, when the final expression preserves one.
  mut register_rules : Array[(Int32, Array[String], UInt64?)]
}

///|
priv struct UnwindStep {
  state : UnwindState
  stack_address : UInt64?
}

///|
priv enum UnwindApply {
  Step(UnwindStep)
  Failed(String)
}

///|
priv enum PostfixValue {
  Number(UInt64)
  Loaded(UInt64, UInt64)
  Identifier(String)
}

///|
priv struct EvalOutcome {
  value : UInt64?
  stack_address : UInt64?
  assignments : Array[(String, UInt64, UInt64?)]
}

///|
priv struct WinHeader {
  frame_type : UInt64
  parameter_size : UInt64
  saved_size : UInt64
  local_size : UInt64
  has_program : Bool
  payload : Array[String]
}

///|
/// Fixed register slots. SP/FP/RA are architecture-neutral; general registers
/// begin at slot 3. Names are mapped per CONTEXT layout below.
let unwind_sp_slot = 0

///|
let unwind_fp_slot = 1

///|
let unwind_ra_slot = 2

///|
let unwind_gpr_base = 3

///|
let unwind_register_count = 35

///|
fn blank_registers() -> UnwindRegisters {
  let values : Array[UInt64] = []
  let known : Array[Bool] = []
  for _ in 0..<unwind_register_count {
    values.push(0UL)
    known.push(false)
  }
  { values, known, }
}

///|
fn clone_registers(registers : UnwindRegisters) -> UnwindRegisters {
  { values: registers.values.copy(), known: registers.known.copy(), }
}

///|
fn set_register(
  registers : UnwindRegisters,
  slot : Int32,
  value : UInt64,
) -> Unit {
  if slot >= 0 && slot < registers.values.length() {
    registers.values[slot] = value
    registers.known[slot] = true
  }
}

///|
fn register_value(registers : UnwindRegisters, slot : Int32) -> UInt64? {
  if slot < 0 || slot >= registers.values.length() {
    None
  } else if registers.known[slot] {
    Some(registers.values[slot])
  } else {
    None
  }
}

///|
fn clear_register(registers : UnwindRegisters, slot : Int32) -> Unit {
  if slot >= 0 && slot < registers.values.length() {
    registers.known[slot] = false
  }
}

///|
fn bare_register_name(name : String) -> String? {
  let chars = name.to_array()
  if chars.length() == 0 {
    None
  } else {
    let start = if chars[0] == '$' { 1 } else { 0 }
    if start == chars.length() {
      None
    } else {
      let mut out = ""
      let mut ok = true
      let mut i = start
      while i < chars.length() {
        let c = chars[i]
        let v = c.to_int()
        let alnum = (v >= 48 && v <= 57) ||
          (v >= 65 && v <= 90) ||
          (v >= 97 && v <= 122) ||
          v == 95
        if !alnum {
          ok = false
        }
        out = out + c.to_string()
        i = i + 1
      }
      if ok {
        Some(lower_unwind_name(out))
      } else {
        None
      }
    }
  }
}

///|
fn lower_unwind_name(name : String) -> String {
  let lowers = "abcdefghijklmnopqrstuvwxyz".to_array()
  let mut out = ""
  for c in name.to_array() {
    let v = c.to_int()
    if v >= 65 && v <= 90 {
      out = out + lowers[v - 65].to_string()
    } else {
      out = out + c.to_string()
    }
  }
  out
}

///|
/// Map a CFI/WIN register spelling to a state slot. Architecture-neutral
/// aliases are handled before the general-register tables.
fn unwind_register_slot(layout : String, name : String) -> Int32? {
  let n = match bare_register_name(name) {
    Some(v) => v
    None => return None
  }
  if n == "rsp" || n == "esp" || n == "sp" {
    Some(unwind_sp_slot)
  } else if n == "rbp" ||
    n == "ebp" ||
    n == "bp" ||
    (layout == "arm64" && n == "x29") {
    Some(unwind_fp_slot)
  } else if n == "rip" || n == "eip" || n == "pc" {
    Some(unwind_ra_slot)
  } else if layout == "arm64" && n == "x30" {
    Some(unwind_ra_slot)
  } else if layout == "amd64" {
    unwind_amd64_slot(n)
  } else if layout == "x86" {
    unwind_x86_slot(n)
  } else if layout == "arm64" {
    unwind_arm64_slot(n)
  } else {
    None
  }
}

///|
fn unwind_x86_slot(name : String) -> Int32? {
  let names = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
  let mut i = 0
  while i < names.length() {
    if names[i] == name {
      return Some(unwind_gpr_base + i)
    }
    i = i + 1
  }
  None
}

///|
fn unwind_amd64_slot(name : String) -> Int32? {
  let names = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
    "r12", "r13", "r14", "r15",
  ]
  let mut i = 0
  while i < names.length() {
    if names[i] == name {
      return Some(unwind_gpr_base + i)
    }
    i = i + 1
  }
  None
}

///|
fn unwind_arm64_slot(name : String) -> Int32? {
  let chars = name.to_array()
  if chars.length() == 2 && chars[0] == 'x' {
    let d = chars[1].to_int() - 48
    if d >= 0 && d <= 9 {
      return Some(unwind_gpr_base + d)
    }
  }
  if chars.length() == 3 && chars[0] == 'x' && chars[1] == '1' {
    let d = chars[2].to_int() - 48
    if d >= 0 && d <= 9 {
      return Some(unwind_gpr_base + 10 + d)
    }
  }
  if chars.length() == 4 && chars[0] == 'x' && chars[1] == '2' {
    let d = chars[2].to_int() - 48
    if d >= 0 && d <= 8 {
      return Some(unwind_gpr_base + 20 + d)
    }
  }
  None
}

///|
fn unwind_state_of(ctx : Context) -> UnwindState? {
  let registers = blank_registers()
  match ctx {
    X86(c) => {
      set_register(registers, unwind_sp_slot, c.esp.to_uint64())
      set_register(registers, unwind_fp_slot, c.ebp.to_uint64())
      set_register(registers, unwind_ra_slot, c.eip.to_uint64())
      let values = [c.eax, c.ecx, c.edx, c.ebx, c.esp, c.ebp, c.esi, c.edi]
      let mut i = 0
      while i < values.length() {
        set_register(registers, unwind_gpr_base + i, values[i].to_uint64())
        i = i + 1
      }
      Some({
        registers,
        ip: c.eip.to_uint64(),
        ip_known: true,
        lookup_ip: c.eip.to_uint64(),
        sp: c.esp.to_uint64(),
        callee_parameter_size: 0UL,
        cfa_rule: None,
        ra_rule: None,
        register_rules: [],
      })
    }
    Amd64(c) => {
      set_register(registers, unwind_sp_slot, c.rsp)
      set_register(registers, unwind_fp_slot, c.rbp)
      set_register(registers, unwind_ra_slot, c.rip)
      let values = [
        c.rax,
        c.rcx,
        c.rdx,
        c.rbx,
        c.rsp,
        c.rbp,
        c.rsi,
        c.rdi,
        c.r8,
        c.r9,
        c.r10,
        c.r11,
        c.r12,
        c.r13,
        c.r14,
        c.r15,
      ]
      let mut i = 0
      while i < values.length() {
        set_register(registers, unwind_gpr_base + i, values[i])
        i = i + 1
      }
      Some({
        registers,
        ip: c.rip,
        ip_known: true,
        lookup_ip: c.rip,
        sp: c.rsp,
        callee_parameter_size: 0UL,
        cfa_rule: None,
        ra_rule: None,
        register_rules: [],
      })
    }
    Arm64(c) =>
      if c.x.length() < 31 {
        None
      } else {
        set_register(registers, unwind_sp_slot, c.sp)
        set_register(registers, unwind_fp_slot, c.x[29])
        set_register(registers, unwind_ra_slot, c.x[30])
        let mut i = 0
        while i < 29 {
          set_register(registers, unwind_gpr_base + i, c.x[i])
          i = i + 1
        }
        Some({
          registers,
          ip: c.pc,
          ip_known: true,
          lookup_ip: c.pc,
          sp: c.sp,
          callee_parameter_size: 0UL,
          cfa_rule: None,
          ra_rule: None,
          register_rules: [],
        })
      }
    Undecoded(_) => None
  }
}

///|
fn clone_unwind_state(state : UnwindState) -> UnwindState {
  {
    registers: clone_registers(state.registers),
    ip: state.ip,
    ip_known: state.ip_known,
    lookup_ip: state.lookup_ip,
    sp: state.sp,
    callee_parameter_size: state.callee_parameter_size,
    cfa_rule: state.cfa_rule,
    ra_rule: state.ra_rule,
    register_rules: state.register_rules.copy(),
  }
}

///|
fn unwind_callee_saved(layout : String, slot : Int32) -> Bool {
  if slot == unwind_fp_slot {
    true
  } else if layout == "x86" {
    slot == unwind_gpr_base + 3 ||
    slot == unwind_gpr_base + 5 ||
    slot == unwind_gpr_base + 6 ||
    slot == unwind_gpr_base + 7
  } else if layout == "amd64" {
    slot == unwind_gpr_base + 3 ||
    (slot >= unwind_gpr_base + 12 && slot <= unwind_gpr_base + 15)
  } else if layout == "arm64" {
    slot >= unwind_gpr_base + 19 && slot <= unwind_gpr_base + 28
  } else {
    false
  }
}

///|
/// Breakpad carries only valid callee-saved registers through an omitted CFI
/// rule. Caller-clobbered registers must become unknown, not retain stale
/// CONTEXT values that the next function's CFI could mistake for caller data.
fn cfi_caller_registers(
  state : UnwindState,
  layout : String,
) -> UnwindRegisters {
  let caller = blank_registers()
  for i in 0..<unwind_register_count {
    if unwind_callee_saved(layout, i) {
      match register_value(state.registers, i) {
        Some(value) => set_register(caller, i, value)
        None => ()
      }
    }
  }
  caller
}

///|
fn caller_lookup_ip(layout : String, address : UInt64) -> UInt64 {
  let back = if layout == "arm64" { 4UL } else { 1UL }
  if address >= back {
    address - back
  } else {
    0UL
  }
}

///|
/// Split `.cfa: ... .ra: ... $r12: ...` into definitions. Deltas replace only
/// the named definition; all expressions are evaluated later against the same
/// original register state plus the computed CFA.
fn cfi_assignments(tokens : Array[String]) -> Array[(String, Array[String])]? {
  let out : Array[(String, Array[String])] = []
  let mut name = ""
  let mut body : Array[String] = []
  let mut i = 0
  while i < tokens.length() {
    let token = tokens[i]
    let chars = token.to_array()
    if chars.length() > 1 && chars[chars.length() - 1] == ':' {
      if name.length() > 0 {
        out.push((name, body))
      }
      name = drop_last(token)
      body = []
    } else {
      if name.length() == 0 {
        return None
      }
      body.push(token)
    }
    i = i + 1
  }
  if name.length() > 0 {
    out.push((name, body))
  }
  if out.length() > 0 {
    Some(out)
  } else {
    None
  }
}

///|
fn replace_register_rule(
  state : UnwindState,
  slot : Int32,
  body : Array[String],
) -> Unit {
  let mut found = false
  let mut i = 0
  while i < state.register_rules.length() {
    let (old_slot, _, _) = state.register_rules[i]
    if old_slot == slot {
      state.register_rules[i] = (slot, body.copy(), None)
      found = true
    }
    i = i + 1
  }
  if !found {
    state.register_rules.push((slot, body.copy(), None))
  }
}

///|
fn apply_cfi_row(
  state : UnwindState,
  rule : SymStackRule,
  layout : String,
) -> String? {
  let tokens = split_ws(rule.body)
  if tokens.length() == 0 {
    Some(
      "empty STACK CFI expression at RVA 0x" + rule.address.to_string(radix=16),
    )
  } else {
    match cfi_assignments(tokens) {
      None =>
        Some(
          "malformed STACK CFI expression at RVA 0x" +
          rule.address.to_string(radix=16),
        )
      Some(rows) => {
        for (name, body) in rows {
          if body.length() == 0 {
            return Some(
              "empty CFI definition for " +
              name +
              " at RVA 0x" +
              rule.address.to_string(radix=16),
            )
          } else if name == ".cfa" {
            state.cfa_rule = Some(body.copy())
          } else if name == ".ra" {
            state.ra_rule = Some(body.copy())
          } else {
            match unwind_register_slot(layout, name) {
              Some(slot) => replace_register_rule(state, slot, body)
              // Breakpad retains rules for names outside this architecture's
              // register map; they simply cannot affect the recovered context.
              None => ()
            }
          }
        }
        None
      }
    }
  }
}

///|
fn postfix_source(v : PostfixValue) -> UInt64? {
  match v {
    Number(_) => None
    Loaded(_, address) => Some(address)
    Identifier(_) => None
  }
}

///|
fn pointer_mask(pointer_size : UInt32) -> UInt64 {
  if pointer_size == 4U {
    0xffff_ffffUL
  } else {
    0xffff_ffff_ffff_ffffUL
  }
}

///|
fn dictionary_value(
  dictionary : Array[(String, UInt64)],
  name : String,
) -> UInt64? {
  let mut found : UInt64? = None
  for (key, value) in dictionary {
    if key == name {
      found = Some(value)
    }
  }
  found
}

///|
fn temporary_value(
  temporaries : Array[(String, UInt64)],
  name : String,
) -> UInt64? {
  let mut found : UInt64? = None
  for (key, value) in temporaries {
    if key == name {
      found = Some(value)
    }
  }
  found
}

///|
fn set_temporary(
  temporaries : Array[(String, UInt64)],
  name : String,
  value : UInt64,
) -> Unit {
  let mut found = false
  let mut i = 0
  while i < temporaries.length() {
    let (key, _) = temporaries[i]
    if key == name {
      temporaries[i] = (name, value)
      found = true
    }
    i = i + 1
  }
  if !found {
    temporaries.push((name, value))
  }
}

///|
fn assigned_value(
  assignments : Array[(String, UInt64, UInt64?)],
  name : String,
) -> (UInt64, UInt64?)? {
  let mut found : (UInt64, UInt64?)? = None
  for (key, value, source) in assignments {
    if key == name {
      found = Some((value, source))
    }
  }
  found
}

///|
fn drop_first(s : String) -> String {
  let chars = s.to_array()
  let mut out = ""
  for i in 1..<chars.length() {
    out = out + chars[i].to_string()
  }
  out
}

///|
/// Breakpad accepts MSVS 2010 LTO programs that smash `=` into the next
/// identifier (`=$eip`). Split that spelling before evaluation.
fn expand_postfix_tokens(tokens : Array[String]) -> Array[String] {
  let out : Array[String] = []
  for token in tokens {
    let chars = token.to_array()
    if chars.length() > 1 && chars[0] == '=' {
      out.push(drop_first(token))
      out.push("=")
    } else {
      out.push(token)
    }
  }
  out
}

///|
fn resolve_postfix_value(
  value : PostfixValue,
  registers : UnwindRegisters,
  layout : String,
  dictionary : Array[(String, UInt64)],
  temporaries : Array[(String, UInt64)],
) -> UInt64? {
  match value {
    Number(n) => Some(n)
    Loaded(n, _) => Some(n)
    Identifier(name) =>
      match dictionary_value(dictionary, name) {
        Some(v) => Some(v)
        None =>
          match unwind_register_slot(layout, name) {
            Some(slot) => register_value(registers, slot)
            None => temporary_value(temporaries, name)
          }
      }
  }
}

///|
/// Breakpad postfix evaluator. Identifiers stay symbolic until an operator,
/// dereference, final result, or assignment needs their value. This matters for
/// `$rsp 8 + $T0 =`: the first `$rsp` is an operand, not a destination.
/// CFI expressions must leave one result; WIN programs must leave none.
fn Dump::eval_postfix(
  self : Dump,
  map : MemoryMap,
  registers : UnwindRegisters,
  layout : String,
  pointer_size : UInt32,
  tokens : Array[String],
  dictionary : Array[(String, UInt64)],
  program_mode : Bool,
) -> EvalOutcome? raise ParseError {
  let stack : Array[PostfixValue] = []
  let temporaries : Array[(String, UInt64)] = []
  let assignments : Array[(String, UInt64, UInt64?)] = []
  let tokens = expand_postfix_tokens(tokens)
  let mask = pointer_mask(pointer_size)
  let mut i = 0
  while i < tokens.length() {
    let token = tokens[i]
    if token == "+" ||
      token == "-" ||
      token == "*" ||
      token == "/" ||
      token == "%" ||
      token == "@" {
      if stack.length() < 2 {
        return None
      }
      let right_value = stack.pop().unwrap()
      let left_value = stack.pop().unwrap()
      let right = match
        resolve_postfix_value(
          right_value, registers, layout, dictionary, temporaries,
        ) {
        Some(v) => v
        None => return None
      }
      let left = match
        resolve_postfix_value(
          left_value, registers, layout, dictionary, temporaries,
        ) {
        Some(v) => v
        None => return None
      }
      if (token == "/" || token == "%") && right == 0UL {
        return None
      }
      if token == "@" && right == 0UL {
        return None
      }
      let value = match token {
        "+" => left + right
        "-" => left - right
        "*" => left * right
        "/" => left / right
        "%" => left % right
        _ => left & (mask ^ (right - 1UL))
      }
      stack.push(Number(value & mask))
    } else if token == "^" {
      match stack.pop() {
        None => return None
        Some(address_value) => {
          let address = match
            resolve_postfix_value(
              address_value, registers, layout, dictionary, temporaries,
            ) {
            Some(v) => v & mask
            None => return None
          }
          match self.read_pointer_at(map, address, pointer_size) {
            Some(value) => stack.push(Loaded(value, address))
            None => return None
          }
        }
      }
    } else if token == "=" {
      if stack.length() < 2 {
        return None
      }
      let destination_value = stack.pop().unwrap()
      let rhs = stack.pop().unwrap()
      let destination = match destination_value {
        Identifier(name) => name
        _ => return None
      }
      let chars = destination.to_array()
      if chars.length() < 2 || chars[0] != '$' {
        return None
      }
      let value = match
        resolve_postfix_value(rhs, registers, layout, dictionary, temporaries) {
        Some(v) => v & mask
        None => return None
      }
      let source = postfix_source(rhs)
      match unwind_register_slot(layout, destination) {
        Some(slot) => set_register(registers, slot, value)
        None => set_temporary(temporaries, destination, value)
      }
      assignments.push((destination, value, source))
    } else {
      match parse_dec64(token) {
        Some(v) => stack.push(Number(v.reinterpret_as_uint64() & mask))
        None => stack.push(Identifier(token))
      }
    }
    i = i + 1
  }
  let valid = if program_mode {
    stack.length() == 0
  } else {
    stack.length() == 1
  }
  let top = if stack.length() == 1 { stack[0] } else { Number(0UL) }
  let value = match
    resolve_postfix_value(top, registers, layout, dictionary, temporaries) {
    Some(v) => Some(v & mask)
    None => None
  }
  if !valid || value is None {
    None
  } else {
    Some({
      value: if stack.length() == 1 {
        value
      } else {
        None
      },
      stack_address: postfix_source(top),
      assignments,
    })
  }
}

///|
fn undefined_expression(body : Array[String]) -> Bool {
  body.length() == 1 && (body[0] == ".undef" || body[0] == ".undefined")
}

///|
/// Apply the merged CFI definitions. Every expression sees the original
/// callee registers and CFA; recovered values do not cascade within one row.
fn Dump::finish_cfi_step(
  self : Dump,
  map : MemoryMap,
  state : UnwindState,
  layout : String,
  pointer_size : UInt32,
) -> UnwindApply raise ParseError {
  let cfa_tokens = match state.cfa_rule {
    Some(v) => v
    None => return UnwindApply::Failed("STACK CFI did not define .cfa")
  }
  let cfa_eval = match
    self.eval_postfix(
      map,
      clone_registers(state.registers),
      layout,
      pointer_size,
      cfa_tokens,
      [(".cfa", 0UL)],
      false,
    ) {
    Some(v) => v
    None => return UnwindApply::Failed("unsupported or invalid .cfa expression")
  }
  let cfa = match cfa_eval.value {
    Some(v) => v
    None => return UnwindApply::Failed("STACK CFI .cfa produced no value")
  }
  let dictionary = [(".cfa", cfa)]
  let caller = cfi_caller_registers(state, layout)
  let restored : Array[(Int32, Array[String], UInt64?)] = []
  let mut pc_defined = false
  let mut sp_defined = false
  let mut pc_source : UInt64? = None
  for (slot, body, _) in state.register_rules {
    if slot == unwind_ra_slot {
      pc_defined = true
    } else if slot == unwind_sp_slot {
      sp_defined = true
    }
    if undefined_expression(body) {
      clear_register(caller, slot)
      restored.push((slot, body, None))
    } else {
      match
        self.eval_postfix(
          map,
          clone_registers(state.registers),
          layout,
          pointer_size,
          body,
          dictionary,
          false,
        ) {
        Some(result) =>
          match result.value {
            Some(value) => {
              set_register(caller, slot, value)
              restored.push((slot, body, result.stack_address))
              if slot == unwind_ra_slot {
                pc_source = result.stack_address
              }
            }
            None =>
              if slot == unwind_ra_slot || slot == unwind_sp_slot {
                return UnwindApply::Failed(
                  "STACK CFI essential register rule produced no value",
                )
              } else {
                clear_register(caller, slot)
              }
          }
        None =>
          // Unsupported syntax and unreadable required expressions are not
          // silently downgraded to an unknown register on a "cfi" frame.
          // `.undef` above is the explicit way to invalidate a register.
          return UnwindApply::Failed(
            if slot == unwind_ra_slot || slot == unwind_sp_slot {
              "unsupported or unreadable CFI essential register rule"
            } else {
              "unsupported or unreadable CFI auxiliary register rule"
            },
          )
      }
    }
  }
  let ra_tokens = match state.ra_rule {
    Some(v) => v
    None => return UnwindApply::Failed("STACK CFI did not define .ra")
  }
  let (ip, stack_address) = if pc_defined {
    match register_value(caller, unwind_ra_slot) {
      Some(v) => (v, pc_source)
      None =>
        return UnwindApply::Failed(
          "STACK CFI marks the program counter undefined",
        )
    }
  } else if undefined_expression(ra_tokens) {
    return UnwindApply::Failed("STACK CFI marks the return address undefined")
  } else {
    match
      self.eval_postfix(
        map,
        clone_registers(state.registers),
        layout,
        pointer_size,
        ra_tokens,
        dictionary,
        false,
      ) {
      Some(result) =>
        match result.value {
          Some(v) => (v, result.stack_address)
          None => return UnwindApply::Failed("STACK CFI .ra produced no value")
        }
      None =>
        return UnwindApply::Failed("unsupported or invalid .ra expression")
    }
  }
  let sp = if sp_defined {
    match register_value(caller, unwind_sp_slot) {
      Some(v) => v
      None =>
        return UnwindApply::Failed(
          "STACK CFI marks the stack pointer undefined",
        )
    }
  } else {
    cfa
  }
  set_register(caller, unwind_sp_slot, sp)
  UnwindApply::Step({
    state: {
      registers: caller,
      ip,
      ip_known: true,
      lookup_ip: caller_lookup_ip(layout, ip),
      sp,
      callee_parameter_size: 0UL,
      cfa_rule: None,
      ra_rule: None,
      register_rules: restored,
    },
    stack_address,
  })
}

///|
fn tokens_after(tokens : Array[String], start : Int32) -> Array[String] {
  let out : Array[String] = []
  let mut i = start
  while i < tokens.length() {
    out.push(tokens[i])
    i = i + 1
  }
  out
}

///|
/// WIN body begins at the hexadecimal frame type and retains all header
/// fields: type, code size, prologue, epilogue, parameter, saved-register,
/// local, maximum-stack, has-program, then program/allocates-base-pointer.
fn win_header(rule : SymStackRule) -> WinHeader? {
  let tokens = split_ws(rule.body)
  if tokens.length() < 11 {
    None
  } else {
    let numbers : Array[UInt64] = []
    let mut ok = true
    let mut i = 0
    while i < 10 {
      match parse_hex64(tokens[i]) {
        Some(v) => numbers.push(v)
        None => ok = false
      }
      i = i + 1
    }
    if !ok {
      None
    } else {
      Some({
        frame_type: numbers[0],
        parameter_size: numbers[5],
        saved_size: numbers[6],
        local_size: numbers[7],
        has_program: numbers[9] != 0UL,
        payload: tokens_after(tokens, 10),
      })
    }
  }
}

///|
fn win_frame_type(rule : SymStackRule) -> UInt64 {
  // Selection still needs the frame type when later header fields are
  // malformed, so a broken FrameData marker can override an overlapping FPO
  // range and then fail closed during evaluation.
  let tokens = split_ws(rule.body)
  if tokens.length() == 0 {
    0xffff_ffff_ffff_ffffUL
  } else {
    match parse_hex64(tokens[0]) {
      Some(v) => v
      None => 0xffff_ffff_ffff_ffffUL
    }
  }
}

///|
fn win_caller_registers(state : UnwindState) -> UnwindRegisters {
  let caller = blank_registers()
  // Windows x86 STACK WIN retains ESP, EBP, and EBX. The EBX slot is the
  // fourth x86 general-register entry; caller-clobbered registers are dropped.
  for slot in [unwind_sp_slot, unwind_fp_slot, unwind_gpr_base + 3] {
    match register_value(state.registers, slot) {
      Some(value) => set_register(caller, slot, value)
      None => ()
    }
  }
  caller
}

///|
fn postfix_uses_alignment(tokens : Array[String]) -> Bool {
  let mut found = false
  for token in tokens {
    if token == "@" {
      found = true
    }
  }
  found
}

///|
/// Breakpad probes at most three words above the metadata-computed return
/// address to account for quadword stack alignment. This bounded probe is part
/// of WIN's dictionary semantics; the later open-ended RA/EBP guesswork scans
/// are deliberately not implemented.
fn Dump::win_ra_search(
  self : Dump,
  map : MemoryMap,
  state : UnwindState,
  header : WinHeader,
  modules : Array[Module],
  low : UInt64,
  high : UInt64,
  is_context : Bool,
  notes : Array[String],
) -> UInt64? raise ParseError {
  let mask = pointer_mask(4U)
  let esp = match register_value(state.registers, unwind_sp_slot) {
    Some(v) => v
    None => return None
  }
  let initial = (
      esp + state.callee_parameter_size + header.saved_size + header.local_size
    ) &
    mask
  let mut found : UInt64? = None
  let mut probe = initial
  let mut i = 0
  while i < 4 && found is None {
    match self.read_pointer_at(map, probe, 4U) {
      Some(value) =>
        if looks_like_code(value, modules, low, high) {
          found = Some(probe)
        }
      None => ()
    }
    probe = (probe + 4UL) & mask
    i = i + 1
  }
  match found {
    None => Some(initial)
    Some(slot) =>
      if is_context && header.frame_type == 0UL && slot == initial {
        let current = match self.read_pointer_at(map, slot, 4U) {
          Some(v) => v
          None => 0UL
        }
        if current == state.ip {
          let after = (slot + 4UL) & mask
          let mut second : UInt64? = None
          let mut p = after
          let mut j = 0
          while j < 4 && second is None {
            match self.read_pointer_at(map, p, 4U) {
              Some(value) =>
                if looks_like_code(value, modules, low, high) {
                  second = Some(p)
                }
              None => ()
            }
            p = (p + 4UL) & mask
            j = j + 1
          }
          notes.push("STACK WIN context probe skipped a stale current-EIP slot")
          match second {
            Some(v) => Some(v)
            None => Some(after)
          }
        } else {
          Some(slot)
        }
      } else {
        if slot != initial {
          notes.push(
            "STACK WIN alignment probe moved the return-address search by " +
            (slot - initial).to_string() +
            " bytes",
          )
        }
        Some(slot)
      }
  }
}

///|
fn Dump::finish_win_step(
  self : Dump,
  map : MemoryMap,
  modules : Array[Module],
  low : UInt64,
  high : UInt64,
  notes : Array[String],
  state : UnwindState,
  rule : SymStackRule,
  layout : String,
  pointer_size : UInt32,
  is_context : Bool,
) -> UnwindApply raise ParseError {
  if layout != "x86" || pointer_size != 4U {
    return UnwindApply::Failed("STACK WIN is supported only for x86 CONTEXT")
  }
  let header = match win_header(rule) {
    Some(v) => v
    None => return UnwindApply::Failed("malformed STACK WIN header")
  }
  let search_start = match
    self.win_ra_search(
      map, state, header, modules, low, high, is_context, notes,
    ) {
    Some(v) => v
    None => return UnwindApply::Failed("STACK WIN ESP is unavailable")
  }
  if header.frame_type == 0 {
    // FrameTypeFPO without a program string. The callee parameter size comes
    // from the previously unwound inner frame; the context frame starts at 0.
    if header.has_program || header.payload.length() != 1 {
      return UnwindApply::Failed("malformed STACK WIN FPO payload")
    }
    let allocates_bp = match parse_hex64(header.payload[0]) {
      Some(v) => v != 0UL
      None =>
        return UnwindApply::Failed("invalid STACK WIN FPO base-pointer flag")
    }
    let mask = pointer_mask(pointer_size)
    let ra_slot = search_start
    let ra = match self.read_pointer_at(map, ra_slot, pointer_size) {
      Some(v) => v
      None =>
        return UnwindApply::Failed(
          "STACK WIN return-address slot 0x" +
          ra_slot.to_string(radix=16) +
          " was not captured",
        )
    }
    let caller = win_caller_registers(state)
    if allocates_bp {
      let esp = match register_value(state.registers, unwind_sp_slot) {
        Some(v) => v
        None => return UnwindApply::Failed("STACK WIN ESP is unavailable")
      }
      let bp_slot = (
          esp + state.callee_parameter_size + header.saved_size - 8UL
        ) &
        mask
      match self.read_pointer_at(map, bp_slot, pointer_size) {
        Some(v) => set_register(caller, unwind_fp_slot, v)
        None =>
          return UnwindApply::Failed(
            "STACK WIN saved-EBP slot 0x" +
            bp_slot.to_string(radix=16) +
            " was not captured",
          )
      }
    }
    let caller_sp = (ra_slot + 4UL) & mask
    set_register(caller, unwind_sp_slot, caller_sp)
    set_register(caller, unwind_ra_slot, ra)
    UnwindApply::Step({
      state: {
        registers: caller,
        ip: ra,
        ip_known: true,
        lookup_ip: caller_lookup_ip(layout, ra),
        sp: caller_sp,
        callee_parameter_size: header.parameter_size,
        cfa_rule: None,
        ra_rule: None,
        register_rules: [],
      },
      stack_address: Some(ra_slot),
    })
  } else if header.frame_type == 4 {
    if !header.has_program || header.payload.length() == 0 {
      return UnwindApply::Failed("STACK WIN FrameData has no program string")
    }
    let mask = pointer_mask(pointer_size)
    let ra_search = if postfix_uses_alignment(header.payload) {
      match register_value(state.registers, unwind_fp_slot) {
        Some(fp) => (fp + 4UL) & mask
        None => search_start
      }
    } else {
      search_start
    }
    let dictionary = [
      (".cbParams", header.parameter_size),
      (".cbSavedRegs", header.saved_size),
      (".cbLocals", header.local_size),
      (".cbCalleeParams", state.callee_parameter_size),
      (".raSearchStart", ra_search),
      (".raSearch", ra_search),
    ]
    let result = match
      self.eval_postfix(
        map,
        clone_registers(state.registers),
        layout,
        pointer_size,
        header.payload,
        dictionary,
        true,
      ) {
      Some(v) => v
      None =>
        return UnwindApply::Failed(
          "unsupported, invalid, or unreadable STACK WIN program",
        )
    }
    // Expressions read the full current register state. Only the recovered
    // caller state is reduced to the WIN-preserved registers, but explicit
    // program assignments to those registers (notably EBP/EBX) must still win
    // over their pre-unwind values.
    let caller = win_caller_registers(state)
    for (name, value, _) in result.assignments {
      match unwind_register_slot(layout, name) {
        Some(slot) =>
          if slot == unwind_sp_slot ||
            slot == unwind_fp_slot ||
            slot == unwind_ra_slot ||
            slot == unwind_gpr_base + 3 {
            set_register(caller, slot, value)
          }
        None => ()
      }
    }
    let eip = match assigned_value(result.assignments, "$eip") {
      Some(v) => v
      None =>
        return UnwindApply::Failed("STACK WIN program did not assign $eip")
    }
    let caller_sp = match assigned_value(result.assignments, "$esp") {
      Some(v) => v
      None =>
        return UnwindApply::Failed("STACK WIN program did not assign $esp")
    }
    let (eip_value, eip_source) = eip
    let (caller_sp_value, _) = caller_sp
    set_register(caller, unwind_sp_slot, caller_sp_value)
    set_register(caller, unwind_ra_slot, eip_value)
    UnwindApply::Step({
      state: {
        registers: caller,
        ip: eip_value,
        ip_known: true,
        lookup_ip: caller_lookup_ip(layout, eip_value),
        sp: caller_sp_value,
        callee_parameter_size: header.parameter_size,
        cfa_rule: None,
        ra_rule: None,
        register_rules: [],
      },
      stack_address: eip_source,
    })
  } else {
    UnwindApply::Failed(
      "unsupported STACK WIN frame type " + header.frame_type.to_string(),
    )
  }
}

///|
/// Select CFI INIT plus every delta row at or before the lookup RVA. Rows are
/// sorted by address and retain file order for equal addresses. WIN is used
/// only when this symbol file supplies no applicable CFI program.
pub fn symbol_file_unwind_at(
  sf : SymbolFile,
  address : UInt64,
) -> Array[SymStackRule]? {
  let mut init : SymStackRule? = None
  for rule in sf.stack_rules {
    if rule.kind == CfiInit && covers(rule.address, rule.size, address) {
      let take = match init {
        None => true
        Some(old) => rule.address >= old.address
      }
      if take {
        init = Some(rule)
      }
    }
  }
  match init {
    None => symbol_file_win_at(sf, address)
    Some(first) => {
      let out = [first]
      for rule in sf.stack_rules {
        if rule.kind == Cfi &&
          rule.address >= first.address &&
          rule.address <= address &&
          (
            first.size == 0UL ||
            rule.address < add_saturating(first.address, first.size)
          ) {
          // Breakpad's delta table is keyed by address: a later duplicate
          // replaces the earlier row instead of leaving both definitions live.
          let mut replaced = false
          let mut i = 1
          while i < out.length() {
            if out[i].address == rule.address {
              out[i] = rule
              replaced = true
            }
            i = i + 1
          }
          if !replaced {
            out.push(rule)
          }
        }
      }
      sort_stack_rules(out, 1)
      Some(out)
    }
  }
}

///|
fn sort_stack_rules(rules : Array[SymStackRule], start : Int32) -> Unit {
  let mut i = if start < 1 { 1 } else { start }
  while i < rules.length() {
    let mut j = i
    while j > start && rules[j].address < rules[j - 1].address {
      let tmp = rules[j]
      rules[j] = rules[j - 1]
      rules[j - 1] = tmp
      j = j - 1
    }
    i = i + 1
  }
}

///|
fn symbol_file_win_at(
  sf : SymbolFile,
  address : UInt64,
) -> Array[SymStackRule]? {
  let mut found : SymStackRule? = None
  for rule in sf.stack_rules {
    if rule.kind == Win && covers(rule.address, rule.size, address) {
      let take = match found {
        None => true
        Some(old) =>
          if win_frame_type(rule) == 4UL && win_frame_type(old) != 4UL {
            true
          } else if win_frame_type(rule) != 4UL && win_frame_type(old) == 4UL {
            false
          } else {
            rule.address >= old.address
          }
      }
      if take {
        found = Some(rule)
      }
    }
  }
  match found {
    None => None
    Some(rule) => Some([rule])
  }
}

///|
fn Dump::apply_symbol_unwind_state(
  self : Dump,
  map : MemoryMap,
  modules : Array[Module],
  low : UInt64,
  high : UInt64,
  notes : Array[String],
  state : UnwindState,
  rules : Array[SymStackRule],
  layout : String,
  ps : UInt32,
  is_context : Bool,
) -> UnwindApply raise ParseError {
  if rules.length() == 0 {
    UnwindApply::Failed("empty unwind program")
  } else {
    match rules[0].kind {
      Win =>
        if rules[0].malformed {
          UnwindApply::Failed(
            "malformed STACK WIN record at RVA 0x" +
            rules[0].address.to_string(radix=16),
          )
        } else {
          self.finish_win_step(
            map,
            modules,
            low,
            high,
            notes,
            state,
            rules[0],
            layout,
            ps,
            is_context,
          )
        }
      _ => {
        state.cfa_rule = None
        state.ra_rule = None
        state.register_rules = []
        for rule in rules {
          if rule.malformed {
            return UnwindApply::Failed(
              "malformed STACK CFI record at RVA 0x" +
              rule.address.to_string(radix=16),
            )
          }
          match apply_cfi_row(state, rule, layout) {
            Some(reason) => return UnwindApply::Failed(reason)
            None => ()
          }
        }
        self.finish_cfi_step(map, state, layout, ps)
      }
    }
  }
}
