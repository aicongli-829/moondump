// Copyright 2026 aicongli-829
// Licensed under the Apache-2.0

///|
fn unwind_store(text : String) -> SymbolStore {
  let store = symbol_store_new()
  ignore(symbol_store_add(store, "synthetic.sym", text))
  store
}

///|
fn no_scan_options() -> StackWalkOptions {
  { max_frames: 64, max_scan_bytes: 4096L, scan: false, }
}

///|
test "amd64 STACK CFI recovers optimized callers without a frame-pointer chain" {
  // Inner frame: RSP=…100, CFA=RSP+0x20, RA=[CFA+8], saved RBP=[CFA+24].
  // Outer frame starts with the recovered RSP=…120 and has the same shape.
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL, slots=[
    (0x128, sk_mod_a + 0x1108UL),
    (0x138, 0UL),
    (0x148, sk_mod_b + 0x500UL),
    (0x158, 0UL),
  ])
  let store = unwind_store(
    "MODULE windows amd64 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "FUNC 0 1000 100 inner\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp 32 + .ra: .cfa 8 + ^ $rbp: .cfa 24 + ^\n" +
    "STACK CFI 1010 .cfa: $rsp 32 +\n" +
    "FUNC 1 1100 100 outer\n" +
    "STACK CFI INIT 1100 100 .cfa: $rsp 32 + .ra: .cfa 8 + ^ $rbp: .cfa 24 + ^\n",
  )
  let parsed = match store.loaded[0] {
    (_, sf) => sf
  }
  assert_true(symbol_file_unwind_at(parsed, 0x1040UL) is Some(_))
  let w = synth_walk(d, opts=no_scan_options(), store=Some(store))
  assert_eq(
    walk_probe(w),
    "context@-/m0/0x1040/unknown " +
    "cfi@0x100128/m0/0x1108/unknown " +
    "cfi@0x100148/m1/0x500/unknown",
  )
  assert_eq(w.cfi_frames, 2)
  assert_eq(w.win_frames, 0)
  assert_eq(w.fp_frames, 0)
  assert_eq(w.scanned_slots, 0L)
  assert_true(
    w.notes
    .join("\n")
    .contains("deterministic Breakpad unwind produced 2 frame(s)"),
  )
  assert_true(w.notes.join("\n").contains("no STACK CFI/WIN rule"))
}

///|
test "x86 STACK CFI uses the CONTEXT pointer width and esp/ebp spellings" {
  let base_a = 0x7700_0000UL
  let base_b = 0x7800_0000UL
  let d = synth(
    ip=base_a + 0x1040UL,
    sp=sk_stack_low + 0x100UL,
    fp=0UL,
    arch=0,
    base_a~,
    base_b~,
    code_va=base_a + 0x1000UL,
    slots=[(0x114, base_b + 0x500UL), (0x11c, 0UL)],
  )
  let store = unwind_store(
    "MODULE windows x86 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "FUNC 0 1000 100 inner\n" +
    "STACK CFI INIT 1000 100 .cfa: $esp 16 + .ra: .cfa 4 + ^ $ebp: .cfa 12 + ^\n",
  )
  let parsed = match store.loaded[0] {
    (_, sf) => sf
  }
  assert_eq(parsed.cfi_records, 1L)
  assert_eq(
    parsed.stack_rules[0].body,
    ".cfa: $esp 16 + .ra: .cfa 4 + ^ $ebp: .cfa 12 + ^",
  )
  assert_true(symbol_file_unwind_at(parsed, 0x1040UL) is Some(_))
  assert_true(
    unwind_rules_for_address(store, synth_modules(d), base_a + 0x1040UL, [])
    is Rules(_),
  )
  let map = match d.memory_map(d.stream_directory()) {
    Some(v) => v
    None => fail("synthetic dump has no memory map")
  }
  let ra_eval = match
    d.eval_postfix(
      map,
      blank_registers(),
      "x86",
      4U,
      split_ws(".cfa 4 + ^"),
      [(".cfa", sk_stack_low + 0x110UL)],
      false,
    ) {
    Some(v) => v
    None => fail("valid x86 dereference was rejected")
  }
  assert_eq(ra_eval.value, Some(base_b + 0x500UL))
  let w = synth_walk(d, arch=0, opts=no_scan_options(), store=Some(store))
  if w.cfi_frames != 1 {
    fail(w.notes.join("\n"))
  }
  assert_eq(w.pointer_size, 4U)
  assert_eq(
    walk_probe(w),
    "context@-/m0/0x1040/unknown cfi@0x100114/m1/0x500/unknown",
  )
  assert_eq(w.cfi_frames, 1)
}

///|
test "unsupported CFI stops precisely and never relabels the failed step as scan" {
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL)
  let store = unwind_store(
    "MODULE windows amd64 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "FUNC 0 1000 100 inner\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp expression + .ra: .cfa 8 + ^\n",
  )
  let w = synth_walk(d, opts=no_scan_options(), store=Some(store))
  assert_eq(w.frames.length(), 1)
  assert_eq(w.cfi_frames, 0)
  assert_eq(w.fp_frames, 0)
  assert_true(
    w.notes.join("\n").contains("unsupported or invalid .cfa expression"),
  )
  assert_true(
    w.notes
    .join("\n")
    .contains("deterministic Breakpad unwind produced 0 frame(s)"),
  )
}

///|
test "addressable malformed CFI rows stop without heuristic fallback" {
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL, slots=[
    (0x118, sk_mod_b + 0x500UL),
  ])
  let store = unwind_store(
    "MODULE windows amd64 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp 16 + .ra: .cfa 8 + ^\n" +
    "STACK CFI 1010\n",
  )
  // Scanning stays enabled: the code-like slot at 0x118 must not be used after
  // the matching but malformed deterministic rule fails.
  let w = synth_walk(d, store=Some(store))
  assert_eq(w.frames.length(), 1)
  assert_eq(w.cfi_frames, 0)
  assert_eq(w.fp_frames, 0)
  assert_eq(w.scanned_slots, 0L)
  assert_true(
    w.notes.join("\n").contains("malformed STACK CFI record at RVA 0x1010"),
  )
}

///|
test "CFI row selection applies INIT and earlier rows, not future rows" {
  let sf = parse_symbol_file(
    "MODULE windows amd64 ID name.pdb\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp 8 + .ra: .cfa 8 + ^\n" +
    "STACK CFI 1010 .cfa: $rsp 16 +\n" +
    "STACK CFI 1020 .cfa: $rsp 24 +\n" +
    "STACK CFI INIT 2000 100 .cfa: $rbp 32 + .ra: .cfa 8 + ^\n",
  )
  let at_1018 = match symbol_file_unwind_at(sf, 0x1018UL) {
    None => fail("CFI program should cover 0x1018")
    Some(rules) => rules
  }
  assert_eq(at_1018.length(), 2)
  assert_eq(at_1018[0].kind, CfiInit)
  assert_eq(at_1018[1].address, 0x1010UL)
  let at_1028 = match symbol_file_unwind_at(sf, 0x1028UL) {
    None => fail("CFI program should cover 0x1028")
    Some(rules) => rules
  }
  assert_eq(at_1028.length(), 3)
  assert_eq(at_1028[2].address, 0x1020UL)
  assert_true(symbol_file_unwind_at(sf, 0x3000UL) is None)
}

///|
test "initial CFI lookup uses the exact CONTEXT PC at a function boundary" {
  // 0x1100 is the exclusive end of the first INIT and the exact first instruction
  // of the next function. A CONTEXT frame is live execution, not a return address,
  // so its initial rule lookup must use 0x1100 rather than 0x10ff.
  let d = synth(ip=sk_mod_a + 0x1100UL, sp=sk_stack_low + 0x100UL, fp=0UL, slots=[
    (0x118, sk_mod_b + 0x500UL),
  ])
  let store = unwind_store(
    "MODULE windows amd64 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp broken + .ra: .cfa 8 + ^\n" +
    "STACK CFI INIT 1100 100 .cfa: $rsp 16 + .ra: .cfa 8 + ^\n",
  )
  let w = synth_walk(d, opts=no_scan_options(), store=Some(store))
  assert_eq(w.frames.length(), 2)
  assert_eq(w.frames[0].address, sk_mod_a + 0x1100UL)
  assert_eq(w.frames[0].lookup_address, None)
  assert_eq(w.frames[1].address, sk_mod_b + 0x500UL)
  assert_eq(w.frames[1].lookup_address, Some(sk_mod_b + 0x4ffUL))
  assert_eq(w.cfi_frames, 1)
  assert_eq(w.fp_frames, 0)
  assert_eq(w.scanned_slots, 0L)
}

///|
test "Breakpad postfix evaluator implements alignment and rejects invalid programs" {
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL)
  let map = match d.memory_map(d.stream_directory()) {
    Some(v) => v
    None => fail("synthetic dump has no memory map")
  }
  let registers = blank_registers()
  let aligned = match
    d.eval_postfix(
      map,
      registers,
      "amd64",
      8U,
      split_ws("36 8 @ $rAlign ="),
      [],
      true,
    ) {
    Some(v) => v
    None => fail("valid alignment program was rejected")
  }
  assert_true(
    assigned_value(aligned.assignments, "$rAlign") is Some((32UL, None)),
  )
  assert_true(
    d.eval_postfix(map, registers, "amd64", 8U, split_ws("1 0 /"), [], false)
    is None,
  )
  assert_true(
    d.eval_postfix(map, registers, "amd64", 8U, split_ws("1 0 %"), [], false)
    is None,
  )
  assert_true(
    d.eval_postfix(map, registers, "amd64", 8U, split_ws("1 0 @"), [], false)
    is None,
  )
  assert_true(
    d.eval_postfix(map, registers, "amd64", 8U, split_ws("$unknown"), [], false)
    is None,
  )
  assert_true(
    d.eval_postfix(map, registers, "amd64", 8U, split_ws("1 2"), [], false)
    is None,
  )
  assert_true(
    d.eval_postfix(map, registers, "amd64", 8U, split_ws("1"), [], true) is None,
  )
}

///|
test "x86 STACK WIN FrameData evaluates its postfix program" {
  let base_a = 0x7700_0000UL
  let base_b = 0x7800_0000UL
  let d = synth(
    ip=base_a + 0x1040UL,
    sp=sk_stack_low + 0x100UL,
    fp=sk_stack_low + 0x200UL,
    arch=0,
    base_a~,
    base_b~,
    code_va=base_a + 0x1000UL,
    slots=[(0x200, sk_stack_low + 0x300UL), (0x204, base_b + 0x500UL)],
  )
  let store = unwind_store(
    "MODULE windows x86 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK WIN 4 1040 40 0 0 0 0 0 0 1 " +
    "$ebp $T0 = $T0 4 + ^ $eip = $T0 8 + $esp = $T0 ^ $ebp =\n",
  )
  let parsed = match store.loaded[0] {
    (_, sf) => sf
  }
  assert_eq(parsed.win_records, 1L)
  assert_true(symbol_file_unwind_at(parsed, 0x1040UL) is Some(_))
  let w = synth_walk(d, arch=0, opts=no_scan_options(), store=Some(store))
  if w.win_frames != 1 {
    fail(w.notes.join("\n"))
  }
  assert_eq(
    walk_probe(w),
    "context@-/m0/0x1040/unknown win@0x100204/m1/0x500/unknown",
  )
  assert_eq(w.win_frames, 1)
  assert_eq(w.cfi_frames, 0)
  assert_eq(w.fp_frames, 0)
}

///|
test "WIN FrameData reads full current registers before reducing caller state" {
  let base_a = 0x7700_0000UL
  let eip = base_a + 0x1040UL
  let esp = sk_stack_low + 0x100UL
  let d = synth(
    ip=eip,
    sp=esp,
    fp=sk_stack_low + 0x200UL,
    arch=0,
    base_a~,
    base_b=0x7800_0000UL,
    code_va=base_a + 0x1000UL,
  )
  let map = match d.memory_map(d.stream_directory()) {
    Some(v) => v
    None => fail("synthetic dump has no memory map")
  }
  let store = unwind_store(
    "MODULE windows x86 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK WIN 4 1040 40 0 0 0 0 0 0 1 " +
    "$eax $eip + $eip = .raSearch 4 + $esp =\n",
  )
  let parsed = match store.loaded[0] {
    (_, sf) => sf
  }
  let rules = match symbol_file_unwind_at(parsed, 0x1040UL) {
    Some(v) => v
    None => fail("WIN rule should cover the context RVA")
  }
  let registers = blank_registers()
  set_register(registers, unwind_sp_slot, esp)
  set_register(registers, unwind_fp_slot, sk_stack_low + 0x200UL)
  set_register(registers, unwind_ra_slot, eip)
  set_register(registers, unwind_gpr_base + 0, 0x10UL) // EAX
  set_register(registers, unwind_gpr_base + 3, 0x3333UL) // EBX
  let state : UnwindState = {
    registers,
    ip: eip,
    ip_known: true,
    lookup_ip: eip,
    sp: esp,
    callee_parameter_size: 0UL,
    cfa_rule: None,
    ra_rule: None,
    register_rules: [],
  }
  let dictionary = [(".raSearch", esp)]
  let read_current = match
    d.eval_postfix(
      map,
      clone_registers(registers),
      "x86",
      4U,
      split_ws("$eax $eip +"),
      dictionary,
      false,
    ) {
    Some(v) => v
    None => fail("FrameData could not read current EAX and EIP")
  }
  assert_eq(read_current.value, Some(eip + 0x10UL))
  let applied = d.apply_symbol_unwind_state(
    map,
    synth_modules(d),
    sk_stack_low,
    sk_stack_low + 0x400UL,
    [],
    state,
    rules,
    "x86",
    4U,
    true,
  )
  match applied {
    UnwindApply::Failed(reason) => fail(reason)
    UnwindApply::Step(step) => {
      assert_eq(step.state.ip, eip + 0x10UL)
      assert_eq(step.state.lookup_ip, eip + 0xfUL)
      assert_eq(step.state.sp, esp + 4UL)
      assert_eq(step.stack_address, None)
      assert_eq(
        register_value(step.state.registers, unwind_ra_slot),
        Some(eip + 0x10UL),
      )
      assert_eq(
        register_value(step.state.registers, unwind_gpr_base + 3),
        Some(0x3333UL),
      )
      // EAX is caller-clobbered: it was readable by the program but must not be
      // carried into the recovered caller as if WIN had preserved it.
      assert_eq(register_value(step.state.registers, unwind_gpr_base + 0), None)
    }
  }
}

///|
test "x86 STACK WIN FPO uses metadata without a return-address scan" {
  let base_a = 0x7700_0000UL
  let base_b = 0x7800_0000UL
  let d = synth(
    ip=base_a + 0x1040UL,
    sp=sk_stack_low + 0x100UL,
    fp=0UL,
    arch=0,
    base_a~,
    base_b~,
    code_va=base_a + 0x1000UL,
    slots=[(0x100, sk_stack_low + 0x300UL), (0x118, base_b + 0x500UL)],
  )
  let store = unwind_store(
    "MODULE windows x86 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK WIN 0 1040 40 0 0 0 8 10 0 0 1\n",
  )
  let w = synth_walk(d, arch=0, opts=no_scan_options(), store=Some(store))
  assert_eq(
    walk_probe(w),
    "context@-/m0/0x1040/unknown win@0x100118/m1/0x500/unknown",
  )
  assert_eq(w.win_frames, 1)
  assert_eq(w.scanned_slots, 0L)
}

///|
fn test_unwind_state(sp : UInt64) -> UnwindState {
  let registers = blank_registers()
  set_register(registers, unwind_sp_slot, sp)
  set_register(registers, unwind_fp_slot, sp + 0x100UL)
  set_register(registers, unwind_ra_slot, sk_mod_a + 0x1040UL)
  {
    registers,
    ip: sk_mod_a + 0x1040UL,
    ip_known: true,
    lookup_ip: sk_mod_a + 0x1040UL,
    sp,
    callee_parameter_size: 0UL,
    cfa_rule: None,
    ra_rule: None,
    register_rules: [],
  }
}

///|
test "postfix assignments use value-first syntax and accept smashed LTO tokens" {
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL)
  let map = match d.memory_map(d.stream_directory()) {
    Some(v) => v
    None => fail("synthetic dump has no memory map")
  }
  let registers = blank_registers()
  set_register(registers, unwind_sp_slot, sk_stack_low + 0x100UL)
  let expression = match
    d.eval_postfix(
      map,
      registers,
      "amd64",
      8U,
      split_ws("$rsp 8 + $T0 = $T0"),
      [],
      false,
    ) {
    Some(v) => v
    None => fail("lazy assignment expression was rejected")
  }
  assert_eq(expression.value, Some(sk_stack_low + 0x108UL))
  let explicit = match
    d.eval_postfix(
      map,
      registers,
      "amd64",
      8U,
      split_ws("$rsp 8 + $T0 ="),
      [],
      true,
    ) {
    Some(v) => v
    None => fail("explicit value-first program assignment was rejected")
  }
  assert_eq(
    assigned_value(explicit.assignments, "$T0"),
    Some((sk_stack_low + 0x108UL, None)),
  )
  let smashed = match
    d.eval_postfix(
      map,
      registers,
      "amd64",
      8U,
      split_ws("$rsp 8 + =$T0"),
      [],
      true,
    ) {
    Some(v) => v
    None =>
      fail(
        "smashed LTO assignment was rejected: " +
        expand_postfix_tokens(split_ws("$rsp 8 + =$T0")).join(","),
      )
  }
  match assigned_value(smashed.assignments, "$T0") {
    Some((value, source)) => {
      assert_eq(value, sk_stack_low + 0x108UL)
      assert_eq(source, None)
    }
    None => fail("smashed assignment was not recorded")
  }
  assert_true(
    d.eval_postfix(map, registers, "amd64", 8U, split_ws("$T0 1 ="), [], true)
    is None,
  )
}

///|
test "CFI expressions are isolated and explicit SP overrides the CFA default" {
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL, slots=[
    (0x118, sk_mod_b + 0x500UL),
  ])
  let map = match d.memory_map(d.stream_directory()) {
    Some(v) => v
    None => fail("synthetic dump has no memory map")
  }
  let state = test_unwind_state(sk_stack_low + 0x100UL)
  state.cfa_rule = Some(split_ws("$rsp 16 +"))
  state.ra_rule = Some(split_ws(".cfa 8 + ^"))
  state.register_rules = [(unwind_sp_slot, split_ws(".cfa 32 +"), None)]
  match d.finish_cfi_step(map, state, "amd64", 8U) {
    UnwindApply::Failed(reason) => fail(reason)
    UnwindApply::Step(step) => {
      assert_eq(step.state.sp, sk_stack_low + 0x130UL)
      assert_eq(step.state.ip, sk_mod_b + 0x500UL)
      assert_eq(step.stack_address, Some(sk_stack_low + 0x118UL))
    }
  }
}

///|
test "CFI omitted rules preserve only architecture callee-saved registers" {
  let amd64 = test_unwind_state(sk_stack_low + 0x100UL)
  let slots = [
    unwind_gpr_base + 0,
    unwind_gpr_base + 1,
    unwind_gpr_base + 2,
    unwind_gpr_base + 3,
    unwind_gpr_base + 12,
    unwind_gpr_base + 15,
  ]
  let mut i = 0
  for slot in slots {
    set_register(amd64.registers, slot, 0x9000UL + i.to_uint64())
    i = i + 1
  }
  let caller = cfi_caller_registers(amd64, "amd64")
  assert_eq(register_value(caller, unwind_gpr_base + 0), None) // rax
  assert_eq(register_value(caller, unwind_gpr_base + 2), None) // rdx
  assert_eq(register_value(caller, unwind_gpr_base + 3), Some(0x9003UL)) // rbx
  assert_eq(register_value(caller, unwind_gpr_base + 12), Some(0x9004UL)) // r12
  assert_eq(register_value(caller, unwind_gpr_base + 15), Some(0x9005UL)) // r15

  let x86 = test_unwind_state(sk_stack_low + 0x100UL)
  set_register(x86.registers, unwind_gpr_base + 1, 0x1111UL) // ecx
  set_register(x86.registers, unwind_gpr_base + 3, 0x3333UL) // ebx
  set_register(x86.registers, unwind_gpr_base + 6, 0x6666UL) // esi
  set_register(x86.registers, unwind_gpr_base + 7, 0x7777UL) // edi
  let caller86 = cfi_caller_registers(x86, "x86")
  assert_eq(register_value(caller86, unwind_gpr_base + 1), None)
  assert_eq(register_value(caller86, unwind_gpr_base + 3), Some(0x3333UL))
  assert_eq(register_value(caller86, unwind_gpr_base + 6), Some(0x6666UL))
  assert_eq(register_value(caller86, unwind_gpr_base + 7), Some(0x7777UL))
}

///|
test "CFI unsupported auxiliary expressions stop while .undef clears one register" {
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL, slots=[
    (0x118, sk_mod_b + 0x500UL),
  ])
  let map = match d.memory_map(d.stream_directory()) {
    Some(v) => v
    None => fail("synthetic dump has no memory map")
  }
  let state = test_unwind_state(sk_stack_low + 0x100UL)
  set_register(state.registers, unwind_gpr_base + 12, 0x9999UL)
  state.cfa_rule = Some(split_ws("$rsp 16 +"))
  state.ra_rule = Some(split_ws(".cfa 8 + ^"))
  state.register_rules = [(unwind_gpr_base + 12, split_ws("$missing ^"), None)]
  match d.finish_cfi_step(map, state, "amd64", 8U) {
    UnwindApply::Step(_) =>
      fail("an unsupported auxiliary rule must not produce a cfi frame")
    UnwindApply::Failed(reason) =>
      assert_true(reason.contains("auxiliary register rule"))
  }
  state.register_rules = [(unwind_gpr_base + 12, split_ws(".undef"), None)]
  match d.finish_cfi_step(map, state, "amd64", 8U) {
    UnwindApply::Failed(reason) => fail(reason)
    UnwindApply::Step(step) => {
      assert_eq(step.state.ip, sk_mod_b + 0x500UL)
      assert_eq(
        register_value(step.state.registers, unwind_gpr_base + 12),
        None,
      )
    }
  }
  state.register_rules = [(unwind_sp_slot, split_ws("$missing ^"), None)]
  match d.finish_cfi_step(map, state, "amd64", 8U) {
    UnwindApply::Step(_) =>
      fail("an invalid essential SP rule must stop unwinding")
    UnwindApply::Failed(reason) =>
      assert_true(reason.contains("essential register rule"))
  }
}

///|
test "a later CFI delta at the same RVA replaces the earlier definition" {
  let sf = parse_symbol_file(
    "MODULE windows amd64 ID name.pdb\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp 8 + .ra: .cfa 8 + ^\n" +
    "STACK CFI 1010 .cfa: $rsp 16 + .ra: .cfa 8 + ^\n" +
    "STACK CFI 1010 .cfa: $rsp 32 + .ra: .cfa 8 + ^\n",
  )
  let rules = match symbol_file_unwind_at(sf, 0x1018UL) {
    Some(v) => v
    None => fail("CFI program should cover 0x1018")
  }
  assert_eq(rules.length(), 2)
  assert_eq(rules[1].body, ".cfa: $rsp 32 + .ra: .cfa 8 + ^")
}

///|
test "recursive CFI stacks may repeat IP while the stack pointer increases" {
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL, slots=[
    (0x118, sk_mod_a + 0x1040UL),
    (0x128, sk_mod_a + 0x1040UL),
    (0x138, sk_mod_a + 0x1040UL),
  ])
  let store = unwind_store(
    "MODULE windows amd64 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp 16 + .ra: .cfa 8 + ^\n",
  )
  let w = synth_walk(d, opts=no_scan_options(), store=Some(store))
  assert_eq(w.cfi_frames, 3)
  assert_eq(w.frames.length(), 4)
  for i in 1..<w.frames.length() {
    assert_eq(w.frames[i].address, sk_mod_a + 0x1040UL)
    assert_eq(w.frames[i].kind, "cfi")
  }
  assert_true(!w.notes.join("\n").contains("did not increase"))
}

///|
test "ambiguous symbol files never drive deterministic unwinding" {
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL, slots=[
    (0x118, sk_mod_b + 0x500UL),
  ])
  let text = "MODULE windows amd64 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp 16 + .ra: .cfa 8 + ^\n"
  let store = symbol_store_new()
  assert_true(symbol_store_add(store, "first.sym", text))
  assert_true(symbol_store_add(store, "second.sym", text))
  // Keep scanning enabled: the code-like slot at 0x118 proves ambiguity suppresses
  // heuristic fallback rather than merely disabling CFI.
  let w = synth_walk(d, store=Some(store))
  assert_eq(w.frames.length(), 1)
  assert_eq(w.cfi_frames, 0)
  assert_eq(w.fp_frames, 0)
  assert_true(
    w.notes.join("\n").contains("multiple .sym files match the module"),
  )
}

///|
test "same-name symbol file with wrong debug ID cannot unwind" {
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL, slots=[
    (0x118, sk_mod_b + 0x500UL),
  ])
  let store = unwind_store(
    "MODULE windows amd64 DEADBEEF1 ntdll.pdb\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp 16 + .ra: .cfa 8 + ^\n",
  )
  // Name-based lookup may still label a frame, but it cannot authorize a
  // deterministic rule from a different build of the same PDB.
  let w = synth_walk(d, opts=no_scan_options(), store=Some(store))
  assert_eq(w.cfi_frames, 0)
  assert_eq(w.frames.length(), 1)
  assert_true(
    w.notes.join("\n").contains("no .sym file matches the module debug ID"),
  )
}

///|
test "failed deterministic rules suppress fallback but missing rules permit it" {
  let d = synth(
    ip=sk_mod_a + 0x1040UL,
    sp=sk_stack_low + 0x100UL,
    fp=sk_stack_low + 0x200UL,
    slots=[
      (0x200, sk_stack_low + 0x220UL),
      (0x208, sk_mod_a + 0x1008UL),
      (0x220, 0UL),
    ],
  )
  let failed = unwind_store(
    "MODULE windows amd64 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp bad + .ra: .cfa 8 + ^\n",
  )
  let stopped = synth_walk(d, store=Some(failed))
  assert_eq(stopped.frames.length(), 1)
  assert_eq(stopped.fp_frames, 0)
  assert_eq(stopped.scanned_slots, 0L)

  let missing = unwind_store(
    "MODULE windows amd64 " +
    sk_id_a +
    " ntdll.pdb\nPUBLIC 0 1500 0 ntdll!Export\n",
  )
  let continued = synth_walk(d, store=Some(missing))
  assert_eq(continued.cfi_frames, 0)
  assert_eq(continued.fp_frames, 1)
  assert_eq(continued.frames[1].kind, "fp")
}

///|
test "WIN performs only its bounded alignment probe" {
  let base_a = 0x7700_0000UL
  let base_b = 0x7800_0000UL
  let d = synth(
    ip=base_a + 0x1040UL,
    sp=sk_stack_low + 0x100UL,
    fp=0UL,
    arch=0,
    base_a~,
    base_b~,
    code_va=base_a + 0x1000UL,
    slots=[(0x118, 0x1234UL), (0x11c, base_b + 0x500UL)],
  )
  let store = unwind_store(
    "MODULE windows x86 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK WIN 0 1040 40 0 0 0 8 10 0 0 0\n",
  )
  let w = synth_walk(d, arch=0, opts=no_scan_options(), store=Some(store))
  assert_eq(w.win_frames, 1)
  assert_eq(w.frames[1].stack_address, Some(sk_stack_low + 0x11cUL))
  assert_true(w.notes.join("\n").contains("alignment probe moved"))
}

///|
test "WIN context FPO skips a stale current-EIP slot and probes again" {
  let base_a = 0x7700_0000UL
  let base_b = 0x7800_0000UL
  let d = synth(
    ip=base_a + 0x1040UL,
    sp=sk_stack_low + 0x100UL,
    fp=0UL,
    arch=0,
    base_a~,
    base_b~,
    code_va=base_a + 0x1000UL,
    slots=[
      (0x118, base_a + 0x1040UL),
      (0x11c, 0x1234UL),
      (0x120, base_b + 0x500UL),
    ],
  )
  let store = unwind_store(
    "MODULE windows x86 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK WIN 0 1040 40 0 0 0 8 10 0 0 0\n",
  )
  let w = synth_walk(d, arch=0, opts=no_scan_options(), store=Some(store))
  assert_eq(w.frames[1].stack_address, Some(sk_stack_low + 0x120UL))
  assert_true(w.notes.join("\n").contains("skipped a stale current-EIP slot"))
}

///|
test "WIN FrameData uses EBP plus four for raSearchStart when aligned" {
  let base_a = 0x7700_0000UL
  let base_b = 0x7800_0000UL
  let d = synth(
    ip=base_a + 0x1040UL,
    sp=sk_stack_low + 0x100UL,
    fp=sk_stack_low + 0x200UL,
    arch=0,
    base_a~,
    base_b~,
    code_va=base_a + 0x1000UL,
    slots=[(0x118, base_a + 0x1010UL), (0x204, base_b + 0x500UL)],
  )
  let program = ".raSearchStart 1 @ $T0 = $T0 ^ $eip = $T0 4 + $esp ="
  let map = match d.memory_map(d.stream_directory()) {
    Some(v) => v
    None => fail("synthetic dump has no memory map")
  }
  let registers = blank_registers()
  set_register(registers, unwind_sp_slot, sk_stack_low + 0x100UL)
  set_register(registers, unwind_fp_slot, sk_stack_low + 0x200UL)
  assert_true(
    d.eval_postfix(
      map,
      registers,
      "x86",
      4U,
      split_ws(program),
      [(".raSearchStart", sk_stack_low + 0x204UL)],
      true,
    )
    is Some(_),
  )
  let store = unwind_store(
    "MODULE windows x86 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK WIN 4 1040 40 0 0 0 0 0 0 1 " +
    program +
    "\n",
  )
  let w = synth_walk(d, arch=0, opts=no_scan_options(), store=Some(store))
  if w.win_frames != 1 {
    fail(w.notes.join("\n"))
  }
  assert_eq(w.frames[1].stack_address, Some(sk_stack_low + 0x204UL))
}

///|
test "WIN cbCalleeParams comes from the previously unwound frame" {
  let base_a = 0x7700_0000UL
  let base_b = 0x7800_0000UL
  let d = synth(
    ip=base_a + 0x1040UL,
    sp=sk_stack_low + 0x100UL,
    fp=0UL,
    arch=0,
    base_a~,
    base_b~,
    code_va=base_a + 0x1000UL,
    slots=[
      (0x100, base_a + 0x1082UL),
      (0x104, base_a + 0x1010UL),
      (0x110, base_b + 0x500UL),
    ],
  )
  let program = ".raSearchStart ^ $eip = .raSearchStart 4 + $esp ="
  let store = unwind_store(
    "MODULE windows x86 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK WIN 4 1040 40 0 0 c 0 0 0 1 " +
    program +
    "\n" +
    "STACK WIN 4 1081 40 0 0 0 0 0 0 1 " +
    program +
    "\n",
  )
  let map = match d.memory_map(d.stream_directory()) {
    Some(v) => v
    None => fail("synthetic dump has no memory map")
  }
  let parsed = match store.loaded[0] {
    (_, sf) => sf
  }
  let second_rules = match symbol_file_unwind_at(parsed, 0x1081UL) {
    Some(v) => v
    None => fail("second WIN rule should cover the recovered caller")
  }
  let second_header = match win_header(second_rules[0]) {
    Some(v) => v
    None => fail("second WIN header should parse")
  }
  let base_second_state = test_unwind_state(sk_stack_low + 0x104UL)
  let second_state : UnwindState = {
    registers: base_second_state.registers,
    ip: base_second_state.ip,
    ip_known: base_second_state.ip_known,
    lookup_ip: base_second_state.lookup_ip,
    sp: base_second_state.sp,
    callee_parameter_size: 12UL,
    cfa_rule: None,
    ra_rule: None,
    register_rules: [],
  }
  assert_eq(
    d.win_ra_search(
      map,
      second_state,
      second_header,
      synth_modules(d),
      sk_stack_low,
      sk_stack_low + 0x400UL,
      false,
      [],
    ),
    Some(sk_stack_low + 0x110UL),
  )
  let second_registers = blank_registers()
  set_register(second_registers, unwind_sp_slot, sk_stack_low + 0x104UL)
  let second_eval = match
    d.eval_postfix(
      map,
      second_registers,
      "x86",
      4U,
      split_ws(program),
      [(".raSearchStart", sk_stack_low + 0x110UL)],
      true,
    ) {
    Some(v) => v
    None => fail("second WIN program should evaluate")
  }
  assert_eq(
    assigned_value(second_eval.assignments, "$eip"),
    Some((base_b + 0x500UL, Some(sk_stack_low + 0x110UL))),
  )
  let w = synth_walk(d, arch=0, opts=no_scan_options(), store=Some(store))
  if w.win_frames != 2 {
    fail(w.notes.join("\n"))
  }
  assert_eq(w.frames[2].stack_address, Some(sk_stack_low + 0x110UL))
  assert_eq(w.frames[2].address, base_b + 0x500UL)
}

///|
test "WIN FrameData wins an overlapping FPO range" {
  let sf = parse_symbol_file(
    "MODULE windows x86 ID name.pdb\n" +
    "STACK WIN 0 1040 40 0 0 0 8 10 0 0 0\n" +
    "STACK WIN 4 1040 40 0 0 0 0 0 0 1 .raSearch ^ $eip = .raSearch 4 + $esp =\n",
  )
  let rules = match symbol_file_unwind_at(sf, 0x1048UL) {
    Some(v) => v
    None => fail("WIN program should cover 0x1048")
  }
  assert_eq(rules.length(), 1)
  assert_eq(win_frame_type(rules[0]), 4UL)
}

///|
test "malformed WIN FrameData overrides FPO and then fails closed" {
  let base_a = 0x7700_0000UL
  let d = synth(
    ip=base_a + 0x1040UL,
    sp=sk_stack_low + 0x100UL,
    fp=0UL,
    arch=0,
    base_a~,
    base_b=0x7800_0000UL,
    code_va=base_a + 0x1000UL,
    slots=[(0x118, 0x7800_0500UL)],
  )
  let store = unwind_store(
    "MODULE windows x86 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK WIN 0 1040 40 0 0 0 8 10 0 0 0\n" +
    "STACK WIN 4 1040 40 0 0 broken 0 0 0 1 " +
    ".raSearch ^ $eip = .raSearch 4 + $esp =\n",
  )
  let parsed = match store.loaded[0] {
    (_, sf) => sf
  }
  assert_eq(parsed.bad_stack_records, 1L)
  let rules = match symbol_file_unwind_at(parsed, 0x1040UL) {
    Some(v) => v
    None => fail("malformed FrameData should remain addressable")
  }
  assert_eq(rules.length(), 1)
  assert_eq(win_frame_type(rules[0]), 4UL)
  assert_true(rules[0].malformed)
  let w = synth_walk(d, arch=0, store=Some(store))
  assert_eq(w.frames.length(), 1)
  assert_eq(w.win_frames, 0)
  assert_eq(w.fp_frames, 0)
  assert_eq(w.scanned_slots, 0L)
  assert_true(
    w.notes.join("\n").contains("malformed STACK WIN record at RVA 0x1040"),
  )
}

///|
test "unsupported and malformed WIN programs stop without heuristic substitution" {
  let base_a = 0x7700_0000UL
  let d64 = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL)
  let win64 = unwind_store(
    "MODULE windows amd64 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK WIN 0 1040 40 0 0 0 8 10 0 0 0\n",
  )
  let w64 = synth_walk(d64, opts=no_scan_options(), store=Some(win64))
  assert_eq(w64.frames.length(), 1)
  assert_true(w64.notes.join("\n").contains("supported only for x86 CONTEXT"))

  let d86 = synth(
    ip=base_a + 0x1040UL,
    sp=sk_stack_low + 0x100UL,
    fp=0UL,
    arch=0,
    base_a~,
    base_b=0x7800_0000UL,
    code_va=base_a + 0x1000UL,
  )
  let malformed = unwind_store(
    "MODULE windows x86 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK WIN 4 1040 40 0 0 0 0 0 0 0 0\n",
  )
  let w86 = synth_walk(
    d86,
    arch=0,
    opts=no_scan_options(),
    store=Some(malformed),
  )
  assert_eq(w86.frames.length(), 1)
  assert_true(w86.notes.join("\n").contains("FrameData has no program string"))
}

///|
test "deterministic frame caps count direct-register callers too" {
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL, slots=[
    (0x118, sk_mod_a + 0x1040UL),
    (0x128, sk_mod_a + 0x1040UL),
  ])
  let store = unwind_store(
    "MODULE windows amd64 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp 16 + .ra: .cfa 8 + ^\n",
  )
  let opts : StackWalkOptions = {
    max_frames: 1,
    max_scan_bytes: 4096L,
    scan: false,
  }
  let w = synth_walk(d, opts~, store=Some(store))
  assert_eq(w.frames.length(), 2)
  assert_eq(w.cfi_frames, 1)
  assert_true(
    w.notes.join("\n").contains("deterministic unwind truncated at 1 frames"),
  )
}

///|
test "a recovered address below four KiB ends deterministic unwinding" {
  let d = synth(ip=sk_mod_a + 0x1040UL, sp=sk_stack_low + 0x100UL, fp=0UL)
  let store = unwind_store(
    "MODULE windows amd64 " +
    sk_id_a +
    " ntdll.pdb\n" +
    "STACK CFI INIT 1000 100 .cfa: $rsp 16 + .ra: 4095\n",
  )
  let w = synth_walk(d, opts=no_scan_options(), store=Some(store))
  assert_eq(w.frames.length(), 1)
  assert_true(w.notes.join("\n").contains("below 4 KiB"))
}
