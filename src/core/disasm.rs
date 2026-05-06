use capstone::arch::x86::{X86OpMem, X86Operand, X86OperandType, X86Reg};
use capstone::arch::{BuildsCapstone, BuildsCapstoneSyntax, DetailsArchInsn};
use capstone::{Capstone, Insn};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86,
    X64,
    Arm,
    Arm64,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct Instruction {
    pub address: u64,
    pub size: u8,
    pub mnemonic: String,
    pub op_str: String,
    pub kind: InstructionKind,
    pub direct_target: Option<u64>,
    pub indirect_candidate: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstructionKind {
    Other,
    Call,
    CallIndirect,
    JumpConditional,
    JumpUnconditional,
    JumpIndirect,
    Return,
}

impl InstructionKind {
    pub fn is_terminator(self) -> bool {
        matches!(
            self,
            InstructionKind::JumpConditional
                | InstructionKind::JumpUnconditional
                | InstructionKind::JumpIndirect
                | InstructionKind::Return
        )
    }
}

impl Instruction {
    pub fn branch_target(&self) -> Option<u64> {
        self.direct_target
            .or_else(|| parse_hex_target(&self.op_str))
    }

    pub fn indirect_candidate(&self) -> Option<u64> {
        self.indirect_candidate
    }
}

pub trait Disassembler {
    fn arch(&self) -> Arch;
    fn disassemble(&self, code: &[u8], base: u64) -> Vec<Instruction>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisasmBackend {
    Auto,
    Real,
    Stub,
}

#[derive(Debug)]
pub struct RealDisassembler {
    cs: Capstone,
}

impl RealDisassembler {
    pub fn new_x64() -> Result<Self, String> {
        let cs = Capstone::new()
            .x86()
            .mode(capstone::arch::x86::ArchMode::Mode64)
            .syntax(capstone::arch::x86::ArchSyntax::Intel)
            .detail(true)
            .build()
            .map_err(|e| format!("capstone init failed: {e}"))?;
        Ok(Self { cs })
    }
}

impl Disassembler for RealDisassembler {
    fn arch(&self) -> Arch {
        Arch::X64
    }

    fn disassemble(&self, code: &[u8], base: u64) -> Vec<Instruction> {
        const MAX_DECODED_INSNS: usize = 1024;
        if let Ok(insns) = self.cs.disasm_all(code, base) {
            return insns
                .iter()
                .take(MAX_DECODED_INSNS)
                .map(|insn| map_capstone_insn(&self.cs, insn))
                .collect();
        }

        // Best-effort decoding for malformed/obfuscated buffers: decode by windows.
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < code.len() && out.len() < MAX_DECODED_INSNS {
            let end = (off + 64).min(code.len());
            if let Ok(insns) = self.cs.disasm_all(&code[off..end], base + off as u64) {
                if insns.is_empty() {
                    off += 1;
                    continue;
                }
                let mut advanced = 0usize;
                for insn in insns.iter() {
                    let len = insn.bytes().len().max(1);
                    advanced += len;
                    out.push(map_capstone_insn(&self.cs, insn));
                }
                off += advanced.max(1);
            } else {
                off += 1;
            }
        }
        out
    }
}

#[derive(Debug, Default)]
pub struct StubDisassembler;

impl Disassembler for StubDisassembler {
    fn arch(&self) -> Arch {
        Arch::Unknown
    }

    fn disassemble(&self, code: &[u8], base: u64) -> Vec<Instruction> {
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < code.len() && out.len() < 256 {
            let b = code[i];
            let addr = base + i as u64;
            let (size, mnemonic, op_str, kind) = match b {
                0xC3 => (1, "ret".to_string(), String::new(), InstructionKind::Return),
                0x90 => (1, "nop".to_string(), String::new(), InstructionKind::Other),
                0x3D if i + 4 < code.len() => {
                    let imm =
                        u32::from_le_bytes([code[i + 1], code[i + 2], code[i + 3], code[i + 4]]);
                    (
                        5,
                        "cmp".to_string(),
                        format!("eax, 0x{imm:x}"),
                        InstructionKind::Other,
                    )
                }
                0xE8 if i + 4 < code.len() => {
                    let rel =
                        i32::from_le_bytes([code[i + 1], code[i + 2], code[i + 3], code[i + 4]]);
                    let target = (addr as i64 + 5 + rel as i64) as u64;
                    (
                        5,
                        "call".to_string(),
                        format!("0x{target:x}"),
                        InstructionKind::Call,
                    )
                }
                0xE9 if i + 4 < code.len() => {
                    let rel =
                        i32::from_le_bytes([code[i + 1], code[i + 2], code[i + 3], code[i + 4]]);
                    let target = (addr as i64 + 5 + rel as i64) as u64;
                    (
                        5,
                        "jmp".to_string(),
                        format!("0x{target:x}"),
                        InstructionKind::JumpUnconditional,
                    )
                }
                0xEB if i + 1 < code.len() => {
                    let rel = code[i + 1] as i8;
                    let target = (addr as i64 + 2 + rel as i64) as u64;
                    (
                        2,
                        "jmp".to_string(),
                        format!("0x{target:x}"),
                        InstructionKind::JumpUnconditional,
                    )
                }
                0x70..=0x7F if i + 1 < code.len() => {
                    let rel = code[i + 1] as i8;
                    let target = (addr as i64 + 2 + rel as i64) as u64;
                    let cc = map_jcc(b & 0x0F);
                    (
                        2,
                        cc.to_string(),
                        format!("0x{target:x}"),
                        InstructionKind::JumpConditional,
                    )
                }
                0x0F if i + 5 < code.len() && (0x80..=0x8F).contains(&code[i + 1]) => {
                    let rel =
                        i32::from_le_bytes([code[i + 2], code[i + 3], code[i + 4], code[i + 5]]);
                    let target = (addr as i64 + 6 + rel as i64) as u64;
                    let cc = map_jcc(code[i + 1] & 0x0F);
                    (
                        6,
                        cc.to_string(),
                        format!("0x{target:x}"),
                        InstructionKind::JumpConditional,
                    )
                }
                _ => (
                    1,
                    "db".to_string(),
                    format!("0x{b:02x}"),
                    InstructionKind::Other,
                ),
            };

            let direct_target = match kind {
                InstructionKind::Call
                | InstructionKind::JumpConditional
                | InstructionKind::JumpUnconditional => parse_hex_target(&op_str),
                _ => None,
            };
            out.push(Instruction {
                address: addr,
                size,
                mnemonic,
                op_str,
                kind,
                direct_target,
                indirect_candidate: None,
            });
            i += size as usize;
        }
        out
    }
}

pub fn default_disassembler() -> Box<dyn Disassembler> {
    build_disassembler(DisasmBackend::Auto)
}

pub fn build_disassembler(backend: DisasmBackend) -> Box<dyn Disassembler> {
    match backend {
        DisasmBackend::Stub => Box::new(StubDisassembler),
        DisasmBackend::Real => match RealDisassembler::new_x64() {
            Ok(real) => Box::new(real),
            Err(_) => Box::new(StubDisassembler),
        },
        DisasmBackend::Auto => match RealDisassembler::new_x64() {
            Ok(real) => Box::new(real),
            Err(_) => Box::new(StubDisassembler),
        },
    }
}

pub fn parse_backend(s: &str) -> Option<DisasmBackend> {
    match s {
        "auto" => Some(DisasmBackend::Auto),
        "real" => Some(DisasmBackend::Real),
        "stub" => Some(DisasmBackend::Stub),
        _ => None,
    }
}

fn parse_hex_target(op: &str) -> Option<u64> {
    let hex = op.strip_prefix("0x")?;
    u64::from_str_radix(hex, 16).ok()
}

fn map_capstone_insn(cs: &Capstone, insn: &Insn) -> Instruction {
    let mnemonic = insn.mnemonic().unwrap_or("db").to_string();
    let op_str = insn.op_str().unwrap_or("").to_string();
    let mut kind = classify_kind_with_operands(&mnemonic, &op_str);
    let mut direct_target = parse_hex_target(&op_str);
    let mut indirect_candidate = None;

    if let Ok(detail) = cs.insn_detail(insn)
        && let Some(x86) = detail.arch_detail().x86()
    {
        let ops: Vec<X86Operand> = x86.operands().collect();
        if let Some(first) = ops.first() {
            match first.op_type {
                X86OperandType::Imm(imm) => {
                    if matches!(
                        kind,
                        InstructionKind::Call
                            | InstructionKind::JumpConditional
                            | InstructionKind::JumpUnconditional
                    ) {
                        direct_target = Some(imm as u64);
                    }
                }
                X86OperandType::Mem(mem) => {
                    if kind == InstructionKind::Call {
                        kind = InstructionKind::CallIndirect;
                    } else if kind == InstructionKind::JumpUnconditional {
                        kind = InstructionKind::JumpIndirect;
                    }
                    indirect_candidate = mem_candidate_from_x86(insn, &mem);
                    direct_target = None;
                }
                X86OperandType::Reg(_) => {
                    if kind == InstructionKind::Call {
                        kind = InstructionKind::CallIndirect;
                        direct_target = None;
                    } else if kind == InstructionKind::JumpUnconditional {
                        kind = InstructionKind::JumpIndirect;
                        direct_target = None;
                    }
                }
                X86OperandType::Invalid => {}
            }
        }
    }

    Instruction {
        address: insn.address(),
        size: insn.bytes().len() as u8,
        mnemonic,
        op_str,
        kind,
        direct_target,
        indirect_candidate,
    }
}

fn mem_candidate_from_x86(insn: &Insn, mem: &X86OpMem) -> Option<u64> {
    let disp = mem.disp();
    let base = mem.base().0;
    let index = mem.index().0;
    let scale = mem.scale();
    let rip = X86Reg::X86_REG_RIP as u16;
    let invalid = X86Reg::X86_REG_INVALID as u16;
    if base == rip {
        let next = insn.address() + insn.bytes().len() as u64;
        return Some(if disp >= 0 {
            next.wrapping_add(disp as u64)
        } else {
            next.wrapping_sub((-disp) as u64)
        });
    }
    if base == invalid && disp >= 0 {
        return Some(disp as u64);
    }
    // Heuristic: index*scale+disp forms are frequently switch/jump table lookups.
    if index != invalid && scale > 1 && disp >= 0 {
        return Some(disp as u64);
    }
    None
}

fn classify_kind(mnemonic: &str) -> InstructionKind {
    if mnemonic == "ret" || mnemonic == "retq" {
        return InstructionKind::Return;
    }
    if mnemonic == "call" {
        return InstructionKind::Call;
    }
    if mnemonic == "jmp" {
        return InstructionKind::JumpUnconditional;
    }
    if mnemonic.starts_with('j') {
        return InstructionKind::JumpConditional;
    }
    InstructionKind::Other
}

fn classify_kind_with_operands(mnemonic: &str, op_str: &str) -> InstructionKind {
    match classify_kind(mnemonic) {
        InstructionKind::Call => {
            if parse_hex_target(op_str).is_some() {
                InstructionKind::Call
            } else {
                InstructionKind::CallIndirect
            }
        }
        InstructionKind::JumpUnconditional => {
            if parse_hex_target(op_str).is_some() {
                InstructionKind::JumpUnconditional
            } else {
                InstructionKind::JumpIndirect
            }
        }
        k => k,
    }
}

fn map_jcc(cc: u8) -> &'static str {
    match cc {
        0x4 => "je",
        0x5 => "jne",
        0xC => "jl",
        0xD => "jge",
        0xE => "jle",
        0xF => "jg",
        _ => "jcc",
    }
}

#[cfg(test)]
mod tests {
    use super::{Disassembler, InstructionKind, RealDisassembler, StubDisassembler};

    #[test]
    fn decodes_basic_control_flow_opcodes() {
        let dis = StubDisassembler;
        let code = [0x90, 0x75, 0x02, 0xEB, 0x01, 0xC3];
        let ins = dis.disassemble(&code, 0x1000);
        assert!(ins.iter().any(|i| i.mnemonic == "jne"));
        assert!(ins.iter().any(|i| i.mnemonic == "jmp"));
        assert!(ins.iter().any(|i| i.mnemonic == "ret"));
    }

    #[test]
    fn decodes_cmp_eax_imm32() {
        let dis = StubDisassembler;
        let code = [0x3D, 0x01, 0x00, 0x00, 0x00];
        let ins = dis.disassemble(&code, 0x1000);
        assert_eq!(ins[0].mnemonic, "cmp");
        assert_eq!(ins[0].op_str, "eax, 0x1");
    }

    #[test]
    fn decodes_more_conditional_jumps() {
        let dis = StubDisassembler;
        let code = [0x74, 0x01, 0x75, 0x01, 0x7F, 0x01, 0x7C, 0x01];
        let ins = dis.disassemble(&code, 0x1000);
        assert!(ins.iter().any(|i| i.mnemonic == "je"));
        assert!(ins.iter().any(|i| i.mnemonic == "jne"));
        assert!(ins.iter().any(|i| i.mnemonic == "jg"));
        assert!(ins.iter().any(|i| i.mnemonic == "jl"));
    }

    #[test]
    fn real_disassembler_smoke() {
        let real = RealDisassembler::new_x64().expect("capstone init");
        let code = [0x90, 0xE8, 0, 0, 0, 0, 0x75, 0x02, 0xEB, 0x01, 0xC3];
        let ins = real.disassemble(&code, 0x1000);
        assert!(!ins.is_empty());
        assert!(ins.iter().any(|i| i.mnemonic == "call"));
        assert!(ins.iter().any(|i| i.kind.is_terminator()));
    }

    #[test]
    fn classifies_indirect_jump_and_call() {
        let real = RealDisassembler::new_x64().expect("capstone init");
        let code = [0xFF, 0xD0, 0xFF, 0xE0];
        let ins = real.disassemble(&code, 0x1000);
        assert!(ins.iter().any(|i| i.kind == InstructionKind::CallIndirect));
        assert!(ins.iter().any(|i| i.kind == InstructionKind::JumpIndirect));
    }

    #[test]
    fn extracts_direct_target_from_detail() {
        let real = RealDisassembler::new_x64().expect("capstone init");
        let code = [0xE8, 0x00, 0x00, 0x00, 0x00];
        let ins = real.disassemble(&code, 0x1000);
        assert_eq!(ins[0].kind, InstructionKind::Call);
        assert_eq!(ins[0].direct_target, Some(0x1005));
    }

    #[test]
    fn extracts_indirect_candidate_from_detail() {
        let real = RealDisassembler::new_x64().expect("capstone init");
        let code = [0xFF, 0x15, 0x00, 0x00, 0x00, 0x00]; // call qword ptr [rip]
        let ins = real.disassemble(&code, 0x1000);
        assert_eq!(ins[0].kind, InstructionKind::CallIndirect);
        assert_eq!(ins[0].indirect_candidate, Some(0x1006));
    }

    #[test]
    fn extracts_candidate_for_index_scale_indirect_jump() {
        let real = RealDisassembler::new_x64().expect("capstone init");
        // jmp qword ptr [rbx + rax*8 + 0x20]
        let code = [0xFF, 0x64, 0xC3, 0x20];
        let ins = real.disassemble(&code, 0x1000);
        assert_eq!(ins[0].kind, InstructionKind::JumpIndirect);
        assert_eq!(ins[0].indirect_candidate, Some(0x20));
    }
}
