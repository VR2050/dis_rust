use crate::core::disasm::Instruction;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceSpan {
    pub address: u64,
    pub size: u8,
}

impl SourceSpan {
    pub fn from_instruction(ins: &Instruction) -> Self {
        Self {
            address: ins.address,
            size: ins.size,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrType {
    Unknown,
    Bool,
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
    Ptr(Box<IrType>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrBinOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrUnaryOp {
    Not,
    Neg,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrExpr {
    Const {
        value: i64,
        width: u8,
    },
    Reg(String),
    Stack {
        base: String,
        offset: i64,
    },
    Mem {
        addr: Box<IrExpr>,
        size: Option<u8>,
    },
    BinOp {
        op: IrBinOp,
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
    },
    UnaryOp {
        op: IrUnaryOp,
        expr: Box<IrExpr>,
    },
    Call {
        target: String,
        args: Vec<IrExpr>,
    },
    Cast {
        ty: IrType,
        expr: Box<IrExpr>,
    },
    Unknown(String),
}

impl IrExpr {
    pub fn bin(op: IrBinOp, lhs: IrExpr, rhs: IrExpr) -> Self {
        Self::BinOp {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        }
    }

    pub fn zero(width: u8) -> Self {
        Self::Const { value: 0, width }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagUpdateKind {
    Cmp,
    Test,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrStmtKind {
    Assign {
        dst: IrExpr,
        src: IrExpr,
    },
    Store {
        addr: IrExpr,
        value: IrExpr,
    },
    Call {
        target: String,
        args: Vec<IrExpr>,
        ret: Option<IrExpr>,
    },
    Return {
        value: Option<IrExpr>,
    },
    FlagUpdate {
        kind: FlagUpdateKind,
        lhs: IrExpr,
        rhs: IrExpr,
    },
    Comment(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrStmt {
    pub span: SourceSpan,
    pub kind: IrStmtKind,
}

#[derive(Debug, Clone)]
pub struct IrFunctionV2 {
    pub name: String,
    pub blocks: Vec<IrBlockV2>,
}

#[derive(Debug, Clone)]
pub struct IrBlockV2 {
    pub label: String,
    pub start: u64,
    pub stmts: Vec<IrStmt>,
    pub term: IrTerminatorV2,
}

#[derive(Debug, Clone)]
pub struct IrTerminatorV2 {
    pub span: SourceSpan,
    pub kind: IrTerminator,
}

#[derive(Debug, Clone)]
pub struct IrFunction {
    pub name: String,
    pub blocks: Vec<IrBlock>,
}

#[derive(Debug, Clone)]
pub struct IrBlock {
    pub label: String,
    pub start: u64,
    pub ops: Vec<IrOp>,
    pub term: IrTerminator,
}

#[derive(Debug, Clone)]
pub enum IrOp {
    Assign { dst: String, src: String },
    Cmp { lhs: String, rhs: String },
    Test { lhs: String, rhs: String },
    Call { target: String },
    Raw(String),
}

#[derive(Debug, Clone)]
pub enum IrTerminator {
    Fallthrough {
        next: Option<String>,
    },
    Jump {
        target: String,
    },
    Branch {
        cond: String,
        cond_expr: Option<IrExpr>,
        then_tgt: String,
        else_tgt: Option<String>,
    },
    Return,
}

pub fn lift_to_stub_ir(name: &str, instructions: &[Instruction]) -> IrFunction {
    if instructions.is_empty() {
        return IrFunction {
            name: name.to_string(),
            blocks: Vec::new(),
        };
    }

    let boundaries = collect_block_boundaries(instructions);
    let mut blocks = Vec::new();
    for (idx, &start_idx) in boundaries.iter().enumerate() {
        let end_idx = boundaries
            .get(idx + 1)
            .copied()
            .unwrap_or(instructions.len());
        let slice = &instructions[start_idx..end_idx];
        if slice.is_empty() {
            continue;
        }

        let mut ops = Vec::new();
        for ins in &slice[..slice.len().saturating_sub(1)] {
            ops.push(map_ir_op(ins));
        }
        let (term, last_is_op) = map_terminator(slice.last().expect("non-empty slice"), slice);
        if last_is_op {
            ops.push(map_ir_op(slice.last().expect("non-empty slice")));
        }
        blocks.push(IrBlock {
            label: format!("bb_{:x}", slice[0].address),
            start: slice[0].address,
            ops,
            term,
        });
    }

    let labels: Vec<String> = blocks.iter().map(|b| b.label.clone()).collect();
    for i in 0..blocks.len() {
        let next = labels.get(i + 1).cloned();
        if let IrTerminator::Fallthrough { next: n } = &mut blocks[i].term {
            *n = next.clone();
        }
        if let IrTerminator::Branch {
            cond: _,
            cond_expr: _,
            then_tgt: _,
            else_tgt,
        } = &mut blocks[i].term
            && else_tgt.is_none()
        {
            *else_tgt = next;
        }
    }

    IrFunction {
        name: name.to_string(),
        blocks,
    }
}

pub fn lift_to_ir_v2(name: &str, instructions: &[Instruction]) -> IrFunctionV2 {
    if instructions.is_empty() {
        return IrFunctionV2 {
            name: name.to_string(),
            blocks: Vec::new(),
        };
    }

    let boundaries = collect_block_boundaries(instructions);
    let mut blocks = Vec::new();
    for (idx, &start_idx) in boundaries.iter().enumerate() {
        let end_idx = boundaries
            .get(idx + 1)
            .copied()
            .unwrap_or(instructions.len());
        let slice = &instructions[start_idx..end_idx];
        if slice.is_empty() {
            continue;
        }

        let mut stmts = Vec::new();
        for ins in &slice[..slice.len().saturating_sub(1)] {
            stmts.push(map_ir_stmt(ins));
        }
        let last = slice.last().expect("non-empty slice");
        let (term, last_is_op) = map_terminator(last, slice);
        if last_is_op {
            stmts.push(map_ir_stmt(last));
        }
        blocks.push(IrBlockV2 {
            label: format!("bb_{:x}", slice[0].address),
            start: slice[0].address,
            stmts,
            term: IrTerminatorV2 {
                span: SourceSpan::from_instruction(last),
                kind: term,
            },
        });
    }

    let labels: Vec<String> = blocks.iter().map(|b| b.label.clone()).collect();
    for i in 0..blocks.len() {
        let next = labels.get(i + 1).cloned();
        if let IrTerminator::Fallthrough { next: n } = &mut blocks[i].term.kind {
            *n = next.clone();
        }
        if let IrTerminator::Branch {
            cond: _,
            cond_expr: _,
            then_tgt: _,
            else_tgt,
        } = &mut blocks[i].term.kind
            && else_tgt.is_none()
        {
            *else_tgt = next;
        }
    }

    IrFunctionV2 {
        name: name.to_string(),
        blocks,
    }
}

fn collect_block_boundaries(ins: &[Instruction]) -> Vec<usize> {
    let mut out = vec![0usize];
    for (i, item) in ins.iter().enumerate() {
        let m = item.mnemonic.as_str();
        if is_terminator(m) && i + 1 < ins.len() {
            out.push(i + 1);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn is_terminator(mnemonic: &str) -> bool {
    mnemonic == "ret" || mnemonic == "jmp" || mnemonic.starts_with('j')
}

fn map_ir_op(ins: &Instruction) -> IrOp {
    match ins.mnemonic.as_str() {
        "call" => IrOp::Call {
            target: ins.op_str.clone(),
        },
        "mov" => IrOp::Assign {
            dst: "tmp".to_string(),
            src: ins.op_str.clone(),
        },
        "cmp" => {
            let (lhs, rhs) = split_operands(&ins.op_str);
            IrOp::Cmp { lhs, rhs }
        }
        "test" => {
            let (lhs, rhs) = split_operands(&ins.op_str);
            IrOp::Test { lhs, rhs }
        }
        _ => IrOp::Raw(if ins.op_str.is_empty() {
            ins.mnemonic.clone()
        } else {
            format!("{} {}", ins.mnemonic, ins.op_str)
        }),
    }
}

fn map_ir_stmt(ins: &Instruction) -> IrStmt {
    let span = SourceSpan::from_instruction(ins);
    let kind = match ins.mnemonic.as_str() {
        "mov" => {
            let (dst, src) = split_operands(&ins.op_str);
            IrStmtKind::Assign {
                dst: parse_operand_expr(&dst),
                src: parse_operand_expr(&src),
            }
        }
        "cmp" => {
            let (lhs, rhs) = split_operands(&ins.op_str);
            IrStmtKind::FlagUpdate {
                kind: FlagUpdateKind::Cmp,
                lhs: parse_operand_expr(&lhs),
                rhs: parse_operand_expr(&rhs),
            }
        }
        "test" => {
            let (lhs, rhs) = split_operands(&ins.op_str);
            IrStmtKind::FlagUpdate {
                kind: FlagUpdateKind::Test,
                lhs: parse_operand_expr(&lhs),
                rhs: parse_operand_expr(&rhs),
            }
        }
        "call" => IrStmtKind::Call {
            target: ins.op_str.clone(),
            args: Vec::new(),
            ret: Some(IrExpr::Reg("rax".to_string())),
        },
        "ret" | "retq" => IrStmtKind::Return { value: None },
        _ => IrStmtKind::Comment(raw_instruction(ins)),
    };
    IrStmt { span, kind }
}

fn map_terminator(last: &Instruction, slice: &[Instruction]) -> (IrTerminator, bool) {
    let mn = last.mnemonic.as_str();
    if mn == "ret" {
        return (IrTerminator::Return, false);
    }
    if mn == "jmp" {
        return (
            IrTerminator::Jump {
                target: label_from_op(&last.op_str),
            },
            false,
        );
    }
    if mn.starts_with('j') {
        return (
            IrTerminator::Branch {
                cond: mn.to_string(),
                cond_expr: branch_condition_expr(mn, slice),
                then_tgt: label_from_op(&last.op_str),
                else_tgt: None,
            },
            false,
        );
    }
    let _ = slice;
    (IrTerminator::Fallthrough { next: None }, true)
}

fn branch_condition_expr(cond: &str, slice: &[Instruction]) -> Option<IrExpr> {
    let last_flag = slice.iter().rev().skip(1).find(|ins| {
        let mn = ins.mnemonic.as_str();
        mn == "cmp" || mn == "test"
    })?;
    let (lhs, rhs) = split_operands(&last_flag.op_str);
    match last_flag.mnemonic.as_str() {
        "cmp" => cmp_condition_expr(cond, parse_operand_expr(&lhs), parse_operand_expr(&rhs)),
        "test" => test_condition_expr(cond, parse_operand_expr(&lhs), parse_operand_expr(&rhs)),
        _ => None,
    }
}

fn cmp_condition_expr(cond: &str, lhs: IrExpr, rhs: IrExpr) -> Option<IrExpr> {
    let op = match cond {
        "jz" | "je" => IrBinOp::Eq,
        "jnz" | "jne" => IrBinOp::Ne,
        "jg" | "ja" => IrBinOp::Gt,
        "jge" | "jae" => IrBinOp::Ge,
        "jl" | "jb" => IrBinOp::Lt,
        "jle" | "jbe" => IrBinOp::Le,
        _ => return None,
    };
    Some(IrExpr::bin(op, lhs, rhs))
}

fn test_condition_expr(cond: &str, lhs: IrExpr, rhs: IrExpr) -> Option<IrExpr> {
    let tested = if lhs == rhs {
        lhs
    } else {
        IrExpr::bin(IrBinOp::And, lhs, rhs)
    };
    match cond {
        "jz" | "je" => Some(IrExpr::bin(IrBinOp::Eq, tested, IrExpr::zero(64))),
        "jnz" | "jne" => Some(IrExpr::bin(IrBinOp::Ne, tested, IrExpr::zero(64))),
        _ => None,
    }
}

fn label_from_op(op: &str) -> String {
    if let Some(hex) = op.strip_prefix("0x") {
        return format!("bb_{hex}");
    }
    format!("bb_{}", op.replace(' ', "_"))
}

fn parse_operand_expr(op: &str) -> IrExpr {
    let op = op.trim();
    if op.is_empty() {
        return IrExpr::Unknown("empty".to_string());
    }
    if let Some((size, inner)) = parse_memory_operand(op) {
        return IrExpr::Mem {
            addr: Box::new(parse_address_expr(inner)),
            size,
        };
    }
    if let Some(value) = parse_int_literal(op) {
        return IrExpr::Const { value, width: 64 };
    }
    if is_register_operand(op) {
        return IrExpr::Reg(op.to_ascii_lowercase());
    }
    IrExpr::Unknown(op.to_string())
}

fn parse_memory_operand(op: &str) -> Option<(Option<u8>, &str)> {
    let open = op.find('[')?;
    let close = op.rfind(']')?;
    if close <= open {
        return None;
    }
    let prefix = op[..open].trim().to_ascii_lowercase();
    let size = if prefix.contains("byte ptr") {
        Some(1)
    } else if prefix.contains("word ptr")
        && !prefix.contains("dword ptr")
        && !prefix.contains("qword ptr")
    {
        Some(2)
    } else if prefix.contains("dword ptr") {
        Some(4)
    } else if prefix.contains("qword ptr") {
        Some(8)
    } else {
        None
    };
    Some((size, op[(open + 1)..close].trim()))
}

fn parse_address_expr(addr: &str) -> IrExpr {
    let normalized = addr.replace(" + ", "+").replace(" - ", "-");
    for base in ["rbp", "rsp"] {
        if normalized == base {
            return IrExpr::Stack {
                base: base.to_string(),
                offset: 0,
            };
        }
        if let Some(raw_off) = normalized.strip_prefix(&format!("{base}+"))
            && let Some(offset) = parse_int_literal(raw_off)
        {
            return IrExpr::Stack {
                base: base.to_string(),
                offset,
            };
        }
        if let Some(raw_off) = normalized.strip_prefix(&format!("{base}-"))
            && let Some(offset) = parse_int_literal(raw_off)
        {
            return IrExpr::Stack {
                base: base.to_string(),
                offset: -offset,
            };
        }
    }
    IrExpr::Unknown(addr.to_string())
}

fn parse_int_literal(s: &str) -> Option<i64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x") {
        return i64::from_str_radix(hex, 16).ok();
    }
    if let Some(hex) = s.strip_prefix("-0x") {
        return i64::from_str_radix(hex, 16).ok().map(|v| -v);
    }
    s.parse::<i64>().ok()
}

fn is_register_operand(op: &str) -> bool {
    matches!(
        op.to_ascii_lowercase().as_str(),
        "rax"
            | "eax"
            | "ax"
            | "al"
            | "ah"
            | "rbx"
            | "ebx"
            | "bx"
            | "bl"
            | "bh"
            | "rcx"
            | "ecx"
            | "cx"
            | "cl"
            | "ch"
            | "rdx"
            | "edx"
            | "dx"
            | "dl"
            | "dh"
            | "rsi"
            | "esi"
            | "si"
            | "sil"
            | "rdi"
            | "edi"
            | "di"
            | "dil"
            | "rbp"
            | "ebp"
            | "bp"
            | "bpl"
            | "rsp"
            | "esp"
            | "sp"
            | "spl"
            | "r8"
            | "r8d"
            | "r8w"
            | "r8b"
            | "r9"
            | "r9d"
            | "r9w"
            | "r9b"
            | "r10"
            | "r10d"
            | "r10w"
            | "r10b"
            | "r11"
            | "r11d"
            | "r11w"
            | "r11b"
            | "r12"
            | "r12d"
            | "r12w"
            | "r12b"
            | "r13"
            | "r13d"
            | "r13w"
            | "r13b"
            | "r14"
            | "r14d"
            | "r14w"
            | "r14b"
            | "r15"
            | "r15d"
            | "r15w"
            | "r15b"
            | "rip"
    )
}

fn raw_instruction(ins: &Instruction) -> String {
    if ins.op_str.is_empty() {
        ins.mnemonic.clone()
    } else {
        format!("{} {}", ins.mnemonic, ins.op_str)
    }
}

fn split_operands(op_str: &str) -> (String, String) {
    let mut it = op_str.splitn(2, ',').map(str::trim);
    let lhs = it.next().unwrap_or("lhs").to_string();
    let rhs = it.next().unwrap_or("rhs").to_string();
    (lhs, rhs)
}

#[cfg(test)]
mod tests {
    use crate::core::disasm::{Disassembler, StubDisassembler};

    use super::{
        FlagUpdateKind, IrBinOp, IrExpr, IrOp, IrStmtKind, IrTerminator, lift_to_ir_v2,
        lift_to_stub_ir,
    };

    #[test]
    fn builds_multiple_blocks_for_branching() {
        let dis = StubDisassembler;
        let code = [0x90, 0x75, 0x02, 0x90, 0xC3];
        let ins = dis.disassemble(&code, 0x1000);
        let ir = lift_to_stub_ir("entry", &ins);
        assert!(ir.blocks.len() >= 2);
    }

    #[test]
    fn lifts_cmp_into_semantic_ir_op() {
        let dis = StubDisassembler;
        let code = [0x3D, 0x01, 0x00, 0x00, 0x00, 0x75, 0x02, 0xC3];
        let ins = dis.disassemble(&code, 0x1000);
        let ir = lift_to_stub_ir("entry", &ins);
        let has_cmp = ir.blocks.iter().any(|b| {
            b.ops
                .iter()
                .any(|op| matches!(op, IrOp::Cmp { lhs, rhs } if lhs == "eax" && rhs == "0x1"))
        });
        assert!(has_cmp);
    }

    #[test]
    fn branch_keeps_structured_cmp_condition() {
        let dis = StubDisassembler;
        let code = [0x3D, 0x01, 0x00, 0x00, 0x00, 0x75, 0x02, 0xC3];
        let ins = dis.disassemble(&code, 0x1000);
        let ir = lift_to_stub_ir("entry", &ins);
        let IrTerminator::Branch {
            cond_expr: Some(IrExpr::BinOp { op, lhs, rhs }),
            ..
        } = &ir.blocks[0].term
        else {
            panic!("expected structured branch expression");
        };
        assert_eq!(*op, IrBinOp::Ne);
        assert_eq!(**lhs, IrExpr::Reg("eax".to_string()));
        assert_eq!(
            **rhs,
            IrExpr::Const {
                value: 1,
                width: 64
            }
        );
    }

    #[test]
    fn v2_lifter_preserves_stmt_source_and_flag_update() {
        let dis = StubDisassembler;
        let code = [0x3D, 0x01, 0x00, 0x00, 0x00, 0x75, 0x02, 0xC3];
        let ins = dis.disassemble(&code, 0x1000);
        let ir = lift_to_ir_v2("entry", &ins);
        let stmt = &ir.blocks[0].stmts[0];
        assert_eq!(stmt.span.address, 0x1000);
        assert_eq!(stmt.span.size, 5);
        assert!(matches!(
            &stmt.kind,
            IrStmtKind::FlagUpdate {
                kind: FlagUpdateKind::Cmp,
                lhs: IrExpr::Reg(lhs),
                rhs: IrExpr::Const { value: 1, .. },
            } if lhs == "eax"
        ));
        assert_eq!(ir.blocks[0].term.span.address, 0x1005);
    }
}
