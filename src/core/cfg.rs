use std::collections::{BTreeMap, BTreeSet};

use crate::core::disasm::{Instruction, InstructionKind};

#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub instructions: Vec<Instruction>,
    pub successors: Vec<u64>,
    pub indirect_candidates: Vec<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct ControlFlowGraph {
    pub entry: u64,
    pub blocks: BTreeMap<u64, BasicBlock>,
}

pub fn build_cfg(instructions: &[Instruction], entry: u64) -> ControlFlowGraph {
    if instructions.is_empty() {
        return ControlFlowGraph {
            entry,
            blocks: BTreeMap::new(),
        };
    }

    let addr_to_idx: BTreeMap<u64, usize> = instructions
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.address, i))
        .collect();
    let mut starts = BTreeSet::new();
    starts.insert(instructions[0].address);
    for (i, ins) in instructions.iter().enumerate() {
        if let Some(tgt) = ins.branch_target() {
            starts.insert(tgt);
        }
        if ins.kind.is_terminator() && i + 1 < instructions.len() {
            starts.insert(instructions[i + 1].address);
        }
    }

    let starts: Vec<u64> = starts.into_iter().collect();
    let mut blocks = BTreeMap::new();

    for (idx, start) in starts.iter().enumerate() {
        let start_idx = match addr_to_idx.get(start) {
            Some(i) => *i,
            None => continue,
        };
        let end_addr_exclusive = starts.get(idx + 1).copied();
        let mut chunk = Vec::new();
        let mut i = start_idx;
        while i < instructions.len() {
            let ins = instructions[i].clone();
            if let Some(limit) = end_addr_exclusive
                && ins.address >= limit
            {
                break;
            }
            chunk.push(ins.clone());
            if ins.kind.is_terminator() {
                break;
            }
            i += 1;
        }
        if chunk.is_empty() {
            continue;
        }

        let last = chunk.last().expect("non-empty");
        let end = last.address + u64::from(last.size);
        let mut successors = Vec::new();
        let indirect_candidates = infer_indirect_candidates(last);
        match last.kind {
            InstructionKind::JumpConditional => {
                if let Some(tgt) = last.branch_target() {
                    successors.push(tgt);
                }
                if let Some(next) = next_linear_address(last, &addr_to_idx) {
                    successors.push(next);
                }
            }
            InstructionKind::JumpUnconditional => {
                if let Some(tgt) = last.branch_target() {
                    successors.push(tgt);
                }
            }
            InstructionKind::JumpIndirect => {}
            InstructionKind::Return => {}
            _ => {
                if let Some(next) = next_linear_address(last, &addr_to_idx) {
                    successors.push(next);
                }
            }
        }
        successors.sort_unstable();
        successors.dedup();

        blocks.insert(
            *start,
            BasicBlock {
                start: *start,
                end,
                instructions: chunk,
                successors,
                indirect_candidates,
            },
        );
    }

    ControlFlowGraph { entry, blocks }
}

fn next_linear_address(last: &Instruction, addr_to_idx: &BTreeMap<u64, usize>) -> Option<u64> {
    let i = *addr_to_idx.get(&last.address)?;
    let next_i = i + 1;
    addr_to_idx
        .iter()
        .find_map(|(addr, idx)| if *idx == next_i { Some(*addr) } else { None })
}

fn infer_indirect_candidates(ins: &Instruction) -> Vec<u64> {
    if !matches!(
        ins.kind,
        InstructionKind::JumpIndirect | InstructionKind::CallIndirect
    ) {
        return Vec::new();
    }

    if let Some(c) = ins.indirect_candidate() {
        return vec![c];
    }

    let op = ins.op_str.to_ascii_lowercase();
    let mut out = Vec::new();

    if op.contains("rip")
        && let Some(disp) = parse_rip_displacement(&op)
    {
        let next = ins.address + u64::from(ins.size);
        let cand = if disp >= 0 {
            next.wrapping_add(disp as u64)
        } else {
            next.wrapping_sub((-disp) as u64)
        };
        out.push(cand);
    }
    if out.is_empty()
        && let Some(abs) = parse_first_hex(&op)
    {
        out.push(abs);
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn parse_rip_displacement(op: &str) -> Option<i64> {
    let rip_idx = op.find("rip")?;
    let tail = op.get((rip_idx + 3)..)?.trim_start();
    if tail.starts_with(']') {
        return Some(0);
    }
    let mut chars = tail.chars();
    let sign = match chars.next()? {
        '+' => 1i64,
        '-' => -1i64,
        _ => return None,
    };
    let body = chars.as_str().trim_start();
    if let Some(hex) = body.strip_prefix("0x") {
        let digits: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        if digits.is_empty() {
            return None;
        }
        let raw = i64::from_str_radix(&digits, 16).ok()?;
        return Some(sign * raw);
    }
    let digits: String = body.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let raw = digits.parse::<i64>().ok()?;
    Some(sign * raw)
}

fn parse_first_hex(op: &str) -> Option<u64> {
    let idx = op.find("0x")?;
    let hex = op.get((idx + 2)..)?;
    let digits: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if digits.is_empty() {
        return None;
    }
    u64::from_str_radix(&digits, 16).ok()
}

#[cfg(test)]
mod tests {
    use crate::core::cfg::build_cfg;
    use crate::core::disasm::{Disassembler, Instruction, InstructionKind, StubDisassembler};

    #[test]
    fn splits_basic_blocks_for_branches() {
        let dis = StubDisassembler;
        let code = [0x3D, 1, 0, 0, 0, 0x75, 0x02, 0x90, 0xC3];
        let ins = dis.disassemble(&code, 0x1000);
        let cfg = build_cfg(&ins, 0x1000);
        assert!(!cfg.blocks.is_empty());
        assert!(cfg.blocks.len() >= 2);
    }

    #[test]
    fn extracts_rip_relative_indirect_candidate() {
        let ins = vec![Instruction {
            address: 0x1000,
            size: 6,
            mnemonic: "jmp".to_string(),
            op_str: "qword ptr [rip + 0x10]".to_string(),
            kind: InstructionKind::JumpIndirect,
            direct_target: None,
            indirect_candidate: Some(0x1016),
        }];
        let cfg = build_cfg(&ins, 0x1000);
        let first = cfg.blocks.values().next().expect("block");
        assert_eq!(first.indirect_candidates, vec![0x1016]);
    }
}
