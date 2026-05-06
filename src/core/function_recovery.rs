use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use crate::core::cfg::{ControlFlowGraph, build_cfg};
use crate::core::disasm::{Disassembler, Instruction, InstructionKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionSource {
    EntryPoint,
    DirectCallTarget,
    IndirectCallCandidate,
}

#[derive(Debug, Clone)]
pub struct RecoveredFunction {
    pub entry: u64,
    pub source: FunctionSource,
    pub confidence: u8,
    pub instructions: Vec<Instruction>,
    pub cfg: ControlFlowGraph,
}

#[derive(Debug, Clone, Default)]
pub struct RecoveryStats {
    pub candidate_entries: usize,
    pub recovered_functions: usize,
}

pub fn recover_functions<D: Disassembler + ?Sized>(
    dis: &D,
    code: &[u8],
    base: u64,
) -> (Vec<RecoveredFunction>, RecoveryStats) {
    const MAX_CANDIDATES: usize = 2048;
    const MAX_FUNCTIONS: usize = 512;
    const MAX_RECOVERY_TIME: Duration = Duration::from_millis(1500);

    let mut entries = BTreeSet::new();
    let mut seeds = Vec::new();
    entries.insert(base);
    seeds.push((base, FunctionSource::EntryPoint));

    let seed = dis.disassemble(code, base);
    for ins in &seed {
        if ins.kind == InstructionKind::Call
            && let Some(tgt) = ins.branch_target()
            && in_region(tgt, base, code.len())
            && entries.len() < MAX_CANDIDATES
        {
            entries.insert(tgt);
            seeds.push((tgt, FunctionSource::DirectCallTarget));
        }
    }

    let mut queue: VecDeque<(u64, FunctionSource)> = VecDeque::new();
    for (entry, src) in seeds {
        queue.push_back((entry, src));
    }
    let mut visited = BTreeSet::new();
    let mut functions = Vec::new();
    let started = Instant::now();
    while let Some((entry, source)) = queue.pop_front() {
        if started.elapsed() > MAX_RECOVERY_TIME {
            break;
        }
        if functions.len() >= MAX_FUNCTIONS {
            break;
        }
        if !visited.insert(entry) {
            continue;
        }
        let offset = match entry.checked_sub(base) {
            Some(v) => v as usize,
            None => continue,
        };
        if offset >= code.len() {
            continue;
        }
        let body = &code[offset..];
        let instructions = dis.disassemble(body, entry);
        if instructions.is_empty() {
            continue;
        }
        let cfg = build_cfg(&instructions, entry);
        for block in cfg.blocks.values() {
            if started.elapsed() > MAX_RECOVERY_TIME {
                break;
            }
            for ins in &block.instructions {
                if ins.kind == InstructionKind::Call
                    && let Some(tgt) = ins.branch_target()
                    && in_region(tgt, base, code.len())
                    && entries.len() < MAX_CANDIDATES
                {
                    queue.push_back((tgt, FunctionSource::DirectCallTarget));
                    entries.insert(tgt);
                }
                if ins.kind == InstructionKind::CallIndirect
                    && let Some(cand) = ins.indirect_candidate()
                    && let Some(tgt) = resolve_indirect_target(code, base, cand)
                    && in_region(tgt, base, code.len())
                    && entries.len() < MAX_CANDIDATES
                {
                    queue.push_back((tgt, FunctionSource::IndirectCallCandidate));
                    entries.insert(tgt);
                }
            }
        }
        functions.push(RecoveredFunction {
            entry,
            source,
            confidence: source_confidence(source),
            instructions,
            cfg,
        });
    }

    let stats = RecoveryStats {
        candidate_entries: entries.len(),
        recovered_functions: functions.len(),
    };
    (functions, stats)
}

fn source_confidence(source: FunctionSource) -> u8 {
    match source {
        FunctionSource::EntryPoint => 95,
        FunctionSource::DirectCallTarget => 85,
        FunctionSource::IndirectCallCandidate => 60,
    }
}

fn resolve_indirect_target(code: &[u8], base: u64, candidate: u64) -> Option<u64> {
    if let Some(off) = candidate.checked_sub(base) {
        let off = off as usize;
        if off + 8 <= code.len() {
            let ptr = u64::from_le_bytes([
                code[off],
                code[off + 1],
                code[off + 2],
                code[off + 3],
                code[off + 4],
                code[off + 5],
                code[off + 6],
                code[off + 7],
            ]);
            if ptr != 0 {
                return Some(ptr);
            }
        }
    }
    Some(candidate)
}

fn in_region(addr: u64, base: u64, len: usize) -> bool {
    let end = base.saturating_add(len as u64);
    addr >= base && addr < end
}
