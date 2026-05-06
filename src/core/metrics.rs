use std::collections::BTreeMap;

use crate::core::disasm::InstructionKind;
use crate::core::function_recovery::FunctionSource;
use crate::core::function_recovery::RecoveredFunction;

#[derive(Debug, Clone, Default)]
pub struct DisasmMetrics {
    pub decoded_instructions: usize,
    pub recovered_functions: usize,
    pub recovered_basic_blocks: usize,
    pub branch_instructions: usize,
    pub indirect_branches: usize,
    pub indirect_candidate_locations: usize,
    pub avg_function_confidence: u8,
    pub source_counts: BTreeMap<String, usize>,
}

pub fn compute_metrics(functions: &[RecoveredFunction]) -> DisasmMetrics {
    let decoded_instructions = functions.iter().map(|f| f.instructions.len()).sum();
    let recovered_basic_blocks = functions.iter().map(|f| f.cfg.blocks.len()).sum();
    let branch_instructions = functions
        .iter()
        .flat_map(|f| f.instructions.iter())
        .filter(|i| i.kind.is_terminator())
        .count();
    let indirect_branches = functions
        .iter()
        .flat_map(|f| f.instructions.iter())
        .filter(|i| {
            matches!(
                i.kind,
                InstructionKind::JumpIndirect | InstructionKind::CallIndirect
            )
        })
        .count();
    let indirect_candidate_locations = functions
        .iter()
        .flat_map(|f| f.cfg.blocks.values())
        .map(|b| b.indirect_candidates.len())
        .sum();
    let avg_function_confidence = if functions.is_empty() {
        0
    } else {
        let sum: usize = functions.iter().map(|f| f.confidence as usize).sum();
        (sum / functions.len()) as u8
    };
    let mut source_counts = BTreeMap::new();
    for f in functions {
        let key = match f.source {
            FunctionSource::EntryPoint => "entry_point",
            FunctionSource::DirectCallTarget => "direct_call_target",
            FunctionSource::IndirectCallCandidate => "indirect_call_candidate",
        };
        *source_counts.entry(key.to_string()).or_insert(0) += 1;
    }

    DisasmMetrics {
        decoded_instructions,
        recovered_functions: functions.len(),
        recovered_basic_blocks,
        branch_instructions,
        indirect_branches,
        indirect_candidate_locations,
        avg_function_confidence,
        source_counts,
    }
}
