use std::fs;
use std::path::Path;

use crate::core::decompile::decompile_stub;
use crate::core::disasm::{DisasmBackend, build_disassembler};
use crate::core::formats::detect_format;
use crate::core::function_recovery::recover_functions;
use crate::core::ir::lift_to_stub_ir;
use crate::core::metrics::compute_metrics;
use crate::core::regions::{CodeRegion, discover_regions};
use crate::forensics::behavior::infer_behaviors;
use crate::forensics::ioc::extract_iocs;
use crate::forensics::vulns::find_vuln_clues;
use crate::report::AnalysisReport;
use crate::rules::engine::{default_rules, run_rules};

#[derive(Debug, Clone, Copy)]
pub struct AnalyzeOptions {
    pub emit_json: bool,
    pub backend: DisasmBackend,
}

pub fn analyze_sample(path: &Path, opts: &AnalyzeOptions) -> Result<AnalysisReport, String> {
    let bytes = fs::read(path).map_err(|e| format!("cannot read sample: {e}"))?;
    let format = detect_format(&bytes);
    let plan = discover_regions(&bytes, format);

    let dis = build_disassembler(opts.backend);
    let mut instructions = Vec::new();
    let mut functions = Vec::new();
    for region in &plan.regions {
        let slice = slice_region(&bytes, region);
        instructions.extend(dis.disassemble(slice, region.vaddr));
        let (mut f, _) = recover_functions(dis.as_ref(), slice, region.vaddr);
        functions.append(&mut f);
    }
    if instructions.is_empty() {
        instructions = dis.disassemble(&bytes, plan.entry);
    }
    let disasm_metrics = compute_metrics(&functions);
    let ir = lift_to_stub_ir("entry", &instructions);
    let pseudo = decompile_stub(&ir);

    let iocs = extract_iocs(&bytes);
    let behaviors = infer_behaviors(&bytes);
    let vulns = find_vuln_clues(&bytes);
    let rule_hits = run_rules(&bytes, &default_rules());

    let _ = opts.emit_json;
    Ok(AnalysisReport {
        file_path: path.display().to_string(),
        format,
        size: bytes.len(),
        iocs,
        behaviors,
        vulns,
        rule_hits,
        pseudo_code: pseudo.body,
        disasm_metrics,
        backend: format!("{:?}", opts.backend),
    })
}

fn slice_region<'a>(data: &'a [u8], region: &CodeRegion) -> &'a [u8] {
    let end = region.file_end().min(data.len());
    &data[region.file_offset..end]
}
