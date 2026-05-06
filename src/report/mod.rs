use std::fmt::{Display, Formatter};

use crate::core::formats::BinaryFormat;
use crate::core::metrics::DisasmMetrics;
use crate::forensics::behavior::BehaviorFinding;
use crate::forensics::ioc::IocSet;
use crate::forensics::vulns::VulnClue;
use crate::rules::engine::RuleHit;

#[derive(Debug, Clone)]
pub struct AnalysisReport {
    pub file_path: String,
    pub format: BinaryFormat,
    pub size: usize,
    pub iocs: IocSet,
    pub behaviors: Vec<BehaviorFinding>,
    pub vulns: Vec<VulnClue>,
    pub rule_hits: Vec<RuleHit>,
    pub pseudo_code: String,
    pub disasm_metrics: DisasmMetrics,
    pub backend: String,
}

impl AnalysisReport {
    pub fn to_pretty_json(&self) -> String {
        // JSON builder without external crates to keep the initial scaffold minimal.
        let mut s = String::new();
        s.push_str("{\n");
        s.push_str(&format!("  \"file_path\": \"{}\",\n", esc(&self.file_path)));
        s.push_str(&format!("  \"format\": \"{:?}\",\n", self.format));
        s.push_str(&format!("  \"size\": {},\n", self.size));
        s.push_str("  \"iocs\": {\n");
        s.push_str(&format!(
            "    \"domains\": {},\n",
            str_list(&self.iocs.domains)
        ));
        s.push_str(&format!("    \"ips\": {},\n", str_list(&self.iocs.ips)));
        s.push_str(&format!("    \"urls\": {}\n", str_list(&self.iocs.urls)));
        s.push_str("  },\n");
        s.push_str("  \"behaviors\": [\n");
        for (idx, b) in self.behaviors.iter().enumerate() {
            s.push_str(&format!(
                "    {{\"name\":\"{}\",\"evidence\":\"{}\",\"score\":{}}}",
                esc(&b.name),
                esc(&b.evidence),
                b.score
            ));
            if idx + 1 != self.behaviors.len() {
                s.push(',');
            }
            s.push('\n');
        }
        s.push_str("  ],\n");
        s.push_str("  \"vulns\": [\n");
        for (idx, v) in self.vulns.iter().enumerate() {
            s.push_str(&format!(
                "    {{\"id\":\"{}\",\"title\":\"{}\",\"confidence\":{}}}",
                esc(&v.id),
                esc(&v.title),
                v.confidence
            ));
            if idx + 1 != self.vulns.len() {
                s.push(',');
            }
            s.push('\n');
        }
        s.push_str("  ],\n");
        s.push_str("  \"rule_hits\": [\n");
        for (idx, h) in self.rule_hits.iter().enumerate() {
            s.push_str(&format!(
                "    {{\"rule_id\":\"{}\",\"description\":\"{}\"}}",
                esc(&h.rule_id),
                esc(&h.description)
            ));
            if idx + 1 != self.rule_hits.len() {
                s.push(',');
            }
            s.push('\n');
        }
        s.push_str("  ],\n");
        s.push_str("  \"disasm_metrics\": {\n");
        s.push_str(&format!(
            "    \"decoded_instructions\": {},\n",
            self.disasm_metrics.decoded_instructions
        ));
        s.push_str(&format!(
            "    \"recovered_functions\": {},\n",
            self.disasm_metrics.recovered_functions
        ));
        s.push_str(&format!(
            "    \"recovered_basic_blocks\": {},\n",
            self.disasm_metrics.recovered_basic_blocks
        ));
        s.push_str(&format!(
            "    \"branch_instructions\": {},\n",
            self.disasm_metrics.branch_instructions
        ));
        s.push_str(&format!(
            "    \"indirect_branches\": {},\n",
            self.disasm_metrics.indirect_branches
        ));
        s.push_str(&format!(
            "    \"indirect_candidate_locations\": {},\n",
            self.disasm_metrics.indirect_candidate_locations
        ));
        s.push_str(&format!(
            "    \"avg_function_confidence\": {}\n",
            self.disasm_metrics.avg_function_confidence
        ));
        s.push_str("  },\n");
        s.push_str("  \"function_sources\": {\n");
        let mut first = true;
        for (k, v) in &self.disasm_metrics.source_counts {
            if !first {
                s.push_str(",\n");
            }
            first = false;
            s.push_str(&format!("    \"{}\": {}", esc(k), v));
        }
        s.push_str("\n  },\n");
        s.push_str(&format!("  \"backend\": \"{}\",\n", esc(&self.backend)));
        s.push_str(&format!(
            "  \"pseudo_code\": \"{}\"\n",
            esc(&self.pseudo_code)
        ));
        s.push('}');
        s
    }
}

impl Display for AnalysisReport {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "Sample: {}", self.file_path)?;
        writeln!(f, "Format: {:?}, Size: {}", self.format, self.size)?;
        writeln!(
            f,
            "IOC: domains={}, ips={}, urls={}",
            self.iocs.domains.len(),
            self.iocs.ips.len(),
            self.iocs.urls.len()
        )?;
        writeln!(f, "Behavior hits: {}", self.behaviors.len())?;
        writeln!(f, "Vuln clues: {}", self.vulns.len())?;
        writeln!(f, "Rule hits: {}", self.rule_hits.len())?;
        writeln!(
            f,
            "Disasm: insn={}, funcs={}, blocks={}, indirect={}, ind_cands={}",
            self.disasm_metrics.decoded_instructions,
            self.disasm_metrics.recovered_functions,
            self.disasm_metrics.recovered_basic_blocks,
            self.disasm_metrics.indirect_branches,
            self.disasm_metrics.indirect_candidate_locations
        )?;
        writeln!(
            f,
            "Disasm quality: avg_confidence={}, backend={}",
            self.disasm_metrics.avg_function_confidence, self.backend
        )?;
        Ok(())
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn str_list(values: &[String]) -> String {
    let quoted: Vec<String> = values.iter().map(|v| format!("\"{}\"", esc(v))).collect();
    format!("[{}]", quoted.join(", "))
}
