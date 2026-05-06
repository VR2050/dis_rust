use std::env;
use std::path::PathBuf;

use dis_rust::core::disasm::{DisasmBackend, parse_backend};
use dis_rust::pipeline::{AnalyzeOptions, analyze_sample};
use dis_rust::report::AnalysisReport;

fn main() {
    let mut args = env::args().skip(1);
    let input = match args.next() {
        Some(v) => PathBuf::from(v),
        None => {
            eprintln!(
                "Usage: dis_rust <sample-path> [--json] [--backend auto|real|stub] [--compare-backends]"
            );
            std::process::exit(2);
        }
    };

    let mut emit_json = false;
    let mut backend = DisasmBackend::Auto;
    let mut compare_backends = false;
    let rest: Vec<String> = args.collect();
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => emit_json = true,
            "--compare-backends" => compare_backends = true,
            "--backend" => {
                let Some(v) = rest.get(i + 1) else {
                    eprintln!("--backend requires a value: auto|real|stub");
                    std::process::exit(2);
                };
                backend = parse_backend(v).unwrap_or_else(|| {
                    eprintln!("invalid backend: {v} (expected auto|real|stub)");
                    std::process::exit(2);
                });
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    let opts = AnalyzeOptions { emit_json, backend };

    if compare_backends {
        let stub_opts = AnalyzeOptions {
            emit_json: false,
            backend: DisasmBackend::Stub,
        };
        let real_opts = AnalyzeOptions {
            emit_json: false,
            backend: DisasmBackend::Real,
        };
        let stub = match analyze_sample(&input, &stub_opts) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("analysis failed for stub backend: {err}");
                std::process::exit(1);
            }
        };
        let real = match analyze_sample(&input, &real_opts) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("analysis failed for real backend: {err}");
                std::process::exit(1);
            }
        };
        if emit_json {
            println!("{}", compare_as_json(&input, &stub, &real));
        } else {
            print_compare(&input, &stub, &real);
        }
        return;
    }

    match analyze_sample(&input, &opts) {
        Ok(report) => {
            if emit_json {
                println!("{}", report.to_pretty_json());
            } else {
                println!("{report}");
            }
        }
        Err(err) => {
            eprintln!("analysis failed: {err}");
            std::process::exit(1);
        }
    }
}

fn print_compare(path: &PathBuf, stub: &AnalysisReport, real: &AnalysisReport) {
    println!("Sample: {}", path.display());
    println!("Backend compare: Stub vs Real");
    println!(
        "decoded_instructions: {} -> {} ({:+})",
        stub.disasm_metrics.decoded_instructions,
        real.disasm_metrics.decoded_instructions,
        real.disasm_metrics.decoded_instructions as i64
            - stub.disasm_metrics.decoded_instructions as i64
    );
    println!(
        "recovered_functions: {} -> {} ({:+})",
        stub.disasm_metrics.recovered_functions,
        real.disasm_metrics.recovered_functions,
        real.disasm_metrics.recovered_functions as i64
            - stub.disasm_metrics.recovered_functions as i64
    );
    println!(
        "recovered_basic_blocks: {} -> {} ({:+})",
        stub.disasm_metrics.recovered_basic_blocks,
        real.disasm_metrics.recovered_basic_blocks,
        real.disasm_metrics.recovered_basic_blocks as i64
            - stub.disasm_metrics.recovered_basic_blocks as i64
    );
    println!(
        "indirect_branches: {} -> {} ({:+})",
        stub.disasm_metrics.indirect_branches,
        real.disasm_metrics.indirect_branches,
        real.disasm_metrics.indirect_branches as i64 - stub.disasm_metrics.indirect_branches as i64
    );
    println!(
        "indirect_candidate_locations: {} -> {} ({:+})",
        stub.disasm_metrics.indirect_candidate_locations,
        real.disasm_metrics.indirect_candidate_locations,
        real.disasm_metrics.indirect_candidate_locations as i64
            - stub.disasm_metrics.indirect_candidate_locations as i64
    );
    println!(
        "avg_function_confidence: {} -> {} ({:+})",
        stub.disasm_metrics.avg_function_confidence,
        real.disasm_metrics.avg_function_confidence,
        real.disasm_metrics.avg_function_confidence as i64
            - stub.disasm_metrics.avg_function_confidence as i64
    );
}

fn compare_as_json(path: &PathBuf, stub: &AnalysisReport, real: &AnalysisReport) -> String {
    format!(
        "{{\n  \"sample\": \"{}\",\n  \"compare\": {{\n    \"decoded_instructions\": {{\"stub\": {}, \"real\": {}, \"delta\": {}}},\n    \"recovered_functions\": {{\"stub\": {}, \"real\": {}, \"delta\": {}}},\n    \"recovered_basic_blocks\": {{\"stub\": {}, \"real\": {}, \"delta\": {}}},\n    \"indirect_branches\": {{\"stub\": {}, \"real\": {}, \"delta\": {}}},\n    \"indirect_candidate_locations\": {{\"stub\": {}, \"real\": {}, \"delta\": {}}},\n    \"avg_function_confidence\": {{\"stub\": {}, \"real\": {}, \"delta\": {}}}\n  }}\n}}",
        esc_json(&path.display().to_string()),
        stub.disasm_metrics.decoded_instructions,
        real.disasm_metrics.decoded_instructions,
        real.disasm_metrics.decoded_instructions as i64
            - stub.disasm_metrics.decoded_instructions as i64,
        stub.disasm_metrics.recovered_functions,
        real.disasm_metrics.recovered_functions,
        real.disasm_metrics.recovered_functions as i64
            - stub.disasm_metrics.recovered_functions as i64,
        stub.disasm_metrics.recovered_basic_blocks,
        real.disasm_metrics.recovered_basic_blocks,
        real.disasm_metrics.recovered_basic_blocks as i64
            - stub.disasm_metrics.recovered_basic_blocks as i64,
        stub.disasm_metrics.indirect_branches,
        real.disasm_metrics.indirect_branches,
        real.disasm_metrics.indirect_branches as i64 - stub.disasm_metrics.indirect_branches as i64,
        stub.disasm_metrics.indirect_candidate_locations,
        real.disasm_metrics.indirect_candidate_locations,
        real.disasm_metrics.indirect_candidate_locations as i64
            - stub.disasm_metrics.indirect_candidate_locations as i64,
        stub.disasm_metrics.avg_function_confidence,
        real.disasm_metrics.avg_function_confidence,
        real.disasm_metrics.avg_function_confidence as i64
            - stub.disasm_metrics.avg_function_confidence as i64
    )
}

fn esc_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
