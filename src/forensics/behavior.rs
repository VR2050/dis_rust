#[derive(Debug, Clone)]
pub struct BehaviorFinding {
    pub name: String,
    pub evidence: String,
    pub score: u8,
}

pub fn infer_behaviors(data: &[u8]) -> Vec<BehaviorFinding> {
    let text = String::from_utf8_lossy(data).to_lowercase();
    let mut out = Vec::new();

    scan(
        &text,
        &mut out,
        "persistence",
        &["runonce", "startup", "schtasks", "crontab"],
        70,
    );
    scan(
        &text,
        &mut out,
        "download_execute",
        &["powershell", "curl ", "wget ", "bitsadmin"],
        75,
    );
    scan(
        &text,
        &mut out,
        "process_injection_hint",
        &["createremotethread", "virtualalloc", "writeprocessmemory"],
        85,
    );

    out
}

fn scan(text: &str, out: &mut Vec<BehaviorFinding>, name: &str, keys: &[&str], score: u8) {
    for key in keys {
        if text.contains(key) {
            out.push(BehaviorFinding {
                name: name.to_string(),
                evidence: (*key).to_string(),
                score,
            });
            break;
        }
    }
}
