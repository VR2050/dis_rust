#[derive(Debug, Clone)]
pub struct RuleHit {
    pub rule_id: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct StaticRule {
    pub id: &'static str,
    pub needle: &'static str,
    pub description: &'static str,
}

pub fn default_rules() -> Vec<StaticRule> {
    vec![
        StaticRule {
            id: "R-C2-HTTP",
            needle: "http://",
            description: "Plain HTTP indicator found",
        },
        StaticRule {
            id: "R-PS-ENC",
            needle: "-enc",
            description: "Potential encoded PowerShell usage",
        },
    ]
}

pub fn run_rules(data: &[u8], rules: &[StaticRule]) -> Vec<RuleHit> {
    let haystack = String::from_utf8_lossy(data).to_lowercase();
    let mut hits = Vec::new();
    for r in rules {
        if haystack.contains(&r.needle.to_lowercase()) {
            hits.push(RuleHit {
                rule_id: r.id.to_string(),
                description: r.description.to_string(),
            });
        }
    }
    hits
}
