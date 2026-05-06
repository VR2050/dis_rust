#[derive(Debug, Clone)]
pub struct VulnClue {
    pub id: String,
    pub title: String,
    pub confidence: u8,
}

pub fn find_vuln_clues(data: &[u8]) -> Vec<VulnClue> {
    let text = String::from_utf8_lossy(data).to_lowercase();
    let mut out = Vec::new();

    if text.contains("strcpy") || text.contains("gets(") {
        out.push(VulnClue {
            id: "V-UNSAFE-COPY".to_string(),
            title: "Potential unsafe copy primitive".to_string(),
            confidence: 70,
        });
    }
    if text.contains("system(") || text.contains("popen(") {
        out.push(VulnClue {
            id: "V-CMD-EXEC".to_string(),
            title: "Potential command execution primitive".to_string(),
            confidence: 75,
        });
    }
    out
}
