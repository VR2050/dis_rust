#[derive(Debug, Clone, Default)]
pub struct IocSet {
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub urls: Vec<String>,
}

pub fn extract_iocs(data: &[u8]) -> IocSet {
    let text = String::from_utf8_lossy(data);
    let mut out = IocSet::default();
    for token in text.split(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '\0') {
        if token.is_empty() {
            continue;
        }
        if looks_like_url(token) {
            out.urls.push(token.to_string());
        } else if looks_like_ip(token) {
            out.ips.push(token.to_string());
        } else if looks_like_domain(token) {
            out.domains.push(token.to_string());
        }
    }
    dedup(&mut out.domains);
    dedup(&mut out.ips);
    dedup(&mut out.urls);
    out
}

fn dedup(values: &mut Vec<String>) {
    values.sort();
    values.dedup();
}

fn looks_like_url(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

fn looks_like_ip(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| p.parse::<u8>().is_ok())
}

fn looks_like_domain(s: &str) -> bool {
    let clean = s.trim_matches(|c: char| ",;()[]{}".contains(c));
    if clean.len() < 4 || !clean.contains('.') || clean.contains('/') {
        return false;
    }
    clean
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
}

#[cfg(test)]
mod tests {
    use super::extract_iocs;

    #[test]
    fn extracts_domain_ip_url() {
        let data = b"visit http://a.example.com and 8.8.8.8 and b-test.net";
        let iocs = extract_iocs(data);
        assert!(iocs.urls.iter().any(|x| x == "http://a.example.com"));
        assert!(iocs.ips.iter().any(|x| x == "8.8.8.8"));
        assert!(iocs.domains.iter().any(|x| x == "b-test.net"));
    }
}
