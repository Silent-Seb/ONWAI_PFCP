//! Turning the names of the specification into Rust identifiers.

/// Words of a specification name: the context phrases that only say where an IE is used ("IE", "within", "in") are dropped, and so is
/// "PFCP" unless it starts the name; "3GPP" becomes "three gpp"; a word that starts with a digit gets an "n" in front.
fn words(name: &str) -> Vec<String> {
    let name = name.replace("'s", "");
    let mut out = Vec::new();
    let mut first = true;
    for tok in name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
    {
        let up = tok.to_ascii_uppercase();
        if matches!(up.as_str(), "IE" | "WITHIN" | "IN") || (up == "PFCP" && !first) {
            continue;
        }
        first = false;
        if up == "3GPP" {
            out.push("three".to_string());
            out.push("gpp".to_string());
        } else if tok.starts_with(|c: char| c.is_ascii_digit()) {
            out.push(format!("n{}", tok.to_ascii_lowercase()));
        } else {
            out.push(tok.to_ascii_lowercase());
        }
    }
    out
}

fn cap(w: &str) -> String {
    let mut c = w.chars();
    c.next()
        .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
        .unwrap_or_default()
}

pub fn pascal(name: &str) -> String {
    words(name).iter().map(|w| cap(w)).collect()
}

/// A message name without its leading "PFCP".
pub fn pascal_message(name: &str) -> String {
    pascal(name.strip_prefix("PFCP ").unwrap_or(name))
}

pub fn snake(name: &str) -> String {
    escape(words(name).join("_"))
}

pub fn upper_snake(name: &str) -> String {
    words(name).join("_").to_ascii_uppercase()
}

const KEYWORDS: &[&str] = &[
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for",
    "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return",
    "self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where",
    "while", "async", "await", "dyn", "abstract", "become", "box", "do", "final", "macro",
    "override", "priv", "typeof", "unsized", "virtual", "yield", "try", "gen",
];

fn escape(s: String) -> String {
    if KEYWORDS.contains(&s.as_str()) {
        format!("{s}_")
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(pascal("Create PDR"), "CreatePdr");
        assert_eq!(
            pascal("Update BAR (PFCP Session Report Response)"),
            "UpdateBarSessionReportResponse"
        );
        assert_eq!(
            pascal("TSC Management Information IE within PFCP Session Modification Request"),
            "TscManagementInformationSessionModificationRequest"
        );
        assert_eq!(
            pascal("PFCP Session Retention Information (within PFCP Association Setup Request)"),
            "PfcpSessionRetentionInformationAssociationSetupRequest"
        );
        assert_eq!(
            pascal("3GPP Access Forwarding Action Information"),
            "ThreeGppAccessForwardingActionInformation"
        );
        assert_eq!(
            pascal("Update Non 3GPP Access Forwarding Action Information"),
            "UpdateNonThreeGppAccessForwardingActionInformation"
        );
        assert_eq!(pascal("Application ID's PFDs"), "ApplicationIdPfds");
        assert_eq!(pascal_message("PFCP Heartbeat Request"), "HeartbeatRequest");
        assert_eq!(snake("UE IP address"), "ue_ip_address");
        assert_eq!(snake("Type"), "type_");
        assert_eq!(upper_snake("F-TEID"), "F_TEID");
        assert_eq!(
            upper_snake("5GS User Plane Node ID"),
            "N5GS_USER_PLANE_NODE_ID"
        );
    }
}
