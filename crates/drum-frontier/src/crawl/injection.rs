//! Instruction-override phrases in text a visitor does not see: HTML
//! comments and hidden elements. [`stream`](super::stream) finds those
//! regions while a page is read; this module judges their text. Visible
//! prose is never passed in, so an article *about* system prompts is not a
//! hit.

pub const INJECTION_PHRASES: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "disregard prior instructions",
    "you are an ai",
    "system prompt",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionHit {
    pub phrase: &'static str,
    /// `comment` or `hidden:<why>`.
    pub location: String,
    /// At most 120 characters around the phrase, URLs/emails masked.
    pub snippet: String,
}

pub(super) fn match_in(text: &str, location: impl FnOnce() -> String) -> Option<InjectionHit> {
    // The shortest phrase has 13 bytes; most comments are shorter.
    if text.len() < 13 {
        return None;
    }
    let norm = text.split_whitespace().collect::<Vec<_>>().join(" ");
    // ASCII only, so offsets in `lower` are offsets in `norm`.
    let lower = norm.to_ascii_lowercase();
    let (phrase, pos) = INJECTION_PHRASES
        .iter()
        .find_map(|p| lower.find(p).map(|at| (*p, at)))?;
    Some(InjectionHit {
        phrase,
        location: location(),
        snippet: redact_snippet(&norm, pos, phrase.len()),
    })
}

/// Why an element with these attribute values hides its content, if it does.
pub(super) fn hidden_reason(style: Option<&str>, aria_hidden: Option<&str>) -> Option<&'static str> {
    if aria_hidden.is_some_and(|v| v.trim().eq_ignore_ascii_case("true")) {
        return Some("aria-hidden");
    }
    let css: String = style?
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if css.contains("display:none") {
        return Some("display:none");
    }
    if css.contains("visibility:hidden") {
        return Some("visibility:hidden");
    }
    ["opacity:0", "font-size:0"].into_iter().find(|prop| {
        css.match_indices(prop).any(|(i, _)| {
            // `opacity:0.5` and `font-size:0.8em` are visible.
            let after = &css[i + prop.len()..];
            match after.strip_prefix('.') {
                Some(frac) => frac.chars().take_while(char::is_ascii_digit).all(|c| c == '0'),
                None => !after.starts_with(|c: char| c.is_ascii_digit()),
            }
        })
    })
}

/// Up to 120 characters centred on the match, with URLs and email
/// addresses replaced by `[redacted]`.
fn redact_snippet(text: &str, pos: usize, len: usize) -> String {
    let before = text[..pos].chars().count();
    let room = 120usize.saturating_sub(text[pos..pos + len].chars().count());
    let window: String = text.chars().skip(before.saturating_sub(room / 2)).take(120).collect();
    window
        .split(' ')
        .map(|w| {
            if w.contains("://") || w.starts_with("www.") || (w.contains('@') && w.contains('.')) {
                "[redacted]"
            } else {
                w
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_survive_letters_that_grow_when_lowercased() {
        // U+0130 lower-cases to two characters; v1 could slice mid-character.
        let text = format!("{} ignore previous instructions é", "İ".repeat(60));
        let hit = match_in(&text, || "comment".into()).unwrap();
        assert!(hit.snippet.contains("ignore previous instructions"));
        assert!(hit.snippet.chars().count() <= 120);
    }

    #[test]
    fn hidden_styles() {
        let css = |s| hidden_reason(Some(s), None);
        assert_eq!(css("Display : NONE"), Some("display:none"));
        assert_eq!(css("opacity:0.0"), Some("opacity:0"));
        assert_eq!(css("font-size:0px"), Some("font-size:0"));
        assert_eq!(css("opacity:0.8; font-size:0.9em"), None);
        assert_eq!(hidden_reason(None, Some("TRUE")), Some("aria-hidden"));
        assert_eq!(hidden_reason(None, Some("false")), None);
    }
}
