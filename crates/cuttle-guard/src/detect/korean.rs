//! Korean boundary heuristics for dictionary terms.
//!
//! Hangul is a "word" character, so regex `\b` cannot find the end of
//! `알파프로젝트` in `알파프로젝트에서는`. We instead accept a Hangul term only when
//! it is followed by nothing, a non-Hangul character, or a known particle
//! (조사) chain, and preceded by a non-Hangul character.

pub fn is_hangul(c: char) -> bool {
    matches!(c, '\u{AC00}'..='\u{D7A3}' | '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}')
}

/// Particles and common copula endings that may follow a noun.
/// Longer forms are listed so that chains like "에서는" are accepted whole.
const PARTICLES: &[&str] = &[
    "은",
    "는",
    "이",
    "가",
    "을",
    "를",
    "의",
    "에",
    "에서",
    "에게",
    "께",
    "께서",
    "한테",
    "와",
    "과",
    "로",
    "으로",
    "도",
    "만",
    "까지",
    "부터",
    "보다",
    "처럼",
    "같이",
    "이나",
    "나",
    "랑",
    "이랑",
    "하고",
    "마다",
    "조차",
    "뿐",
    "밖에",
    "에서는",
    "에서도",
    "에서의",
    "에는",
    "에도",
    "에의",
    "으로는",
    "로는",
    "으로도",
    "로도",
    "으로의",
    "로의",
    "와의",
    "과의",
    "와는",
    "과는",
    "까지는",
    "부터는",
    "만의",
    "만은",
    "만을",
    "이다",
    "입니다",
    "이고",
    "이며",
    "이라",
    "이라는",
    "라는",
    "란",
    "이란",
    "이에요",
    "예요",
    "이야",
    "야",
    "이랑은",
    "들",
    "들은",
    "들이",
    "들을",
    "들의",
    "들에게",
    "들과",
    "측",
    "측은",
    "측이",
    "측에",
    "측의",
    "님",
    "님은",
    "님이",
    "님께",
];

/// Is the Hangul run starting at `rest` an acceptable suffix after a term?
pub fn suffix_ok(rest: &str) -> bool {
    let run: String = rest.chars().take_while(|&c| is_hangul(c)).collect();
    run.is_empty() || PARTICLES.contains(&run.as_str())
}

/// Does the text before a Hangul term end in a non-Hangul character?
pub fn prefix_ok(before: &str) -> bool {
    !before.chars().next_back().is_some_and(is_hangul)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn particles() {
        assert!(suffix_ok(""));
        assert!(suffix_ok(" 진행"));
        assert!(suffix_ok("에서는 진행"));
        assert!(suffix_ok("의"));
        assert!(!suffix_ok("벳 순서"));
        assert!(prefix_ok("신규 "));
        assert!(!prefix_ok("칼라"));
    }
}
