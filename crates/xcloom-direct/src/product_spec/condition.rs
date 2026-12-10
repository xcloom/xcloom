//! Pure, zero-I/O evaluator for Xcode `.xcspec` `Condition` expressions.
//!
//! Xcode tool specifications (`Clang.xcspec`, `Swift.xcspec`, `Ld.xcspec`, `Libtool.xcspec`,
//! `AssetCatalogCompiler.xcspec`, `MetalCompiler.xcspec`, `MetalLinker.xcspec`) gate command-line
//! options with boolean `Condition` expressions such as `$(CLANG_ADDRESS_SANITIZER)` or
//! `$(MACH_O_TYPE) == mh_dylib && $(LINKER_DRIVER) == clang`.
//!
//! Evaluation uses Kleene three-valued logic ([`TriBool`]) and fails closed: any syntax error,
//! unknown operator, unresolved macro, or unknown variable evaluates to [`TriBool::Unknown`],
//! which callers treat as active so an unmodeled build setting is never falsely suppressed.

/// Result of evaluating an `.xcspec` `Condition` expression under Kleene three-valued logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriBool {
    /// Condition provably holds; the option is active.
    True,
    /// Condition provably does not hold; the option does not emit flags.
    False,
    /// Condition could not be determined (unknown variable, unresolved macro, or unsupported
    /// syntax); callers must fail closed and treat the option as active.
    Unknown,
}

impl std::ops::Not for TriBool {
    type Output = Self;

    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }
}

impl TriBool {
    pub fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    pub fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

/// Evaluate a single `.xcspec` `Condition` expression against `resolve`.
///
/// `resolve(var)` returns `Some(value)` when the build setting `var`'s concrete value is known
/// (either explicitly set on the target or resolved from a known Xcode default), and `None` when
/// unknown. Values containing unresolved `$(` or `${` fail closed to [`TriBool::Unknown`].
pub fn evaluate_condition(expr: &str, resolve: &dyn Fn(&str) -> Option<String>) -> TriBool {
    let Ok(tokens) = tokenize(expr) else {
        return TriBool::Unknown;
    };
    if tokens.is_empty() {
        return TriBool::Unknown;
    }
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        resolve,
    };
    match parser.parse_or(0) {
        Ok(val) if parser.pos == parser.tokens.len() => val,
        _ => TriBool::Unknown,
    }
}

/// Whether `expr` conforms to the supported `.xcspec` `Condition` grammar (independent of variable
/// bindings). Used by snapshot tests to ensure every shipped Xcode condition parses cleanly.
#[cfg(test)]
pub(crate) fn parses_cleanly(expr: &str) -> bool {
    let Ok(tokens) = tokenize(expr) else {
        return false;
    };
    if tokens.is_empty() {
        return false;
    }
    let dummy = |_: &str| None;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        resolve: &dummy,
    };
    parser.parse_or(0).is_ok() && parser.pos == parser.tokens.len()
}

/// Whether at least one command-line-affecting definition of an option may be active.
///
/// An empty `conditions` slice means at least one definition is unconditional, so the option is
/// always active. Otherwise the option is inactive (`false`) ONLY when EVERY condition in
/// `conditions` evaluates to [`TriBool::False`].
pub fn any_condition_active(conditions: &[&str], resolve: &dyn Fn(&str) -> Option<String>) -> bool {
    if conditions.is_empty() {
        return true;
    }
    conditions
        .iter()
        .any(|c| evaluate_condition(c, resolve) != TriBool::False)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token<'a> {
    LParen,
    RParen,
    Bang,
    AndAnd,
    OrOr,
    EqEq,
    BangEq,
    Var(&'a str),
    Lit(&'a str),
}

fn tokenize(input: &str) -> Result<Vec<Token<'_>>, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                out.push(Token::LParen);
                i += 1;
            }
            b')' => {
                out.push(Token::RParen);
                i += 1;
            }
            b'!' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token::BangEq);
                    i += 2;
                } else {
                    out.push(Token::Bang);
                    i += 1;
                }
            }
            b'=' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token::EqEq);
                    i += 2;
                } else {
                    return Err(());
                }
            }
            b'&' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                    out.push(Token::AndAnd);
                    i += 2;
                } else {
                    return Err(());
                }
            }
            b'|' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                    out.push(Token::OrOr);
                    i += 2;
                } else {
                    return Err(());
                }
            }
            b'\'' | b'"' => {
                let quote = b;
                let start = i + 1;
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    if bytes[i] == b'\\' {
                        // Escaped quotes are unused in Xcode xcspec conditions; fail closed.
                        return Err(());
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(());
                }
                let lit = &input[start..i];
                if has_unresolved_macro(lit) {
                    // Macro expansion inside quoted literals (e.g. `"$(VAR)"`) is not modeled;
                    // fail closed instead of treating `"$(VAR)"` as a literal string.
                    return Err(());
                }
                out.push(Token::Lit(lit));
                i += 1;
            }
            b'$' => {
                if i + 1 >= bytes.len() || (bytes[i + 1] != b'(' && bytes[i + 1] != b'{') {
                    return Err(());
                }
                let close = if bytes[i + 1] == b'(' { b')' } else { b'}' };
                let start = i + 2;
                i += 2;
                while i < bytes.len() && bytes[i] != close {
                    let c = bytes[i];
                    if !(c.is_ascii_alphanumeric() || c == b'_') {
                        // Nested macro expansion, modifier (`:default=...`), or syntax we don't
                        // model: fail closed.
                        return Err(());
                    }
                    i += 1;
                }
                if i >= bytes.len() || i == start {
                    return Err(());
                }
                out.push(Token::Var(&input[start..i]));
                i += 1;
            }
            _ if is_bareword_byte(b) => {
                let start = i;
                while i < bytes.len() && is_bareword_byte(bytes[i]) {
                    i += 1;
                }
                out.push(Token::Lit(&input[start..i]));
            }
            _ => return Err(()),
        }
    }
    Ok(out)
}

fn is_bareword_byte(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(
            b,
            b'(' | b')' | b'!' | b'&' | b'|' | b'=' | b'\'' | b'"' | b'$' | b'<' | b'>'
        )
}

const MAX_DEPTH: usize = 64;

struct Parser<'a, 'r> {
    tokens: &'a [Token<'a>],
    pos: usize,
    resolve: &'r dyn Fn(&str) -> Option<String>,
}

impl<'a, 'r> Parser<'a, 'r> {
    fn peek(&self) -> Option<&Token<'a>> {
        self.tokens.get(self.pos)
    }

    fn parse_or(&mut self, depth: usize) -> Result<TriBool, ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        let mut lhs = self.parse_and(depth + 1)?;
        while matches!(self.peek(), Some(Token::OrOr)) {
            self.pos += 1;
            let rhs = self.parse_and(depth + 1)?;
            lhs = lhs.or(rhs);
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> Result<TriBool, ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        let mut lhs = self.parse_unary(depth + 1)?;
        while matches!(self.peek(), Some(Token::AndAnd)) {
            self.pos += 1;
            let rhs = self.parse_unary(depth + 1)?;
            lhs = lhs.and(rhs);
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<TriBool, ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        if matches!(self.peek(), Some(Token::Bang)) {
            self.pos += 1;
            return Ok(!self.parse_unary(depth + 1)?);
        }
        self.parse_primary(depth + 1)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<TriBool, ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        if matches!(self.peek(), Some(Token::LParen)) {
            self.pos += 1;
            let val = self.parse_or(depth + 1)?;
            if !matches!(self.peek(), Some(Token::RParen)) {
                return Err(());
            }
            self.pos += 1;
            return Ok(val);
        }
        let lhs = self.parse_atom()?;
        match self.peek() {
            Some(Token::EqEq) => {
                self.pos += 1;
                let rhs = self.parse_atom()?;
                Ok(compare_atoms(lhs.as_deref(), rhs.as_deref()))
            }
            Some(Token::BangEq) => {
                self.pos += 1;
                let rhs = self.parse_atom()?;
                Ok(!compare_atoms(lhs.as_deref(), rhs.as_deref()))
            }
            _ => Ok(eval_bool_atom(lhs.as_deref())),
        }
    }

    fn parse_atom(&mut self) -> Result<Option<String>, ()> {
        match self.peek().cloned() {
            Some(Token::Var(name)) => {
                self.pos += 1;
                Ok((self.resolve)(name).filter(|v| !has_unresolved_macro(v)))
            }
            Some(Token::Lit(s)) => {
                self.pos += 1;
                Ok(Some(s.to_string()))
            }
            _ => Err(()),
        }
    }
}

fn has_unresolved_macro(s: &str) -> bool {
    s.contains("$(") || s.contains("${")
}

fn parse_strict_bool(s: &str) -> Option<bool> {
    let t = s.trim();
    if t.eq_ignore_ascii_case("YES") || t == "1" || t.eq_ignore_ascii_case("true") {
        Some(true)
    } else if t.eq_ignore_ascii_case("NO") || t == "0" || t.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn is_yes_no_token(s: &str) -> bool {
    let t = s.trim();
    t.eq_ignore_ascii_case("YES") || t.eq_ignore_ascii_case("NO")
}

fn eval_bool_atom(val: Option<&str>) -> TriBool {
    let Some(s) = val else {
        return TriBool::Unknown;
    };
    let t = s.trim();
    if t.is_empty() {
        return TriBool::False;
    }
    match parse_strict_bool(t) {
        Some(true) => TriBool::True,
        Some(false) => TriBool::False,
        None => TriBool::Unknown,
    }
}

fn compare_atoms(lhs: Option<&str>, rhs: Option<&str>) -> TriBool {
    let (Some(a), Some(b)) = (lhs, rhs) else {
        return TriBool::Unknown;
    };
    let a_t = a.trim();
    let b_t = b.trim();
    if a_t == b_t {
        return TriBool::True;
    }
    // Xcode's `.xcspec` `==` / `!=` compares strings rather than coerced booleans. When two
    // strings differ literally (e.g. `"no"` vs `"NO"` or `"0"` vs `"NO"`) yet parse to the same
    // boolean, fail closed (`TriBool::Unknown`) instead of normalizing `!=` to `False`.
    if (is_yes_no_token(a_t) || is_yes_no_token(b_t))
        && let (Some(ba), Some(bb)) = (parse_strict_bool(a_t), parse_strict_bool(b_t))
        && ba == bb
    {
        return TriBool::Unknown;
    }
    TriBool::False
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |name: &str| map.get(name).cloned()
    }

    #[test]
    fn evaluates_boolean_negation_and_logical_precedence() {
        let r = env(&[("A", "NO"), ("B", "YES"), ("C", "0")]);
        assert_eq!(evaluate_condition("$(A)", &r), TriBool::False);
        assert_eq!(evaluate_condition("$(B)", &r), TriBool::True);
        assert_eq!(evaluate_condition("!$(A)", &r), TriBool::True);
        assert_eq!(evaluate_condition("! $(B)", &r), TriBool::False);
        assert_eq!(evaluate_condition("$(A) || $(B)", &r), TriBool::True);
        assert_eq!(evaluate_condition("$(A) && $(B)", &r), TriBool::False);
        // `&&` binds tighter than `||`: `YES || NO && NO` => `YES || (NO && NO)` => `True`.
        assert_eq!(
            evaluate_condition("$(B) || $(A) && $(C)", &r),
            TriBool::True
        );
        // `(NO || YES) && NO` => `False`.
        assert_eq!(
            evaluate_condition("($(A) || $(B)) && $(C)", &r),
            TriBool::False
        );
    }

    #[test]
    fn evaluates_comparisons_quotes_and_multiline_conditions() {
        let r = env(&[
            ("MACH_O_TYPE", "mh_dylib"),
            ("LINKER_DRIVER", "clang"),
            ("CLANG_ENABLE_MODULES", "NO"),
            ("CLANG_CXX_LANGUAGE_STANDARD", "c++17"),
            ("ASSETCATALOG_COMPILER_OPTIMIZATION", ""),
            ("SWIFT_OPTIMIZATION_LEVEL", "-Onone"),
            ("SWIFT_ENFORCE_EXCLUSIVE_ACCESS", "full"),
            ("FLAG_LOWER", "yes"),
        ]);
        assert_eq!(
            evaluate_condition(
                "$(MACH_O_TYPE) == mh_dylib && $(LINKER_DRIVER) == clang",
                &r
            ),
            TriBool::True
        );
        assert_eq!(
            evaluate_condition("$(MACH_O_TYPE) != mh_object", &r),
            TriBool::True
        );
        assert_eq!(
            evaluate_condition("$(ASSETCATALOG_COMPILER_OPTIMIZATION) != \"\"", &r),
            TriBool::False
        );
        assert_eq!(
            evaluate_condition(
                "$(SWIFT_OPTIMIZATION_LEVEL) == '-Onone' && ($(SWIFT_ENFORCE_EXCLUSIVE_ACCESS) == 'full' || $(SWIFT_ENFORCE_EXCLUSIVE_ACCESS) == 'debug-only')",
                &r
            ),
            TriBool::True
        );
        assert_eq!(
            evaluate_condition(
                "$(CLANG_ENABLE_MODULES) ||\n                    !($(CLANG_CXX_LANGUAGE_STANDARD) == 'c++14' ||\n                      $(CLANG_CXX_LANGUAGE_STANDARD) == 'c++17')",
                &r
            ),
            TriBool::False
        );
        // Non-identical boolean aliases (e.g. `"yes"` vs `"YES"`, `"0"` vs `"NO"`) fail closed to
        // `Unknown` on both `==` and `!=`, while empty string vs `"NO"` compares cleanly as `False`.
        assert_eq!(
            evaluate_condition("$(FLAG_LOWER) == YES", &r),
            TriBool::Unknown
        );
        assert_eq!(
            evaluate_condition("$(FLAG_LOWER) != YES", &r),
            TriBool::Unknown
        );
        let r_zero = env(&[("Z", "0"), ("N", "no")]);
        assert_eq!(evaluate_condition("$(Z) == NO", &r_zero), TriBool::Unknown);
        assert_eq!(evaluate_condition("$(Z) != NO", &r_zero), TriBool::Unknown);
        assert_eq!(evaluate_condition("$(N) != NO", &r_zero), TriBool::Unknown);
        assert_eq!(
            evaluate_condition("$(ASSETCATALOG_COMPILER_OPTIMIZATION) == NO", &r),
            TriBool::False
        );
    }

    #[test]
    fn fails_closed_on_unknown_vars_unresolved_macros_and_bad_syntax() {
        let r = env(&[
            ("KNOWN_NO", "NO"),
            ("KNOWN_YES", "YES"),
            ("UNRESOLVED", "$(OTHER)"),
            ("NON_BOOL", "Default"),
        ]);
        assert_eq!(evaluate_condition("$(UNKNOWN_VAR)", &r), TriBool::Unknown);
        assert_eq!(evaluate_condition("$(UNRESOLVED)", &r), TriBool::Unknown);
        assert_eq!(evaluate_condition("$(NON_BOOL)", &r), TriBool::Unknown);
        assert_eq!(evaluate_condition("!$(UNKNOWN_VAR)", &r), TriBool::Unknown);
        assert_eq!(
            evaluate_condition("$(KNOWN_NO) || $(UNKNOWN_VAR)", &r),
            TriBool::Unknown
        );
        // Kleene short-circuit: `NO && Unknown` is provably `False`; `YES || Unknown` is `True`.
        assert_eq!(
            evaluate_condition("$(KNOWN_NO) && $(UNKNOWN_VAR)", &r),
            TriBool::False
        );
        assert_eq!(
            evaluate_condition("$(KNOWN_YES) || $(UNKNOWN_VAR)", &r),
            TriBool::True
        );
        // Syntax / unsupported operators always return Unknown.
        for bad in [
            "",
            "   ",
            "$(KNOWN_NO) < 5",
            "$(KNOWN_NO) = NO",
            "$(KNOWN_NO) & $(KNOWN_NO)",
            "$(KNOWN_NO) | $(KNOWN_NO)",
            "($(KNOWN_NO)",
            "$(KNOWN_NO))",
            "$(NESTED_$(VAR))",
            "$(KNOWN_NO:lower)",
            "'unterminated",
            "$(KNOWN_NO) $(KNOWN_NO)",
            "$(KNOWN_NO) == \"$(KNOWN_YES)\"",
            "$(KNOWN_NO) == '$(KNOWN_YES)'",
            "$(KNOWN_NO) != \"${KNOWN_YES}\"",
        ] {
            assert_eq!(
                evaluate_condition(bad, &r),
                TriBool::Unknown,
                "expected Unknown for {bad:?}"
            );
        }

        // Nesting past MAX_DEPTH fails closed without stack overflow.
        let deep_parens = format!(
            "{}$(KNOWN_NO){}",
            "(".repeat(MAX_DEPTH + 2),
            ")".repeat(MAX_DEPTH + 2)
        );
        assert_eq!(evaluate_condition(&deep_parens, &r), TriBool::Unknown);
        let deep_not = format!("{}$(KNOWN_NO)", "!".repeat(MAX_DEPTH + 2));
        assert_eq!(evaluate_condition(&deep_not, &r), TriBool::Unknown);
    }

    #[test]
    fn any_condition_active_requires_all_conditions_false_to_suppress() {
        let r = env(&[("A", "NO"), ("B", "NO"), ("C", "YES")]);
        // Empty slice = unconditional definition present -> always active.
        assert!(any_condition_active(&[], &r));
        assert!(!any_condition_active(&["$(A)"], &r));
        assert!(!any_condition_active(&["$(A)", "$(B)"], &r));
        assert!(any_condition_active(&["$(A)", "$(C)"], &r));
        assert!(any_condition_active(&["$(A)", "$(UNKNOWN)"], &r));
        assert!(any_condition_active(&["$(A)", "bad syntax ???"], &r));
    }
}
