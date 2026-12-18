//! Web framework adapters. Each translates requests into the framework-free [`crate::flow`] and back.

#[cfg(feature = "actix")]
mod actix_impl;
#[cfg(feature = "axum")]
mod axum_impl;

/// Only these methods skip the CSRF check.
pub(crate) fn is_safe_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS")
}

/// The value of the cookie `name` in the `Cookie` headers.
#[cfg(feature = "axum")]
pub(crate) fn cookie_value<'a>(headers: impl Iterator<Item = &'a str>, name: &str) -> Option<&'a str> {
    headers
        .flat_map(|h| h.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v.trim())
}

#[cfg(all(test, feature = "axum"))]
mod tests {
    use super::cookie_value;

    fn find<'a>(headers: &[&'a str], name: &str) -> Option<&'a str> {
        cookie_value(headers.iter().copied(), name)
    }

    #[test]
    fn finds_cookie_among_others() {
        assert_eq!(find(&["a=1; b=2; c=3"], "b"), Some("2"));
    }

    #[test]
    fn first_duplicate_wins_across_headers() {
        assert_eq!(find(&["s=one; s=two", "s=three"], "s"), Some("one"));
        assert_eq!(find(&["x=0", "s=three"], "s"), Some("three"));
    }

    #[test]
    fn splits_on_first_equals_only() {
        assert_eq!(find(&["s=a=b"], "s"), Some("a=b"));
    }

    #[test]
    fn empty_value_and_missing_cookie() {
        assert_eq!(find(&["s="], "s"), Some(""));
        assert_eq!(find(&["s"], "s"), None);
        assert_eq!(find(&[], "s"), None);
        assert_eq!(find(&["other=1"], "s"), None);
    }

    #[test]
    fn name_must_match_exactly() {
        assert_eq!(find(&["xs=1; s2=2; S=3"], "s"), None);
        assert_eq!(find(&["__Host-app-session=v"], "app-session"), None);
    }

    #[test]
    fn spaces_are_trimmed_around_pairs() {
        assert_eq!(find(&["  a=1 ;  s=v  "], "s"), Some("v"));
    }
}
