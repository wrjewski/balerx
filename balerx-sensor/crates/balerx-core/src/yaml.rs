//! YAML used by policy files and agent config.
//!
//! Parsing uses `serde-saphyr` with YAML 1.2 boolean spellings, so `yes`,
//! `no`, `on`, and `off` stay strings. Leading-zero integers and numbers with
//! underscores also stay strings for untyped values.
//!
//! Emission uses that crate's block writer. Compact lists, plain scalars, and
//! a trailing newline match `serde_yaml` 0.9.34. A scalar that cannot be plain
//! is double-quoted. `serde_yaml` 0.9.34 used single quotes for that case, and
//! `serde-saphyr` has no option that prefers single quotes without quoting
//! every string.

use anyhow::Result;
use serde::de::DeserializeOwned;
use serde::Serialize;

pub(crate) use serde_json::Value;

fn parse_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
        allow_numeric_underscores: false,
    }
}

/// Deserializes one YAML document.
///
/// # Errors
///
/// Returns an error when `yaml` is not a document of type `T`.
pub(crate) fn from_str<T>(yaml: &str) -> Result<T>
where
    T: DeserializeOwned,
{
    Ok(serde_saphyr::from_str_with_options(yaml, parse_options())?)
}

/// Serializes `value` as YAML.
///
/// Compact lists and a trailing newline follow the previous policy files.
/// `yaml_12` keeps plain scalars such as `1.0.0` unquoted, which matches
/// `serde_yaml` 0.9.34, without writing a `%YAML` directive.
/// A scalar that cannot be plain is double-quoted. `serde_yaml` 0.9.34 used
/// single quotes for that case.
///
/// # Errors
///
/// Returns an error when `value` cannot be serialized.
pub(crate) fn to_string<T>(value: &T) -> Result<String>
where
    T: Serialize,
{
    let options = serde_saphyr::ser_options! {
        yaml_12: true,
        no_lang_directive: true,
    };
    let mut yaml = serde_saphyr::to_string_with_options(value, options)?;
    if !yaml.ends_with('\n') {
        yaml.push('\n');
    }
    Ok(yaml)
}

#[cfg(test)]
mod tests {
    use super::{from_str, Value};

    #[test]
    fn yaml11_bool_words_stay_strings() {
        let value: Value = from_str(
            "\
yes_word: yes
no_word: no
on_word: on
off_word: off
yes_upper: YES
no_mixed: No
on_mixed: On
off_upper: OFF
true_word: true
false_word: false
",
        )
        .expect("yaml");
        assert_eq!(value["yes_word"], "yes");
        assert_eq!(value["no_word"], "no");
        assert_eq!(value["on_word"], "on");
        assert_eq!(value["off_word"], "off");
        assert_eq!(value["yes_upper"], "YES");
        assert_eq!(value["no_mixed"], "No");
        assert_eq!(value["on_mixed"], "On");
        assert_eq!(value["off_upper"], "OFF");
        assert_eq!(value["true_word"], true);
        assert_eq!(value["false_word"], false);
    }

    #[test]
    fn null_document_stays_null() {
        for yaml in ["null\n", "~\n", "---\n"] {
            let value: Value = from_str(yaml).unwrap_or_else(|error| panic!("{yaml:?}: {error}"));
            assert_eq!(value, Value::Null, "{yaml:?}");
        }
    }
}
