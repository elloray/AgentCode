//! Decode untrusted JSON without assigning a silent first/last-wins meaning
//! to duplicate object members, including escaped or deeply nested names.
//! Preserve the usual serde_json number types and recursion limit.
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

pub fn parse(input: &str) -> serde_json::Result<Value> {
    parse_bytes(input.as_bytes())
}

pub fn parse_bytes(input: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_slice::<Unique>(input).map(|v| v.0)
}

struct Unique(Value);
struct JsonVisitor;

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_any(JsonVisitor).map(Unique)
    }
}

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Value;
    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a JSON value with unique object keys")
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: Error>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }
    fn visit_i64<E: Error>(self, n: i64) -> Result<Value, E> {
        Ok(n.into())
    }
    fn visit_u64<E: Error>(self, n: u64) -> Result<Value, E> {
        Ok(n.into())
    }
    fn visit_f64<E: Error>(self, n: f64) -> Result<Value, E> {
        Number::from_f64(n)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }
    fn visit_str<E: Error>(self, s: &str) -> Result<Value, E> {
        Ok(Value::String(s.to_owned()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut values: A) -> Result<Value, A::Error> {
        let mut array = Vec::new();
        while let Some(Unique(v)) = values.next_element()? {
            array.push(v);
        }
        Ok(Value::Array(array))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut values: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(k) = values.next_key::<String>()? {
            if object.contains_key(&k) {
                // Don't reflect untrusted property names or contents in the error.
                return Err(A::Error::custom("duplicate JSON object key"));
            }
            object.insert(k, values.next_value::<Unique>()?.0);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_duplicates_before_interpretation() {
        for input in [
            r#"{"id":7,"id":8}"#,
            r#"{"method":"initialize","meth\u006fd":"tools/call"}"#,
            r#"{"result":[{"verified":false,"\u0076erified":true}]}"#,
            r#"{"x":{"批次":"甲","\u6279\u6b21":"乙"}}"#,
        ] {
            assert!(parse(input).unwrap_err().to_string().contains("duplicate"));
        }
    }

    #[test]
    fn distinct_objects_preserve_all_scalars() {
        let input = r#"[{"x":"批次甲","y":null,"flags":[true,false]},{"x":-5,"y":18446744073709551615,"z":0.125}]"#;
        assert_eq!(
            parse(input).unwrap(),
            serde_json::from_str::<Value>(input).unwrap()
        );
        assert!(parse("{} {}").is_err());
    }
}
