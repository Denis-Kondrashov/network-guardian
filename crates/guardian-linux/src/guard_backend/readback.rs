use super::{Failure, Result};
use serde_json::{json, Value};

pub(super) fn parse(s: &str) -> Result<Value> {
    serde_json::from_str(s).map_err(|_| Failure::InvalidReadback)
}

fn array(value: &Value) -> Result<&[Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or(Failure::InvalidReadback)
}

/// Require the entire isolated ruleset. An added accept rule, a dormant
/// table or an altered expression invalidates the readback.
pub(super) fn policy(raw: &str, token: &str) -> Result<(u64, u64)> {
    let document = parse(raw)?;
    let [meta, table, chain, tcp, udp] = array(&document["nftables"])? else {
        return Err(Failure::InvalidReadback);
    };
    if !meta["metainfo"].is_object() {
        return Err(Failure::InvalidReadback);
    }
    let mut t = table["table"].clone();
    let mut c = chain["chain"].clone();
    for obj in [&mut t, &mut c] {
        obj.as_object_mut()
            .ok_or(Failure::InvalidReadback)?
            .remove("handle");
    }
    if t != json!({"family":"inet","name":"ng_guard","comment":token}) {
        return Err(Failure::Conflict);
    }
    if c != json!({"family":"inet","table":"ng_guard","name":"egress","type":"filter","hook":"output","prio":0,"policy":"drop"})
    {
        return Err(Failure::InvalidReadback);
    }
    let count = |row: &Value, proto: &str| -> Result<u64> {
        let mut rule = row["rule"].clone();
        rule.as_object_mut()
            .ok_or(Failure::InvalidReadback)?
            .remove("handle");
        let counter = &rule["expr"][1]["counter"];
        let packets = counter["packets"]
            .as_u64()
            .ok_or(Failure::InvalidReadback)?;
        let bytes = counter["bytes"].as_u64().ok_or(Failure::InvalidReadback)?;
        if rule
            != json!({"family":"inet","table":"ng_guard","chain":"egress","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":proto}},
            {"counter":{"packets":packets,"bytes":bytes}},{"drop":null}]})
        {
            return Err(Failure::InvalidReadback);
        }
        Ok(packets)
    };
    Ok((count(tcp, "tcp")?, count(udp, "udp")?))
}

pub(super) fn network(links: &str, routes: [&str; 2]) -> Result<bool> {
    let interfaces = parse(links)?;
    let links = array(&interfaces)?;
    if !(1..=2).contains(&links.len())
        || links[0]["ifname"] != "lo"
        || links[0]["link_type"] != "loopback"
        || !array(&links[0]["flags"])?.iter().any(|v| v == "UP")
        || links
            .get(1)
            .is_some_and(|l| l["linkinfo"]["info_kind"] != "veth" || !l["ifname"].is_string())
    {
        return Err(Failure::InvalidReadback);
    }
    for raw in routes {
        for route in array(&parse(raw)?)? {
            if !links.iter().any(|l| l["ifname"] == route["dev"])
                || route.get("gateway").is_some()
                || route.get("nexthops").is_some()
                || !matches!(route["dst"].as_str(),Some(dst) if dst!="default" && !dst.ends_with("/0"))
            {
                return Err(Failure::InvalidReadback);
            }
        }
    }
    Ok(links.len() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rules() -> Value {
        let rule = |kind: &str| {
            json!({"rule":{
                "family":"inet","table":"ng_guard","chain":"egress","handle":2,"expr":[
                    {"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":kind}},
                    {"counter":{"packets":3,"bytes":128}},{"drop":null}]
            }})
        };
        json!({"nftables":[{"metainfo":{}},
            {"table":{"family":"inet","name":"ng_guard","comment":"owner","handle":4}},
            {"chain":{"family":"inet","table":"ng_guard","name":"egress","type":"filter","hook":"output","prio":0,"policy":"drop"}},
            rule("tcp"),rule("udp")]})
    }

    #[test]
    fn matches_exact_owner_family_and_active_policy() {
        let raw = rules().to_string();
        assert_eq!(policy(&raw, "owner"), Ok((3, 3)));
        assert_eq!(policy(&raw, "previous"), Err(Failure::Conflict));
        let mut dormant = rules();
        dormant["nftables"][1]["table"]["flags"] = json!(["dormant"]);
        assert!(policy(&dormant.to_string(), "owner").is_err());
        for (from, to) in [
            ("inet", "ip"),
            ("output", "input"),
            ("tcp", "udp"),
            ("drop", "accept"),
            ("packets", "unknown"),
        ] {
            assert!(policy(&raw.replace(from, to), "owner").is_err());
        }
    }
    #[test]
    fn rejects_extra_rule_or_expression_and_missing_counter() {
        let mut doc = rules();
        doc["nftables"]
            .as_array_mut()
            .unwrap()
            .push(json!({"rule":{}}));
        assert!(policy(&doc.to_string(), "owner").is_err());
        let mut doc = rules();
        doc["nftables"][3]["rule"]["expr"][1] = json!({"accept":null});
        assert!(policy(&doc.to_string(), "owner").is_err());
        let mut doc = rules();
        doc["nftables"][3]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .push(json!({"accept":null}));
        assert!(policy(&doc.to_string(), "owner").is_err());
    }

    #[test]
    fn rejects_default_foreign_and_indirect_routes_in_either_family() {
        let lo = r#"[{"ifname":"lo","link_type":"loopback","flags":["UP"]}]"#;
        assert_eq!(network(lo, ["[]", "[]"]), Ok(true));
        for bad in [
            r#"[{"dev":"lo","dst":"default"}]"#,
            r#"[{"dev":"lo","dst":"::/0"}]"#,
            r#"[{"dev":"ens2","dst":"local"}]"#,
            r#"[{"dev":"lo","dst":"local","gateway":"x"}]"#,
        ] {
            assert!(network(lo, [bad, "[]"]).is_err());
            assert!(network(lo, ["[]", bad]).is_err());
        }
        assert!(network("[]", ["[]", "[]"]).is_err());
    }
}
