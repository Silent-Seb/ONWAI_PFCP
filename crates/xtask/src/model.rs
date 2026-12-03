//! Loads `specs/model/*.json` and turns the rows of the tables into the fields of the generated types.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::Value;

pub type Appl = [bool; 5];
const IFACES: [&str; 5] = ["sxa", "sxb", "sxc", "n4", "n4mb"];

#[derive(Debug, Clone)]
pub struct IeInfo {
    pub ty: u16,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct MsgInfo {
    pub ty: u8,
    pub name: String,
    pub appl: Appl,
}

#[derive(Debug, Clone)]
pub struct Row {
    pub name: String,
    pub p: String,
    pub cont: bool,
    pub ie: u16,
    pub multi: bool,
    pub appl: Appl,
}

#[derive(Debug, Clone)]
pub struct Table {
    pub id: String,
    pub grouped: bool,
    pub message: Option<u8>,
    pub ie_type: Option<u16>,
    pub same_as: Option<String>,
    pub rows: Vec<Row>,
}

pub struct Model {
    pub ies: Vec<IeInfo>,
    pub msgs: Vec<MsgInfo>,
    pub tables: Vec<Table>,
}

fn appl_of(v: &Value) -> Appl {
    let mut a = [false; 5];
    for (i, k) in IFACES.iter().enumerate() {
        a[i] = v[*k].as_bool().unwrap_or(false);
    }
    a
}

fn read(root: &Path, name: &str) -> Result<Value, String> {
    let p = root.join("specs/model").join(name);
    let b = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))
}

pub fn load(root: &Path) -> Result<Model, String> {
    let ies_v = read(root, "ie_types.json")?;
    let ies = ies_v
        .as_array()
        .ok_or("ie_types.json")?
        .iter()
        .filter(|i| {
            let n = i["name"].as_str().unwrap_or("");
            n != "Reserved"
                && n != "Spare"
                && !n.starts_with("Void")
                && i["type"].as_u64() != Some(381)
        })
        .map(|i| IeInfo {
            ty: i["type"].as_u64().unwrap() as u16,
            name: i["name"].as_str().unwrap().to_string(),
        })
        .collect();
    let msgs_v = read(root, "message_types.json")?;
    let msgs = msgs_v
        .as_array()
        .ok_or("message_types.json")?
        .iter()
        .filter(|m| m["name"] != "Reserved")
        .map(|m| MsgInfo {
            ty: m["type"].as_u64().unwrap() as u8,
            name: m["name"].as_str().unwrap().to_string(),
            appl: appl_of(&m["appl"]),
        })
        .collect();
    let tables_v = read(root, "tables.json")?;
    let tables = tables_v
        .as_array()
        .ok_or("tables.json")?
        .iter()
        .map(|t| Table {
            id: t["id"].as_str().unwrap().to_string(),
            grouped: t["kind"] == "grouped",
            message: t["message"].as_u64().map(|m| m as u8),
            ie_type: t["ie_type"].as_u64().map(|m| m as u16),
            same_as: t.get("same_as").and_then(|s| s.as_str()).map(String::from),
            rows: t["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| Row {
                    name: r["name"].as_str().unwrap().to_string(),
                    p: r["p"].as_str().unwrap().to_string(),
                    cont: r["cont"].as_bool().unwrap_or(false),
                    ie: r["ie"].as_u64().expect("resolved row") as u16,
                    multi: r["multi"].as_bool().unwrap_or(false),
                    appl: appl_of(&r["appl"]),
                })
                .collect(),
        })
        .collect();
    Ok(Model { ies, msgs, tables })
}

/// One generated field: all the rows of a table (or of the tables of one IE type) that carry the same IE type.
#[derive(Debug, Clone)]
pub struct Field {
    pub ie: u16,
    pub row_names: Vec<String>,
    /// 'M', 'C', 'O' or 'X' (conditional-optional).
    pub presence: char,
    pub multi: bool,
    pub appl: Appl,
    /// A plain value in the Rust struct: mandatory in every table that has the field and on every interface, and not repeatable.
    pub required: bool,
    pub ident: String,
}

fn letter(p: &str) -> char {
    match p {
        "M" => 'M',
        "C" => 'C',
        "O" => 'O',
        _ => 'X',
    }
}

fn weaker(a: char, b: char) -> char {
    if a == 'M' {
        b
    } else if b == 'M' || a == b {
        a
    } else if a == 'C' || b == 'C' {
        'C'
    } else {
        'X'
    }
}

#[derive(Clone)]
struct Entry {
    ie: u16,
    names: Vec<String>,
    presence: char,
    multi: bool,
    appl: Appl,
    rows: usize,
}

fn or(a: Appl, b: Appl) -> Appl {
    let mut o = a;
    for i in 0..5 {
        o[i] = a[i] || b[i];
    }
    o
}

fn entries_of(t: &Table, all: &[Table]) -> Vec<Entry> {
    let rows: &[Row] = match &t.same_as {
        Some(id) => {
            &all.iter()
                .find(|x| &x.id == id && !x.rows.is_empty())
                .expect("same_as table")
                .rows
        }
        None => &t.rows,
    };
    let mut out: Vec<Entry> = Vec::new();
    for r in rows {
        let p = letter(&r.p);
        if let Some(e) = out.iter_mut().find(|e| e.ie == r.ie) {
            // a continuation line of the same row is the same IE; another row of the same IE type makes it repeatable
            e.presence = weaker(e.presence, p);
            e.appl = or(e.appl, r.appl);
            e.multi |= r.multi || !r.cont;
            e.names.push(r.name.clone());
            e.rows += 1;
        } else {
            out.push(Entry {
                ie: r.ie,
                names: vec![r.name.clone()],
                presence: p,
                multi: r.multi,
                appl: r.appl,
                rows: 1,
            });
        }
    }
    out
}

/// The fields of the type that the given tables define (several tables when one IE type has more than one).
pub fn build_fields(
    tables: &[&Table],
    all: &[Table],
    ie_names: &BTreeMap<u16, String>,
    what: &str,
) -> Vec<Field> {
    let per_table: Vec<Vec<Entry>> = tables.iter().map(|t| entries_of(t, all)).collect();
    let mut order: Vec<u16> = Vec::new();
    for t in &per_table {
        for e in t {
            if !order.contains(&e.ie) {
                order.push(e.ie);
            }
        }
    }
    let mut fields: Vec<Field> = Vec::new();
    let mut used: BTreeSet<String> = BTreeSet::new();
    for ie in order {
        let es: Vec<&Entry> = per_table
            .iter()
            .filter_map(|t| t.iter().find(|e| e.ie == ie))
            .collect();
        let in_all = es.len() == per_table.len();
        let single_row = es.iter().all(|e| e.rows == 1) && es.len() == 1;
        let mut presence = 'M';
        let mut appl = [false; 5];
        let mut multi = false;
        let mut names = Vec::new();
        for e in &es {
            presence = weaker(presence, e.presence);
            appl = or(appl, e.appl);
            multi |= e.multi;
            for n in &e.names {
                if !names.contains(n) {
                    names.push(n.clone());
                }
            }
        }
        let required = in_all
            && presence == 'M'
            && appl.iter().all(|&a| a)
            && !multi
            && es.iter().all(|e| e.rows == 1);
        let ie_name = &ie_names[&ie];
        let cands = [
            if single_row {
                crate::names::snake(&names[0])
            } else {
                crate::names::snake(ie_name)
            },
            crate::names::snake(ie_name),
            format!("{}_{ie}", crate::names::snake(ie_name)),
        ];
        let ident = cands
            .iter()
            .find(|c| !used.contains(*c) && *c != "extra")
            .unwrap_or_else(|| panic!("{what}: no free field name for IE {ie}"))
            .clone();
        used.insert(ident.clone());
        fields.push(Field {
            ie,
            row_names: names,
            presence,
            multi,
            appl,
            required,
            ident,
        });
    }
    fields
}
