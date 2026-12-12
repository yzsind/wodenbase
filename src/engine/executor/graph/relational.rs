//! Conservative optimizations shared by the row and batch graph sources.
use super::*;
use crate::parser::{BinaryOp, Literal};

/// An outer integer equality may seed a typed graph lookup only if the
/// current snapshot proves that the projected cast is an identity. Keep
/// the original SQL predicate above the graph scan in either case.
pub(super) fn indexed_filter(
    store: &mut storage::GraphStore<'_>,
    p: &Program,
    filter: Option<&Expr>,
    columns: &[Column],
) -> Result<Option<Program>, QueryError> {
    let Some(Expr::Binary {
        left,
        op: BinaryOp::Eq,
        right,
    }) = filter
    else {
        return Ok(None);
    };
    let [Clause::Match {
        patterns,
        optional: false,
        predicate: None,
    }] = p.clauses.as_slice()
    else {
        return Ok(None);
    };
    let [pattern] = patterns.as_slice() else {
        return Ok(None);
    };
    let Some(result) = &p.result else {
        return Ok(None);
    };
    if result.limit.is_some()
        || !result.order.is_empty()
        || result.distinct
        || !pattern.steps.is_empty()
        || pattern.shortest
        || pattern.path.is_some()
        || !pattern.start.properties.is_empty()
        || pattern.start.predicate.is_some()
        || pattern.start.labels.is_empty()
    {
        return Ok(None);
    }
    let Some(name) = pattern.start.variable.as_deref() else {
        return Ok(None);
    };
    for (col, rhs) in [
        (left.as_ref(), right.as_ref()),
        (right.as_ref(), left.as_ref()),
    ] {
        let column = match col {
            Expr::Identifier(n) => n,
            Expr::CompoundIdentifier(parts) if parts.len() == 2 => &parts[1],
            _ => continue,
        };
        let integer = match rhs {
            Expr::Literal(Literal::Int(n)) => *n,
            Expr::Literal(Literal::UInt(n)) => {
                if let Ok(n) = i64::try_from(*n) {
                    n
                } else {
                    continue;
                }
            }
            Expr::Placeholder(i) => match crate::engine::params::current_param(*i) {
                Some(Value::Int(n)) => n,
                Some(Value::UInt(n)) if n <= i64::MAX as u64 => n as i64,
                _ => continue,
            },
            Expr::BoundValue(Value::Int(n)) => *n,
            Expr::BoundValue(Value::UInt(n)) if *n <= i64::MAX as u64 => *n as i64,
            _ => continue,
        };
        let mut property = None;
        let key = serde_json::Value::from(integer);
        for ((expr, _), column_def) in result.items.iter().zip(columns) {
            match expr {
                Expression::Cast(inner, Cast::Int64) => {
                    let Expression::Property(var, field) = inner.as_ref() else {
                        return Ok(None);
                    };
                    if var != name || store.seek_rank(&pattern.start.labels, field, &key)? == 0 {
                        return Ok(None);
                    }
                    if column_def.name.eq_ignore_ascii_case(column) {
                        property = Some(field);
                    }
                }
                Expression::Property(..) | Expression::ElementId(_) => {}
                _ => return Ok(None),
            }
        }
        if let Some(field) = property {
            let mut seek = p.clone();
            let slot = seek.atoms.len();
            seek.atoms.push(Expr::Literal(Literal::Int(integer)));
            let Clause::Match { patterns, .. } = &mut seek.clauses[0] else {
                unreachable!()
            };
            patterns[0]
                .start
                .properties
                .push((field.clone(), Expression::Atom(slot)));
            return Ok(Some(seek));
        }
    }
    Ok(None)
}

/// A seed SELECT is independent of graph bindings and runs once per source
/// opening. The caller already owns the enclosing SQL statement's read view.
pub(super) fn seed_rows<'p>(
    store: &mut storage::GraphStore<'_>,
    name: &'p str,
    query: &crate::parser::Select,
) -> Result<Vec<values::Bindings<'p>>, QueryError> {
    let (db, _) = store.projection_source();
    let registry = super::super::select::current_session_registry()
        .unwrap_or_else(crate::engine::session_registry::SessionRegistry::new);
    let response = super::super::select::execute_select(db, store.txn, query.clone(), &registry)?;
    let QueryResponse::ResultSet(result) = response else {
        return Err(invalid("GRAPH_TABLE seed SELECT must return a result set"));
    };
    // The SELECT's result and converted bindings coexist during conversion.
    let mut materialized = super::super::mem_budget::ScopedCharge::new(0);
    materialized.add(
        result
            .rows
            .capacity()
            .saturating_mul(std::mem::size_of::<Vec<Value>>()),
    )?;
    for fields in &result.rows {
        materialized.add(super::super::mem_budget::estimate_row_bytes(fields))?;
    }
    let mut rows = Vec::new();
    for fields in result.rows {
        crate::engine::cancel::check_cancelled()?;
        if fields.len() != result.columns.len() {
            return Err(invalid("Unexpected GRAPH_TABLE seed column count"));
        }
        let mut object = serde_json::Map::new();
        for (column, value) in result.columns.iter().zip(fields) {
            let scalar = match value {
                Value::Json(v) => {
                    let item = crate::engine::json::to_serde(&v)?;
                    if item.is_object() || item.is_array() {
                        return Err(invalid("TABLE seed columns must be scalar"));
                    }
                    item
                }
                value => values::scalar(value)?,
            };
            if object.insert(column.name.clone(), scalar).is_some() {
                return Err(invalid("Duplicate TABLE seed field"));
            }
        }
        let mut row = values::Bindings::new();
        row.insert(
            name,
            values::Bound::Scalar(serde_json::Value::Object(object)),
        );
        matching::reserve_binding(store, &row)?;
        rows.push(row);
    }
    Ok(rows)
}
