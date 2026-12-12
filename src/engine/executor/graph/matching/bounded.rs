//! Row goals for non-blocking, read-only projections. Enumerate nested
//! literal FOR inputs in lexical order without materializing their product.
use super::*;

pub(super) fn rows<'p>(
    store: &mut GraphStore<'_>,
    program: &'p Program,
    row_goal: Option<usize>,
) -> Result<Option<Vec<Bindings<'p>>>, QueryError> {
    let Some(projection) = program.result.as_ref() else {
        return Ok(None);
    };
    if projection.limit.is_none() && row_goal.is_none() {
        return Ok(None);
    }
    if projection.distinct
        || !projection.order.is_empty()
        || projection.items.iter().any(|(e, _)| e.is_aggregate())
    {
        return Ok(None);
    }
    let Some((
        Clause::Match {
            patterns,
            optional: false,
            predicate: None,
        },
        inputs,
    )) = program.clauses.split_last()
    else {
        return Ok(None);
    };
    let [pattern] = patterns.as_slice() else {
        return Ok(None);
    };
    let literal = |expr: &Expression| matches!(expr,Expression::Atom(i) if matches!(program.atoms[*i],Expr::Literal(_)));
    if !pattern.steps.is_empty()
        || pattern.path.is_some()
        || pattern.shortest
        || pattern.start.predicate.is_some()
        || !pattern.start.properties.iter().all(|(_, e)| literal(e))
        || !inputs
            .iter()
            .all(|c| matches!(c,Clause::For(_,items) if items.iter().all(&literal)))
    {
        return Ok(None);
    }
    let limit = if let Some(goal) = row_goal {
        debug_assert!(projection.limit.is_none());
        goal
    } else {
        let Some(Expression::Atom(slot)) = projection.limit.as_ref() else {
            return Ok(None);
        };
        match &program.atoms[*slot] {
            Expr::Literal(crate::parser::Literal::Int(n)) if *n >= 0 => *n as usize,
            Expr::Literal(crate::parser::Literal::UInt(n)) => {
                usize::try_from(*n).unwrap_or(usize::MAX)
            }
            Expr::Placeholder(i) => match crate::engine::params::current_param_usize(*i) {
                Some(n) => n,
                None => return Ok(None),
            },
            _ => return Ok(None),
        }
    };
    if limit == 0
        || inputs
            .iter()
            .any(|c| matches!(c, Clause::For(_,v) if v.is_empty()))
    {
        return Ok(Some(Vec::new()));
    }
    let empty = Bindings::new();
    let (starts, proof) = start_nodes(store, &program.atoms, &empty, &pattern.start, None)?;
    let mut matches = Vec::new();
    for entry in starts {
        crate::engine::cancel::check_cancelled()?;
        if match_element_with_proof(store, &program.atoms, &empty, &pattern.start, entry, proof)?
            .is_some()
        {
            store.charge(2 * std::mem::size_of::<ElementRef>())?;
            matches.push(entry);
            if matches.len() == limit {
                break;
            }
        }
    }
    if matches.is_empty() {
        return Ok(Some(Vec::new()));
    }
    store.charge(std::mem::size_of_val(inputs))?;
    let mut positions = vec![0; inputs.len()];
    let mut output = Vec::new();
    loop {
        let mut row = Bindings::new();
        for (i, clause) in inputs.iter().enumerate() {
            let Clause::For(name, items) = clause else {
                unreachable!()
            };
            let value = eval(store, &program.atoms, &row, &items[positions[i]])?;
            row.insert(name, Bound::Scalar(value));
        }
        for &entry in &matches {
            let mut out = row.clone();
            if let Some(name) = &pattern.start.variable {
                out.insert(name, Bound::Element(entry));
            }
            reserve_binding(store, &out)?;
            output.push(out);
            if output.len() == limit {
                return Ok(Some(output));
            }
        }
        let mut digit = inputs.len();
        loop {
            if digit == 0 {
                return Ok(Some(output));
            }
            digit -= 1;
            let Clause::For(_, items) = &inputs[digit] else {
                unreachable!()
            };
            positions[digit] += 1;
            if positions[digit] < items.len() {
                break;
            }
            positions[digit] = 0;
        }
    }
}
