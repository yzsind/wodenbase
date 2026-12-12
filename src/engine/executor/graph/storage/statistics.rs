//! Optional, snapshot-derived graph statistics. Only costing reads this cache.
//! Never infer membership, absence, or uniqueness from a previous ANALYZE.
use super::*;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Default, Serialize)]
struct Degree {
    total: u64,
    maximum: u64,
    // 0, 1, 2-3, 4-7, ... , 32768+
    buckets: [u64; 17],
}

impl Degree {
    fn record(&mut self, n: usize) {
        self.total += n as u64;
        self.maximum = self.maximum.max(n as u64);
        let bucket = (usize::BITS - n.leading_zeros()).min(16);
        self.buckets[bucket as usize] += 1;
    }
}

#[derive(Default, Serialize)]
struct Property {
    non_null: u64,
    distinct: u64,
    max_frequency: u64,
    // Retain bounded, process-local fingerprints for costing. The public
    // summary never includes property values or their fingerprints.
    #[serde(skip)]
    common: [(u64, u64); 8],
}

fn fingerprint(key: &str) -> u64 {
    static HASH: std::sync::OnceLock<ahash::RandomState> = std::sync::OnceLock::new();
    HASH.get_or_init(ahash::RandomState::new).hash_one(key)
}

impl Property {
    fn matches(&self, expr: &Expression, atoms: &[Expr]) -> f64 {
        let average = self.non_null as f64 / self.distinct.max(1) as f64;
        if self.max_frequency <= 1 {
            return average;
        }
        let Expression::Atom(slot) = expr else {
            return average;
        };
        let value = match atoms.get(*slot) {
            Some(Expr::Literal(crate::parser::Literal::Bool(v))) => Some(Json::Bool(*v)),
            Some(Expr::Literal(literal)) => values::scalar(literal_value(literal)).ok(),
            Some(Expr::BoundValue(value)) => values::scalar(value.clone()).ok(),
            _ => None,
        };
        let Some(value) = value else {
            return average;
        };
        if value.is_null() {
            return 0.;
        }
        let hash = fingerprint(&values::distinct_value(&value).to_string());
        let mut remaining = self.non_null;
        let mut distinct = self.distinct;
        for (key, count) in self.common {
            if count == 0 {
                break;
            }
            if hash == key {
                return count as f64;
            }
            remaining -= count;
            distinct -= 1;
        }
        remaining as f64 / distinct.max(1) as f64
    }
}

#[derive(Default, Serialize)]
struct Label {
    nodes: u64,
    outgoing: Degree,
    incoming: Degree,
    undirected: Degree,
    either: Degree,
    properties: BTreeMap<String, Property>,
}

#[derive(Serialize)]
pub(crate) struct Statistics {
    generation: u64,
    snapshot_scn: u64,
    directed_edges: u64,
    undirected_edges: u64,
    all: Label,
    labels: BTreeMap<String, Label>,
    #[serde(skip)]
    _charge: ControlledMemoryCharge,
}

impl Statistics {
    fn label(&self, element: &crate::graph::Element) -> Option<&Label> {
        if element.labels.is_empty() {
            return Some(&self.all);
        }
        element
            .labels
            .iter()
            .map(|name| self.labels.get(name))
            .min_by_key(|v| v.map(|l| l.nodes))
            .flatten()
    }

    pub(crate) fn cardinality(&self, element: &crate::graph::Element, atoms: &[Expr]) -> f64 {
        let Some(label) = self.label(element) else {
            return 1.0;
        };
        let mut estimate = label.nodes as f64;
        for (key, expr) in &element.properties {
            if let Some(p) = label.properties.get(key) {
                estimate *= p.matches(expr, atoms) / label.nodes.max(1) as f64;
            }
        }
        estimate.max(1.)
    }

    pub(crate) fn fanout(&self, element: &crate::graph::Element, direction: Direction) -> f64 {
        let label = self.label(element).unwrap_or(&self.all);
        let degree = match direction {
            Direction::In => &label.incoming,
            Direction::Out => &label.outgoing,
            Direction::Undirected => &label.undirected,
            Direction::Either => &label.either,
        };
        degree.total as f64 / label.nodes.max(1) as f64
    }
}

pub(crate) fn graph_statistics(db: &Database, table: &TableSchema) -> Option<Arc<Statistics>> {
    let directory = node_locators()
        .entries
        .try_read()?
        .iter()
        .find(|e| {
            std::ptr::eq(e.database.as_ptr(), db)
                && e.table_id == table.id
                && e.generation == table.active_generation
        })?
        .directory
        .clone();
    let cached = directory.statistics.try_read()?.clone();
    cached
}

#[derive(Default)]
struct Accumulator {
    summary: Label,
    frequency: BTreeMap<String, AhHashMap<String, u64>>,
}

impl Accumulator {
    fn finish(mut self) -> Result<Label, QueryError> {
        for (field, counts) in self.frequency {
            let p = self.summary.properties.get_mut(&field).unwrap();
            if p.max_frequency <= 1 {
                continue;
            }
            for (i, (key, count)) in counts.into_iter().enumerate() {
                if i % 1024 == 0 {
                    crate::engine::cancel::check_cancelled()?;
                }
                if count > 1 && count > p.common.last().unwrap().1 {
                    *p.common.last_mut().unwrap() = (fingerprint(&key), count);
                    p.common
                        .sort_unstable_by_key(|entry| std::cmp::Reverse(entry.1));
                }
            }
        }
        Ok(self.summary)
    }

    fn record(
        &mut self,
        store: &mut GraphStore<'_>,
        props: &Map<String, Json>,
        degrees: [usize; 4],
        retained: &mut usize,
    ) -> Result<(), QueryError> {
        let [out, incoming, undirected, either] = degrees;
        self.summary.nodes += 1;
        self.summary.outgoing.record(out);
        self.summary.incoming.record(incoming);
        self.summary.undirected.record(undirected);
        self.summary.either.record(either);
        for (name, value) in props.iter().filter(|(_, v)| !v.is_null()) {
            if !self.frequency.contains_key(name) {
                store.charge(768 + 2 * name.len())?;
                *retained += 512 + name.len();
                self.frequency.insert(name.clone(), ah_hash_map());
                self.summary
                    .properties
                    .insert(name.clone(), Property::default());
            }
            let counts = self.frequency.get_mut(name).unwrap();
            let key = super::super::values::distinct_value(value).to_string();
            if !counts.contains_key(&key) {
                store.charge(128 + key.capacity())?;
            }
            let count = counts.entry(key).or_default();
            *count += 1;
            let n = *count;
            let p = self.summary.properties.get_mut(name).unwrap();
            p.non_null += 1;
            p.distinct = counts.len() as u64;
            p.max_frequency = p.max_frequency.max(n);
        }
        Ok(())
    }
}

impl GraphStore<'_> {
    pub(in crate::engine::executor::graph) fn analyze_graph(
        &mut self,
    ) -> Result<Value, QueryError> {
        let mut all = Accumulator::default();
        let mut labels = BTreeMap::<String, Accumulator>::new();
        let mut undirected_edges = 0;
        let mut retained = 2048;
        self.charge(retained)?;
        let (nodes, _, _) = self.node_candidates(&[], None)?;
        for node in nodes {
            crate::engine::cancel::check_cancelled()?;
            let out = self.adjacent(node.id, Direction::Out)?.len();
            let incoming = self.adjacent(node.id, Direction::In)?;
            let loops = incoming.iter().filter(|e| e.node == node.id).count();
            let undirected = self.adjacent(node.id, Direction::Undirected)?;
            undirected_edges += undirected.iter().filter(|e| node.id <= e.node).count() as u64;
            let degrees = [
                out,
                incoming.len(),
                undirected.len(),
                out + incoming.len() + undirected.len() - loops,
            ];
            let props = self.properties(node)?;
            all.record(self, &props, degrees, &mut retained)?;
            for (_, name) in self.node_labels(node, self.txn)? {
                if !labels.contains_key(&name) {
                    self.charge(2048 + name.len())?;
                    retained += 2048 + name.len();
                }
                labels
                    .entry(name)
                    .or_default()
                    .record(self, &props, degrees, &mut retained)?;
            }
        }
        self.charge(retained.saturating_mul(3))?;
        let charge = ControlledMemoryCharge::try_new_optional(
            ControlledMemoryCategory::DerivedCache,
            retained,
        )
        .ok_or_else(|| invalid("Insufficient graph statistics cache capacity"))?;
        let stats = Arc::new(Statistics {
            generation: self.table.active_generation,
            snapshot_scn: self.txn.snapshot_scn,
            directed_edges: all.summary.outgoing.total,
            undirected_edges,
            all: all.finish()?,
            labels: labels
                .into_iter()
                .map(|(k, v)| Ok((k, v.finish()?)))
                .collect::<Result<_, QueryError>>()?,
            _charge: charge,
        });
        let result = json(
            serde_json::to_value(&*stats).map_err(|_| invalid("Cannot encode graph statistics"))?,
        );
        crate::engine::cancel::check_cancelled()?;
        let cache = self
            .read_cache()
            .ok_or_else(|| invalid("Cannot retain graph statistics for this transaction"))?;
        let mut slot = cache.statistics.write();
        if slot
            .as_ref()
            .is_none_or(|old| old.snapshot_scn <= stats.snapshot_scn)
        {
            *slot = Some(stats);
        }
        Ok(result)
    }
}
