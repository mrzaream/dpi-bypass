//! Strategy presets and auto-tune ranking.

use serde::{Deserialize, Serialize};

use crate::strategy::{
    CutSpec, DecoyPayload, DecoySpec, DecoyVariant, HttpHostSpec, ReorderSpec, SegmentSpec, Step, Strategy,
    TlsRecordFragmentSpec,
};

fn seg(cuts: Vec<CutSpec>, fallback: Vec<usize>) -> Step {
    Step::Segment(SegmentSpec { cuts, fallback })
}

fn decoy(payload: DecoyPayload, variant: DecoyVariant) -> Step {
    Step::Decoy(DecoySpec { payload, variant, host: None })
}

/// Built-in strategy candidates used by Auto-tune and the default config.
pub fn presets() -> Vec<Strategy> {
    let sni_mid = vec![CutSpec::SniMid, CutSpec::HostMid];
    vec![
        Strategy {
            name: "split_sni".into(),
            steps: vec![seg(sni_mid.clone(), vec![24])],
        },
        Strategy {
            name: "split_sni_disorder".into(),
            steps: vec![seg(sni_mid.clone(), vec![24]), Step::Reorder(ReorderSpec { reverse: true })],
        },
        Strategy {
            name: "split_early_disorder".into(),
            steps: vec![seg(vec![CutSpec::Fixed(2), CutSpec::HostMid], vec![2]), Step::Reorder(ReorderSpec { reverse: true })],
        },
        Strategy {
            name: "record_frag_split".into(),
            steps: vec![
                Step::TlsRecordFragment(TlsRecordFragmentSpec {
                    cut_at_header_end: true,
                    cut_at_record_mid: true,
                    cut_at_record_boundaries: true,
                }),
                seg(vec![CutSpec::HostMid], vec![]),
                Step::Reorder(ReorderSpec { reverse: true }),
            ],
        },
        Strategy {
            name: "fake_ttl_split".into(),
            steps: vec![decoy(DecoyPayload::Auto, DecoyVariant::LowTtl(4)), seg(sni_mid.clone(), vec![24])],
        },
        Strategy {
            name: "fake_ttl_disorder".into(),
            steps: vec![
                decoy(DecoyPayload::Auto, DecoyVariant::LowTtl(5)),
                seg(sni_mid.clone(), vec![24]),
                Step::Reorder(ReorderSpec { reverse: true }),
            ],
        },
        Strategy {
            name: "fake_oow_split".into(),
            steps: vec![
                decoy(DecoyPayload::Auto, DecoyVariant::OutOfWindow { delta: 70_000 }),
                seg(sni_mid.clone(), vec![24]),
            ],
        },
        Strategy {
            name: "fake_badsum_split".into(),
            steps: vec![decoy(DecoyPayload::Auto, DecoyVariant::BadChecksum), seg(sni_mid.clone(), vec![24])],
        },
        Strategy {
            name: "fake_ttl_badsum_disorder".into(),
            steps: vec![
                decoy(DecoyPayload::Auto, DecoyVariant::LowTtlBadChecksum(3)),
                seg(vec![CutSpec::SniOffset(1), CutSpec::HostMid], vec![10]),
                Step::Reorder(ReorderSpec { reverse: true }),
            ],
        },
        Strategy {
            name: "fake_corrupt_ttl_disorder".into(),
            steps: vec![
                decoy(DecoyPayload::FakeTlsCorrupt, DecoyVariant::LowTtl(2)),
                seg(vec![CutSpec::SniMid, CutSpec::HostMid], vec![24]),
                Step::Reorder(ReorderSpec { reverse: true }),
            ],
        },
        Strategy {
            name: "http_variant_split".into(),
            steps: vec![
                Step::HttpHostVariation(HttpHostSpec { case_variation: true }),
                seg(sni_mid.clone(), vec![24]),
            ],
        },
        Strategy {
            name: "full_combo".into(),
            steps: vec![
                Step::HttpHostVariation(HttpHostSpec { case_variation: true }),
                decoy(DecoyPayload::Auto, DecoyVariant::LowTtl(6)),
                seg(vec![CutSpec::SniMid, CutSpec::HostMid], vec![24]),
                Step::Reorder(ReorderSpec { reverse: true }),
            ],
        },
    ]
}

pub fn find_preset(name: &str) -> Option<Strategy> {
    presets().into_iter().find(|s| s.name == name)
}

pub fn default_strategy() -> Strategy {
    find_preset("fake_ttl_split").unwrap_or_else(|| Strategy::passthrough("passthrough"))
}

/// Result of testing one strategy candidate against the real network.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrialResult {
    pub strategy: String,
    pub attempts: u32,
    pub successes: u32,
    pub latencies_ms: Vec<u64>,
}

impl TrialResult {
    pub fn median_latency_ms(&self) -> Option<u64> {
        if self.latencies_ms.is_empty() {
            return None;
        }
        let mut v = self.latencies_ms.clone();
        v.sort_unstable();
        let mid = v.len() / 2;
        if v.len() % 2 == 0 {
            Some((v[mid - 1] + v[mid]) / 2)
        } else {
            Some(v[mid])
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RankedStrategy {
    pub strategy: String,
    pub attempts: u32,
    pub successes: u32,
    pub success_rate: f64,
    pub median_latency_ms: Option<u64>,
}

/// Rank trials: highest success rate first, then lowest median latency, then
/// original catalog order (name as deterministic tie breaker). Trials with no
/// successes are omitted.
pub fn rank(trials: &[TrialResult]) -> Vec<RankedStrategy> {
    let mut out: Vec<RankedStrategy> = trials
        .iter()
        .filter(|t| t.attempts > 0 && t.successes > 0)
        .map(|t| RankedStrategy {
            strategy: t.strategy.clone(),
            attempts: t.attempts,
            successes: t.successes,
            success_rate: t.successes as f64 / t.attempts as f64,
            median_latency_ms: t.median_latency_ms(),
        })
        .collect();
    out.sort_by(|a, b| {
        // Compare success rates exactly using integer cross-multiplication.
        let lhs = b.successes as u64 * a.attempts as u64;
        let rhs = a.successes as u64 * b.attempts as u64;
        lhs.cmp(&rhs)
            .then_with(|| a.median_latency_ms.unwrap_or(u64::MAX).cmp(&b.median_latency_ms.unwrap_or(u64::MAX)))
            .then_with(|| a.strategy.cmp(&b.strategy))
    });
    out
}

/// Pick the best strategy name for a network, or None if nothing succeeded.
pub fn best_strategy(trials: &[TrialResult]) -> Option<String> {
    rank(trials).into_iter().next().map(|r| r.strategy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(name: &str, successes: u32, attempts: u32, lat: Vec<u64>) -> TrialResult {
        TrialResult { strategy: name.into(), attempts, successes, latencies_ms: lat }
    }

    #[test]
    fn rank_by_success_then_latency() {
        let trials = vec![
            t("a", 2, 3, vec![10, 12]),
            t("b", 3, 3, vec![90, 100]),
            t("c", 3, 3, vec![40, 50, 60]),
            t("d", 0, 3, vec![]),
        ];
        let r = rank(&trials);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].strategy, "c");
        assert_eq!(r[1].strategy, "b");
        assert_eq!(r[2].strategy, "a");
        assert_eq!(r[0].median_latency_ms, Some(50));
    }

    #[test]
    fn exact_rate_comparison() {
        let trials = vec![t("one", 1, 2, vec![1]), t("two", 2, 3, vec![999])];
        assert_eq!(best_strategy(&trials).as_deref(), Some("two"));
        assert_eq!(best_strategy(&[t("z", 0, 3, vec![])]), None);
    }

    #[test]
    fn presets_are_named_and_unique() {
        let p = presets();
        assert!(p.len() >= 8);
        let mut names: Vec<_> = p.iter().map(|s| s.name.clone()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), p.len());
        assert!(find_preset("fake_ttl_split").is_some());
        assert_eq!(default_strategy().name, "fake_ttl_split");
    }
}
