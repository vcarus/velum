//! Two-phase zero-leak rule snapshot evaluator and `ArcSwap` hot-reload engine (V001).

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use arc_swap::{ArcSwap, Guard};
use velum_core_types::{
    DnsResolveError, DnsResolver, DnsTier, OutboundMode, SessionMeta, TargetHost,
};

use crate::rule::{CondEval, EvalCtx};
use crate::{
    CompileWarning, CompiledRule, CompiledRuleKind, Condition, DomainTrie, GeoAsnLookup,
    RuleAction, RuleAttribution, RuleDecision, RuleParseError, RuleResources, parse_rules_text,
};

/// Maximum notable skipped/near-miss rules captured by [`RouterSnapshot::explain_evaluation`].
const MAX_EXPLAIN_SKIPPED_STEPS: usize = 32;

/// Origin layer of a compiled rule inside [`RouterSnapshot`] (`"profile"`, `"module:<id>"`, or
/// `"temp"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSource {
    /// Base rule declared in the active `.conf` profile.
    Profile,
    /// Runtime `.sgmodule` overlay rule spliced before `FINAL`.
    Module(Arc<str>),
    /// Ephemeral in-memory rule added via `velumctl rule temp add`.
    Temp,
}

impl RuleSource {
    /// Formats a stable wire label (`"profile"`, `"temp"`, or `"module:<id>"`).
    #[must_use]
    pub fn as_label(&self) -> String {
        match self {
            Self::Profile => "profile".to_owned(),
            Self::Temp => "temp".to_owned(),
            Self::Module(id) => format!("module:{id}"),
        }
    }
}

/// Per-rule hit counter snapshot exported by [`RouterSnapshot::rule_hit_counts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleHitStat {
    /// Zero-based rule index inside the snapshot.
    pub index: usize,
    /// Origin layer (`profile`, `temp`, or `module:<id>`).
    pub source: RuleSource,
    /// One-based source line number.
    pub source_line: u32,
    /// Human-readable rule summary.
    pub summary: Arc<str>,
    /// Target rule action.
    pub action: RuleAction,
    /// Cumulative match count since snapshot creation or last reset.
    pub hits: u64,
}

/// Single notable skipped or near-miss rule recorded by [`RouterSnapshot::explain_evaluation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleExplainStep {
    /// Zero-based rule index inside the snapshot.
    pub index: usize,
    /// Origin layer (`profile`, `temp`, or `module:<id>`).
    pub source: RuleSource,
    /// One-based source line number.
    pub source_line: u32,
    /// Human-readable rule summary.
    pub summary: Arc<str>,
    /// Concise explanation of why this rule did not match.
    pub reason: String,
}

/// Diagnostic trace returned by [`RouterSnapshot::explain_evaluation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleExplainTrace {
    /// Notable skipped/near-miss rules encountered before the winning rule (capped at 32).
    pub skipped: Vec<RuleExplainStep>,
    /// Origin layer of the winning rule.
    pub winning_source: RuleSource,
    /// Winning rule decision and attribution.
    pub decision: RuleDecision,
}

/// Result of Phase 1 rule evaluation before any Tier-2 DNS query is issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase1Result {
    /// A rule matched (or `FINAL` applied) without needing Tier-2 DNS resolution.
    Decided(RuleDecision),
    /// Evaluation reached a non-`no-resolve` IP/GeoIP/ASN rule while targeting an unresolved
    /// domain; caller must resolve `domain` on [`DnsTier::RuleTier2`] and resume at `resume_index`.
    NeedsTier2Dns {
        /// Unresolved destination domain requiring Tier-2 proxied resolution.
        domain: Arc<str>,
        /// Zero-based rule index where Phase 2 evaluation must resume.
        resume_index: usize,
    },
}

/// Immutable compiled rule snapshot evaluated lock-free behind [`RouterEngine`].
pub struct RouterSnapshot {
    rules: Vec<CompiledRule>,
    rule_sources: Vec<RuleSource>,
    hit_counts: Vec<AtomicU64>,
    implicit_final_hits: AtomicU64,
    /// Arena byte-trie indexing top-level `DOMAIN` and `DOMAIN-SUFFIX` rules by earliest index.
    domain_index: DomainTrie,
    /// Ascending rule indices for every rule not indexed in `domain_index`.
    non_indexed_indices: Vec<usize>,
    /// Ascending rule indices of `pre-matching` `REJECT` rules eligible for DNS-time evaluation.
    pre_match_indices: Vec<usize>,
    /// Index of the first `FINAL` rule, if present.
    final_rule_index: Option<usize>,
    geo_asn: Arc<dyn GeoAsnLookup>,
    warnings: Vec<CompileWarning>,
}

impl RouterSnapshot {
    /// Compiles a [`RouterSnapshot`] from ordered rules, a GeoIP/ASN backend, and warnings.
    #[must_use]
    pub fn new(
        rules: Vec<CompiledRule>,
        geo_asn: Arc<dyn GeoAsnLookup>,
        warnings: Vec<CompileWarning>,
    ) -> Self {
        let sources = vec![RuleSource::Profile; rules.len()];
        Self::new_with_sources(rules, sources, geo_asn, warnings)
    }

    /// Compiles a [`RouterSnapshot`] with explicit per-rule [`RuleSource`] attribution (`Profile`,
    /// `Module`, or `Temp`).
    #[must_use]
    pub fn new_with_sources(
        mut rules: Vec<CompiledRule>,
        mut rule_sources: Vec<RuleSource>,
        geo_asn: Arc<dyn GeoAsnLookup>,
        warnings: Vec<CompileWarning>,
    ) -> Self {
        rule_sources.resize(rules.len(), RuleSource::Profile);
        let hit_counts: Vec<AtomicU64> = (0..rules.len()).map(|_| AtomicU64::new(0)).collect();
        let mut domain_index = DomainTrie::new();
        let mut non_indexed_indices = Vec::new();
        let mut pre_match_indices = Vec::new();
        let mut final_rule_index = None;

        for (idx, rule) in rules.iter_mut().enumerate() {
            rule.index = idx;
            let indexed_in_trie = match &rule.kind {
                CompiledRuleKind::Match(Condition::Domain(d)) => {
                    u32::try_from(idx).is_ok_and(|rank| domain_index.insert_exact(d, rank))
                }
                CompiledRuleKind::Match(Condition::DomainSuffix(s)) => {
                    u32::try_from(idx).is_ok_and(|rank| domain_index.insert_suffix(s, rank))
                }
                CompiledRuleKind::Final { .. } => {
                    if final_rule_index.is_none() {
                        final_rule_index = Some(idx);
                    }
                    false
                }
                _ => false,
            };

            if !indexed_in_trie {
                non_indexed_indices.push(idx);
            }
            if rule.pre_matching && rule.action == RuleAction::Reject {
                pre_match_indices.push(idx);
            }
        }
        domain_index.shrink_to_fit();

        Self {
            rules,
            rule_sources,
            hit_counts,
            implicit_final_hits: AtomicU64::new(0),
            domain_index,
            non_indexed_indices,
            pre_match_indices,
            final_rule_index,
            geo_asn,
            warnings,
        }
    }

    /// Returns the origin [`RuleSource`] for compiled rule `index`, defaulting to
    /// [`RuleSource::Profile`].
    #[must_use]
    pub fn rule_source(&self, index: usize) -> &RuleSource {
        self.rule_sources.get(index).unwrap_or(&RuleSource::Profile)
    }

    /// Returns per-rule cumulative hit counts in Surge top-to-bottom evaluation order.
    #[must_use]
    pub fn rule_hit_counts(&self) -> Vec<RuleHitStat> {
        let mut stats = Vec::with_capacity(self.rules.len() + 1);
        for (idx, rule) in self.rules.iter().enumerate() {
            let hits = self
                .hit_counts
                .get(idx)
                .map_or(0, |c| c.load(Ordering::Relaxed));
            stats.push(RuleHitStat {
                index: rule.index,
                source: self.rule_source(idx).clone(),
                source_line: rule.source_line,
                summary: Arc::clone(&rule.summary),
                action: rule.action.clone(),
                hits,
            });
        }
        let implicit_hits = self.implicit_final_hits.load(Ordering::Relaxed);
        if implicit_hits > 0 {
            stats.push(RuleHitStat {
                index: self.rules.len(),
                source: RuleSource::Profile,
                source_line: 0,
                summary: Arc::from("IMPLICIT-FINAL,DIRECT"),
                action: RuleAction::Direct,
                hits: implicit_hits,
            });
        }
        stats
    }

    /// Resets every per-rule hit counter on this snapshot to zero.
    pub fn reset_hit_counts(&self) {
        for counter in &self.hit_counts {
            counter.store(0, Ordering::Relaxed);
        }
        self.implicit_final_hits.store(0, Ordering::Relaxed);
    }

    fn record_hit(&self, rule_index: usize) {
        if let Some(counter) = self.hit_counts.get(rule_index) {
            counter.fetch_add(1, Ordering::Relaxed);
        } else {
            self.implicit_final_hits.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Parses Surge `[Rule]` text with `resources` and builds a [`RouterSnapshot`].
    pub fn from_rules_text(
        text: &str,
        resources: &RuleResources,
        geo_asn: Arc<dyn GeoAsnLookup>,
    ) -> Result<Self, RuleParseError> {
        let (rules, warnings) = parse_rules_text(text, resources)?;
        Ok(Self::new(rules, geo_asn, warnings))
    }

    /// Returns the compiled rules in Surge top-to-bottom order.
    #[must_use]
    pub fn rules(&self) -> &[CompiledRule] {
        &self.rules
    }

    /// Returns non-fatal warnings emitted while compiling this snapshot.
    #[must_use]
    pub fn warnings(&self) -> &[CompileWarning] {
        &self.warnings
    }

    /// Returns the indexed arena byte-trie covering top-level `DOMAIN` and `DOMAIN-SUFFIX` rules.
    #[must_use]
    pub fn domain_trie(&self) -> &DomainTrie {
        &self.domain_index
    }

    /// Evaluates `pre-matching` domain-only `REJECT` rules at DNS query time without IP lookup.
    ///
    /// Preserves Surge top-to-bottom rule precedence: if an earlier unconditional non-`REJECT`
    /// domain rule (or `RULE-SET` domain entry) matches before any later `pre-matching` `REJECT`
    /// rule, returns `None` so allowed subdomains are never falsely blocked at DNS time.
    #[must_use]
    pub fn evaluate_dns_pre_match(&self, domain: &str) -> Option<RuleDecision> {
        let &last_pre_match_idx = self.pre_match_indices.last()?;
        let started = Instant::now();
        for rule in &self.rules[..=last_pre_match_idx] {
            match &rule.kind {
                CompiledRuleKind::Match(cond) => {
                    if cond.eval_domain_only(domain) == Some(true) {
                        if rule.pre_matching && rule.action == RuleAction::Reject {
                            self.record_hit(rule.index);
                            return Some(RuleDecision {
                                action: rule.action.clone(),
                                attribution: RuleAttribution {
                                    rule_index: rule.index,
                                    source_line: rule.source_line,
                                    rule_summary: Arc::clone(&rule.summary),
                                    rule_set_name: None,
                                    rule_set_line: None,
                                    eval_micros: elapsed_micros(started),
                                },
                                resolved_ip: None,
                            });
                        }
                        if rule.action != RuleAction::Reject {
                            return None;
                        }
                    }
                }
                CompiledRuleKind::RuleSet { name, rules, .. } => {
                    for entry in rules {
                        if entry.condition.eval_domain_only(domain) == Some(true) {
                            if rule.pre_matching && rule.action == RuleAction::Reject {
                                self.record_hit(rule.index);
                                return Some(RuleDecision {
                                    action: rule.action.clone(),
                                    attribution: RuleAttribution {
                                        rule_index: rule.index,
                                        source_line: rule.source_line,
                                        rule_summary: Arc::clone(&entry.summary),
                                        rule_set_name: Some(Arc::clone(name)),
                                        rule_set_line: Some(entry.source_line),
                                        eval_micros: elapsed_micros(started),
                                    },
                                    resolved_ip: None,
                                });
                            }
                            if rule.action != RuleAction::Reject {
                                return None;
                            }
                            break;
                        }
                    }
                }
                CompiledRuleKind::Final { .. } => {
                    if rule.action != RuleAction::Reject {
                        return None;
                    }
                }
            }
        }
        None
    }

    /// Phase 1 zero-leak evaluation in Surge top-to-bottom order.
    ///
    /// Accelerates top-level `DOMAIN` and `DOMAIN-SUFFIX` checks with the arena byte-trie while
    /// preserving exact top-to-bottom precedence across all other rule types. Pauses with
    /// [`Phase1Result::NeedsTier2Dns`] only if an unresolved domain reaches a non-`no-resolve`
    /// IP/GeoIP/ASN rule.
    #[must_use]
    pub fn evaluate_phase1(&self, meta: &SessionMeta, inbound_port: Option<u16>) -> Phase1Result {
        self.evaluate_phase1_inner(meta, inbound_port, true)
    }

    /// Read-only Phase 1 evaluation that never mutates per-rule hit counters (used by diagnostic
    /// `DryRunRule` and `ExplainRule` RPCs).
    #[must_use]
    pub fn evaluate_phase1_readonly(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
    ) -> Phase1Result {
        self.evaluate_phase1_inner(meta, inbound_port, false)
    }

    fn evaluate_phase1_inner(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
        record_hits: bool,
    ) -> Phase1Result {
        let started = Instant::now();
        let single_ip = meta.target.host.as_ip();
        let ip_slice = single_ip.as_ref().map(std::slice::from_ref);

        let earliest_trie_match = match &meta.target.host {
            TargetHost::Domain(domain) => self
                .domain_index
                .lookup(domain)
                .and_then(|v| usize::try_from(v).ok()),
            TargetHost::Ip(_) => None,
        };
        let stop_before = earliest_trie_match.unwrap_or(self.rules.len());

        let ctx = EvalCtx {
            meta,
            inbound_port,
            resolved_ips: ip_slice,
            geo_asn: self.geo_asn.as_ref(),
            force_no_resolve: false,
        };

        for &idx in &self.non_indexed_indices {
            if idx >= stop_before {
                break;
            }
            match self.eval_single_rule(&self.rules[idx], &ctx, started) {
                SingleRuleOutcome::Matched(decision) => {
                    if record_hits {
                        self.record_hit(decision.attribution.rule_index);
                    }
                    return Phase1Result::Decided(decision);
                }
                SingleRuleOutcome::NeedsDns => {
                    if let TargetHost::Domain(domain) = &meta.target.host {
                        return Phase1Result::NeedsTier2Dns {
                            domain: Arc::clone(domain),
                            resume_index: idx,
                        };
                    }
                }
                SingleRuleOutcome::NotMatched => {}
            }
        }

        if let Some(trie_idx) = earliest_trie_match {
            let rule = &self.rules[trie_idx];
            if record_hits {
                self.record_hit(rule.index);
            }
            return Phase1Result::Decided(RuleDecision {
                action: rule.action.clone(),
                attribution: RuleAttribution {
                    rule_index: rule.index,
                    source_line: rule.source_line,
                    rule_summary: Arc::clone(&rule.summary),
                    rule_set_name: None,
                    rule_set_line: None,
                    eval_micros: elapsed_micros(started),
                },
                resolved_ip: single_ip,
            });
        }

        let fallback = self.default_fallback(started, single_ip);
        if record_hits {
            self.record_hit(fallback.attribution.rule_index);
        }
        Phase1Result::Decided(fallback)
    }

    /// Phase 2 evaluation resuming at `resume_index` after Tier-2 DNS completes.
    ///
    /// When `dns_result` is `Err(DnsResolveError::Transport(_))` and the snapshot's `FINAL` rule
    /// carries `dns-failed`, immediately returns that `FINAL` decision without further scanning.
    #[must_use]
    pub fn evaluate_phase2(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
        resume_index: usize,
        dns_result: Result<&[IpAddr], &DnsResolveError>,
    ) -> RuleDecision {
        self.evaluate_phase2_inner(meta, inbound_port, resume_index, dns_result, true)
    }

    /// Read-only Phase 2 evaluation that never mutates per-rule hit counters.
    #[must_use]
    pub fn evaluate_phase2_readonly(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
        resume_index: usize,
        dns_result: Result<&[IpAddr], &DnsResolveError>,
    ) -> RuleDecision {
        self.evaluate_phase2_inner(meta, inbound_port, resume_index, dns_result, false)
    }

    fn evaluate_phase2_inner(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
        resume_index: usize,
        dns_result: Result<&[IpAddr], &DnsResolveError>,
        record_hits: bool,
    ) -> RuleDecision {
        let started = Instant::now();

        if let Err(DnsResolveError::Transport(_)) = dns_result
            && let Some(final_idx) = self.final_rule_index
        {
            let final_rule = &self.rules[final_idx];
            if matches!(
                final_rule.kind,
                CompiledRuleKind::Final { dns_failed: true }
            ) {
                if record_hits {
                    self.record_hit(final_rule.index);
                }
                return RuleDecision {
                    action: final_rule.action.clone(),
                    attribution: RuleAttribution {
                        rule_index: final_rule.index,
                        source_line: final_rule.source_line,
                        rule_summary: Arc::clone(&final_rule.summary),
                        rule_set_name: None,
                        rule_set_line: None,
                        eval_micros: elapsed_micros(started),
                    },
                    resolved_ip: None,
                };
            }
        }

        let ips: &[IpAddr] = match dns_result {
            Ok(list) => list,
            Err(_) => &[],
        };
        let fallback_ip = ips.first().copied().or_else(|| meta.target.host.as_ip());

        let ctx = EvalCtx {
            meta,
            inbound_port,
            resolved_ips: Some(ips),
            geo_asn: self.geo_asn.as_ref(),
            force_no_resolve: false,
        };

        let start = resume_index.min(self.rules.len());
        for rule in &self.rules[start..] {
            if let SingleRuleOutcome::Matched(mut decision) =
                self.eval_single_rule(rule, &ctx, started)
            {
                if decision.resolved_ip.is_none() {
                    decision.resolved_ip = fallback_ip;
                }
                if record_hits {
                    self.record_hit(decision.attribution.rule_index);
                }
                return decision;
            }
        }

        let fallback = self.default_fallback(started, fallback_ip);
        if record_hits {
            self.record_hit(fallback.attribution.rule_index);
        }
        fallback
    }

    /// Runs complete two-phase evaluation, querying `dns` on [`DnsTier::RuleTier2`] strictly when
    /// Phase 1 pauses at a non-`no-resolve` IP/GeoIP/ASN rule (V001).
    pub async fn evaluate(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
        dns: &dyn DnsResolver,
    ) -> RuleDecision {
        let total_started = Instant::now();
        match self.evaluate_phase1(meta, inbound_port) {
            Phase1Result::Decided(decision) => decision,
            Phase1Result::NeedsTier2Dns {
                domain,
                resume_index,
            } => {
                let dns_res = dns.resolve_ips(&domain, DnsTier::RuleTier2).await;
                let mut decision =
                    self.evaluate_phase2(meta, inbound_port, resume_index, dns_res.as_deref());
                decision.attribution.eval_micros = elapsed_micros(total_started);
                decision
            }
        }
    }

    /// Runs complete two-phase diagnostic evaluation without mutating per-rule hit counters.
    pub async fn evaluate_readonly(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
        dns: &dyn DnsResolver,
    ) -> RuleDecision {
        let total_started = Instant::now();
        match self.evaluate_phase1_readonly(meta, inbound_port) {
            Phase1Result::Decided(decision) => decision,
            Phase1Result::NeedsTier2Dns {
                domain,
                resume_index,
            } => {
                let dns_res = dns.resolve_ips(&domain, DnsTier::RuleTier2).await;
                let mut decision = self.evaluate_phase2_readonly(
                    meta,
                    inbound_port,
                    resume_index,
                    dns_res.as_deref(),
                );
                decision.attribution.eval_micros = elapsed_micros(total_started);
                decision
            }
        }
    }

    /// Traces rule evaluation top-to-bottom without mutating hit counters, recording up to 32
    /// notable skipped/near-miss rules (such as `no-resolve` skips and `IN-PORT`/`PROCESS-NAME`/
    /// `PROTOCOL` mismatches) alongside the winning rule and its origin layer.
    ///
    /// When `tier2_dns_failed` is `true` and the snapshot has `FINAL,...,dns-failed`, short-
    /// circuits at the first rule requiring Tier-2 DNS directly to `FINAL` to match live Phase 2.
    #[must_use]
    pub fn explain_evaluation(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
        resolved_ips: Option<&[IpAddr]>,
        tier2_dns_failed: bool,
    ) -> RuleExplainTrace {
        let started = Instant::now();
        let single_ip = meta.target.host.as_ip();
        let single_slice = single_ip.as_ref().map(std::slice::from_ref);
        let effective_ips = resolved_ips.or(single_slice);
        let fallback_ip = effective_ips.and_then(|s| s.first().copied()).or(single_ip);

        let dns_failed_final = tier2_dns_failed
            .then_some(self.final_rule_index)
            .flatten()
            .and_then(|idx| {
                let rule = &self.rules[idx];
                matches!(rule.kind, CompiledRuleKind::Final { dns_failed: true }).then_some(rule)
            });

        let ctx = EvalCtx {
            meta,
            inbound_port,
            resolved_ips: if tier2_dns_failed {
                None
            } else {
                effective_ips
            },
            geo_asn: self.geo_asn.as_ref(),
            force_no_resolve: false,
        };

        let mut skipped = Vec::new();
        for rule in &self.rules {
            match self.eval_single_rule(rule, &ctx, started) {
                SingleRuleOutcome::Matched(mut decision) => {
                    if decision.resolved_ip.is_none() {
                        decision.resolved_ip = fallback_ip;
                    }
                    return RuleExplainTrace {
                        skipped,
                        winning_source: self.rule_source(rule.index).clone(),
                        decision,
                    };
                }
                SingleRuleOutcome::NeedsDns => {
                    if skipped.len() < MAX_EXPLAIN_SKIPPED_STEPS {
                        skipped.push(RuleExplainStep {
                            index: rule.index,
                            source: self.rule_source(rule.index).clone(),
                            source_line: rule.source_line,
                            summary: Arc::clone(&rule.summary),
                            reason: if tier2_dns_failed {
                                "skipped: Tier-2 DNS resolution failed".to_owned()
                            } else {
                                "skipped: IP/GeoIP/ASN rule requires Tier-2 DNS".to_owned()
                            },
                        });
                    }
                    if let Some(final_rule) = dns_failed_final {
                        return RuleExplainTrace {
                            skipped,
                            winning_source: self.rule_source(final_rule.index).clone(),
                            decision: RuleDecision {
                                action: final_rule.action.clone(),
                                attribution: RuleAttribution {
                                    rule_index: final_rule.index,
                                    source_line: final_rule.source_line,
                                    rule_summary: Arc::clone(&final_rule.summary),
                                    rule_set_name: None,
                                    rule_set_line: None,
                                    eval_micros: elapsed_micros(started),
                                },
                                resolved_ip: None,
                            },
                        };
                    }
                }
                SingleRuleOutcome::NotMatched => {
                    if skipped.len() < MAX_EXPLAIN_SKIPPED_STEPS
                        && let Some(reason) = explain_notable_skip_reason(rule, &ctx)
                    {
                        skipped.push(RuleExplainStep {
                            index: rule.index,
                            source: self.rule_source(rule.index).clone(),
                            source_line: rule.source_line,
                            summary: Arc::clone(&rule.summary),
                            reason,
                        });
                    }
                }
            }
        }

        RuleExplainTrace {
            skipped,
            winning_source: RuleSource::Profile,
            decision: self.default_fallback(started, fallback_ip),
        }
    }

    fn eval_single_rule(
        &self,
        rule: &CompiledRule,
        ctx: &EvalCtx<'_>,
        started: Instant,
    ) -> SingleRuleOutcome {
        match &rule.kind {
            CompiledRuleKind::Match(cond) => match cond.eval(ctx) {
                CondEval::Matched(ip) => SingleRuleOutcome::Matched(RuleDecision {
                    action: rule.action.clone(),
                    attribution: RuleAttribution {
                        rule_index: rule.index,
                        source_line: rule.source_line,
                        rule_summary: Arc::clone(&rule.summary),
                        rule_set_name: None,
                        rule_set_line: None,
                        eval_micros: elapsed_micros(started),
                    },
                    resolved_ip: ip.or_else(|| ctx.meta.target.host.as_ip()),
                }),
                CondEval::NeedsDns => SingleRuleOutcome::NeedsDns,
                CondEval::NotMatched => SingleRuleOutcome::NotMatched,
            },
            CompiledRuleKind::RuleSet {
                name,
                rules,
                force_no_resolve,
            } => {
                let set_ctx = EvalCtx {
                    meta: ctx.meta,
                    inbound_port: ctx.inbound_port,
                    resolved_ips: ctx.resolved_ips,
                    geo_asn: ctx.geo_asn,
                    force_no_resolve: ctx.force_no_resolve || *force_no_resolve,
                };
                for entry in rules {
                    match entry.condition.eval(&set_ctx) {
                        CondEval::Matched(ip) => {
                            return SingleRuleOutcome::Matched(RuleDecision {
                                action: rule.action.clone(),
                                attribution: RuleAttribution {
                                    rule_index: rule.index,
                                    source_line: rule.source_line,
                                    rule_summary: Arc::clone(&entry.summary),
                                    rule_set_name: Some(Arc::clone(name)),
                                    rule_set_line: Some(entry.source_line),
                                    eval_micros: elapsed_micros(started),
                                },
                                resolved_ip: ip.or_else(|| ctx.meta.target.host.as_ip()),
                            });
                        }
                        CondEval::NeedsDns => return SingleRuleOutcome::NeedsDns,
                        CondEval::NotMatched => {}
                    }
                }
                SingleRuleOutcome::NotMatched
            }
            CompiledRuleKind::Final { .. } => SingleRuleOutcome::Matched(RuleDecision {
                action: rule.action.clone(),
                attribution: RuleAttribution {
                    rule_index: rule.index,
                    source_line: rule.source_line,
                    rule_summary: Arc::clone(&rule.summary),
                    rule_set_name: None,
                    rule_set_line: None,
                    eval_micros: elapsed_micros(started),
                },
                resolved_ip: ctx.meta.target.host.as_ip(),
            }),
        }
    }

    fn default_fallback(&self, started: Instant, resolved_ip: Option<IpAddr>) -> RuleDecision {
        RuleDecision {
            action: RuleAction::Direct,
            attribution: RuleAttribution {
                rule_index: self.rules.len(),
                source_line: 0,
                rule_summary: Arc::from("IMPLICIT-FINAL,DIRECT"),
                rule_set_name: None,
                rule_set_line: None,
                eval_micros: elapsed_micros(started),
            },
            resolved_ip,
        }
    }
}

enum SingleRuleOutcome {
    Matched(RuleDecision),
    NeedsDns,
    NotMatched,
}

fn explain_notable_skip_reason(rule: &CompiledRule, ctx: &EvalCtx<'_>) -> Option<String> {
    let unresolved_domain =
        ctx.resolved_ips.is_none() && matches!(ctx.meta.target.host, TargetHost::Domain(_));
    match &rule.kind {
        CompiledRuleKind::Match(cond) => explain_condition_skip(cond, ctx, unresolved_domain),
        CompiledRuleKind::RuleSet {
            force_no_resolve,
            rules,
            ..
        } => {
            if unresolved_domain && (*force_no_resolve || ctx.force_no_resolve) {
                let has_ip_entry = rules.iter().any(|e| {
                    matches!(
                        e.condition,
                        Condition::IpCidr { .. }
                            | Condition::GeoIp { .. }
                            | Condition::IpAsn { .. }
                    )
                });
                if has_ip_entry {
                    return Some("skipped: RULE-SET IP/GeoIP entries skipped by no-resolve".into());
                }
            }
            None
        }
        CompiledRuleKind::Final { .. } => None,
    }
}

fn explain_condition_skip(
    cond: &Condition,
    ctx: &EvalCtx<'_>,
    unresolved_domain: bool,
) -> Option<String> {
    match cond {
        Condition::IpCidr { no_resolve, .. }
        | Condition::GeoIp { no_resolve, .. }
        | Condition::IpAsn { no_resolve, .. }
            if unresolved_domain && (*no_resolve || ctx.force_no_resolve) =>
        {
            Some("skipped: no-resolve (unresolved domain)".to_owned())
        }
        Condition::InPort(_) => match ctx.inbound_port {
            Some(p) => Some(format!("skipped: IN-PORT mismatch (inbound port {p})")),
            None => Some("skipped: IN-PORT mismatch (no inbound port)".to_owned()),
        },
        Condition::ProcessName(_) => match ctx.meta.process_name.as_deref() {
            Some(name) => Some(format!("skipped: PROCESS-NAME mismatch (process '{name}')")),
            None => Some("skipped: PROCESS-NAME mismatch (no process metadata)".to_owned()),
        },
        Condition::Protocol(_) => Some(format!(
            "skipped: PROTOCOL mismatch ({:?})",
            ctx.meta.protocol
        )),
        Condition::DestPort(_) => Some(format!(
            "skipped: DEST-PORT mismatch (port {})",
            ctx.meta.target.port
        )),
        Condition::SrcIpCidr(_) => Some("skipped: SRC-IP mismatch".to_owned()),
        Condition::And(items) => items
            .iter()
            .find_map(|child| explain_condition_skip(child, ctx, unresolved_domain)),
        _ => None,
    }
}

fn elapsed_micros(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// Atomic routing mode state stored inside [`RouterEngine`] so mode switches apply immediately
/// without recompiling the rule snapshot (V001).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RoutingModeState {
    mode: OutboundMode,
    global_policy: Arc<str>,
}

/// Returns `true` when `host` targets loopback (`127.0.0.0/8`, `::1`, `localhost`) or link-local
/// space (`169.254.0.0/16`, `fe80::/10`) so `OutboundMode::Global` never loops local IPC.
fn is_loopback_or_link_local(host: &TargetHost) -> bool {
    match host {
        TargetHost::Ip(ip) => match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xffc0) == 0xfe80,
        },
        TargetHost::Domain(domain) => domain
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost"),
    }
}

/// Lock-free hot-reloadable router wrapping [`RouterSnapshot`] inside [`ArcSwap`] (V001).
pub struct RouterEngine {
    current: ArcSwap<RouterSnapshot>,
    mode_state: ArcSwap<RoutingModeState>,
}

impl RouterEngine {
    /// Creates a new [`RouterEngine`] initialized with `snapshot` in [`OutboundMode::Rule`].
    #[must_use]
    pub fn new(snapshot: Arc<RouterSnapshot>) -> Self {
        Self {
            current: ArcSwap::from(snapshot),
            mode_state: ArcSwap::from_pointee(RoutingModeState {
                mode: OutboundMode::Rule,
                global_policy: Arc::from("DIRECT"),
            }),
        }
    }

    /// Atomically updates the active [`OutboundMode`] and optionally replaces the target policy
    /// used when `mode` is [`OutboundMode::Global`].
    pub fn set_routing_mode(&self, mode: OutboundMode, global_policy: Option<Arc<str>>) {
        let next_policy =
            global_policy.unwrap_or_else(|| Arc::clone(&self.mode_state.load().global_policy));
        self.mode_state.store(Arc::new(RoutingModeState {
            mode,
            global_policy: next_policy,
        }));
    }

    /// Returns the currently active [`OutboundMode`] and configured `global_policy` target name.
    #[must_use]
    pub fn routing_mode(&self) -> (OutboundMode, Arc<str>) {
        let state = self.mode_state.load();
        (state.mode, Arc::clone(&state.global_policy))
    }

    /// Loads a lock-free guard to the currently active [`RouterSnapshot`].
    #[must_use]
    pub fn load(&self) -> Guard<Arc<RouterSnapshot>> {
        self.current.load()
    }

    /// Clones an owned `Arc` handle to the currently active [`RouterSnapshot`].
    #[must_use]
    pub fn load_full(&self) -> Arc<RouterSnapshot> {
        self.current.load_full()
    }

    /// Atomically replaces the active snapshot and returns the previous snapshot.
    pub fn swap(&self, new_snapshot: Arc<RouterSnapshot>) -> Arc<RouterSnapshot> {
        self.current.swap(new_snapshot)
    }

    /// Evaluates DNS-time `pre-matching` `REJECT` rules against the active snapshot when in
    /// [`OutboundMode::Rule`]; returns `None` in `Direct` and `Global` modes.
    #[must_use]
    pub fn evaluate_dns_pre_match(&self, domain: &str) -> Option<RuleDecision> {
        if self.mode_state.load().mode != OutboundMode::Rule {
            return None;
        }
        self.load().evaluate_dns_pre_match(domain)
    }

    /// Runs Phase 1 evaluation against the active routing mode and snapshot.
    #[must_use]
    pub fn evaluate_phase1(&self, meta: &SessionMeta, inbound_port: Option<u16>) -> Phase1Result {
        if let Some(decision) = self.override_decision(meta, Instant::now()) {
            return Phase1Result::Decided(decision);
        }
        self.load().evaluate_phase1(meta, inbound_port)
    }

    /// Runs Phase 2 evaluation against the active routing mode and snapshot.
    #[must_use]
    pub fn evaluate_phase2(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
        resume_index: usize,
        dns_result: Result<&[IpAddr], &DnsResolveError>,
    ) -> RuleDecision {
        if let Some(decision) = self.override_decision(meta, Instant::now()) {
            return decision;
        }
        self.load()
            .evaluate_phase2(meta, inbound_port, resume_index, dns_result)
    }

    /// Runs full async two-phase evaluation against a consistent snapshot pinned across DNS I/O.
    pub async fn evaluate(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
        dns: &dyn DnsResolver,
    ) -> RuleDecision {
        if let Some(decision) = self.override_decision(meta, Instant::now()) {
            return decision;
        }
        // Pin one Arc<RouterSnapshot> across the async await so hot reloads never shift indices.
        let snapshot = self.load_full();
        snapshot.evaluate(meta, inbound_port, dns).await
    }

    /// Runs full async diagnostic two-phase evaluation without mutating per-rule hit counters.
    pub async fn evaluate_readonly(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
        dns: &dyn DnsResolver,
    ) -> RuleDecision {
        if let Some(decision) = self.override_decision(meta, Instant::now()) {
            return decision;
        }
        let snapshot = self.load_full();
        snapshot.evaluate_readonly(meta, inbound_port, dns).await
    }

    fn override_decision(&self, meta: &SessionMeta, started: Instant) -> Option<RuleDecision> {
        let state = self.mode_state.load();
        match state.mode {
            OutboundMode::Rule => None,
            OutboundMode::Direct => Some(RuleDecision {
                action: RuleAction::Direct,
                attribution: RuleAttribution {
                    rule_index: usize::MAX,
                    source_line: 0,
                    rule_summary: Arc::from("OUTBOUND-MODE,DIRECT"),
                    rule_set_name: None,
                    rule_set_line: None,
                    eval_micros: elapsed_micros(started),
                },
                resolved_ip: meta.target.host.as_ip(),
            }),
            OutboundMode::Global => {
                let action = if is_loopback_or_link_local(&meta.target.host) {
                    RuleAction::Direct
                } else {
                    RuleAction::from_policy_name(&state.global_policy)
                };
                Some(RuleDecision {
                    action,
                    attribution: RuleAttribution {
                        rule_index: usize::MAX,
                        source_line: 0,
                        rule_summary: Arc::from("OUTBOUND-MODE,GLOBAL"),
                        rule_set_name: None,
                        rule_set_line: None,
                        eval_micros: elapsed_micros(started),
                    },
                    resolved_ip: meta.target.host.as_ip(),
                })
            }
        }
    }
}
