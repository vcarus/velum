//! Two-phase zero-leak rule snapshot evaluator and `ArcSwap` hot-reload engine (V001).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use arc_swap::{ArcSwap, Guard};
use velum_core_types::{DnsResolveError, DnsResolver, DnsTier, SessionMeta, TargetHost};

use crate::rule::{CondEval, EvalCtx};
use crate::{
    CompileWarning, CompiledRule, CompiledRuleKind, Condition, DomainTrie, GeoAsnLookup,
    RuleAction, RuleAttribution, RuleDecision, RuleParseError, RuleResources, parse_rules_text,
};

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
        mut rules: Vec<CompiledRule>,
        geo_asn: Arc<dyn GeoAsnLookup>,
        warnings: Vec<CompileWarning>,
    ) -> Self {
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

        Self {
            rules,
            domain_index,
            non_indexed_indices,
            pre_match_indices,
            final_rule_index,
            geo_asn,
            warnings,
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
                SingleRuleOutcome::Matched(decision) => return Phase1Result::Decided(decision),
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

        Phase1Result::Decided(self.default_fallback(started, single_ip))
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
        let started = Instant::now();

        if let Err(DnsResolveError::Transport(_)) = dns_result
            && let Some(final_idx) = self.final_rule_index
        {
            let final_rule = &self.rules[final_idx];
            if matches!(
                final_rule.kind,
                CompiledRuleKind::Final { dns_failed: true }
            ) {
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
                return decision;
            }
        }

        self.default_fallback(started, fallback_ip)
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

fn elapsed_micros(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// Lock-free hot-reloadable router wrapping [`RouterSnapshot`] inside [`ArcSwap`] (V001).
pub struct RouterEngine {
    current: ArcSwap<RouterSnapshot>,
}

impl RouterEngine {
    /// Creates a new [`RouterEngine`] initialized with `snapshot`.
    #[must_use]
    pub fn new(snapshot: Arc<RouterSnapshot>) -> Self {
        Self {
            current: ArcSwap::from(snapshot),
        }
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

    /// Evaluates DNS-time `pre-matching` `REJECT` rules against the active snapshot.
    #[must_use]
    pub fn evaluate_dns_pre_match(&self, domain: &str) -> Option<RuleDecision> {
        self.load().evaluate_dns_pre_match(domain)
    }

    /// Runs Phase 1 evaluation against the active snapshot.
    #[must_use]
    pub fn evaluate_phase1(&self, meta: &SessionMeta, inbound_port: Option<u16>) -> Phase1Result {
        self.load().evaluate_phase1(meta, inbound_port)
    }

    /// Runs Phase 2 evaluation against the active snapshot.
    #[must_use]
    pub fn evaluate_phase2(
        &self,
        meta: &SessionMeta,
        inbound_port: Option<u16>,
        resume_index: usize,
        dns_result: Result<&[IpAddr], &DnsResolveError>,
    ) -> RuleDecision {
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
        // Pin one Arc<RouterSnapshot> across the async await so hot reloads never shift indices.
        let snapshot = self.load_full();
        snapshot.evaluate(meta, inbound_port, dns).await
    }
}
