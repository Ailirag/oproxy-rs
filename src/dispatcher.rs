use crate::config::RoutingConfig;
use crate::types::{MatchType, PlatformVersion, UnknownVersionPolicy, UpstreamTarget};
use std::cmp::Reverse;

pub trait RouteDispatcher: Send + Sync {
    fn resolve(
        &self,
        version: Option<&str>,
        current: Option<&UpstreamTarget>,
    ) -> Result<UpstreamTarget, String>;
}

#[derive(Debug, Clone)]
struct ExactRoute {
    version: PlatformVersion,
    target: UpstreamTarget,
}

#[derive(Debug, Clone)]
struct PrefixRoute {
    prefix: PlatformVersion,
    segments: usize,
    target: UpstreamTarget,
}

#[derive(Debug, Clone)]
enum RangeClause {
    Eq(PlatformVersion),
    Gt(PlatformVersion),
    Ge(PlatformVersion),
    Lt(PlatformVersion),
    Le(PlatformVersion),
    Tilde {
        lower: PlatformVersion,
        upper: PlatformVersion,
    },
}

impl RangeClause {
    fn matches(&self, v: PlatformVersion) -> bool {
        match *self {
            RangeClause::Eq(rhs) => v == rhs,
            RangeClause::Gt(rhs) => v > rhs,
            RangeClause::Ge(rhs) => v >= rhs,
            RangeClause::Lt(rhs) => v < rhs,
            RangeClause::Le(rhs) => v <= rhs,
            RangeClause::Tilde { lower, upper } => v >= lower && v < upper,
        }
    }
}

#[derive(Debug, Clone)]
struct RangeRoute {
    clauses: Vec<RangeClause>,
    target: UpstreamTarget,
}

#[derive(Debug, Clone)]
pub struct ConfigRouteDispatcher {
    unknown_version_policy: UnknownVersionPolicy,
    fallback_upstream: Option<UpstreamTarget>,
    exact_routes: Vec<ExactRoute>,
    prefix_routes: Vec<PrefixRoute>,
    range_routes: Vec<RangeRoute>,
}

impl ConfigRouteDispatcher {
    pub fn from_config(routing: &RoutingConfig) -> Result<Self, String> {
        if routing.unknown_version_policy == UnknownVersionPolicy::Fallback
            && routing.fallback_upstream.is_none()
        {
            return Err(
                "routing.fallback_upstream is required when unknown_version_policy = \"fallback\""
                    .to_string(),
            );
        }

        let fallback_upstream = routing.fallback_upstream.map(|addr| UpstreamTarget {
            name: "fallback".to_string(),
            addr,
        });

        let mut exact_routes = Vec::new();
        let mut seen_exact = std::collections::HashSet::new();
        let mut prefix_routes = Vec::new();
        let mut range_routes = Vec::new();

        for route in &routing.routes {
            let target = UpstreamTarget {
                name: route.name.clone(),
                addr: route.upstream,
            };
            let trimmed = route.pattern.trim();
            match route.match_type {
                MatchType::Exact => {
                    let version = trimmed.parse::<PlatformVersion>()?;
                    if !seen_exact.insert(version) {
                        return Err(format!(
                            "duplicate exact route for version '{version}' (pattern '{}')",
                            route.pattern
                        ));
                    }
                    exact_routes.push(ExactRoute { version, target });
                }
                MatchType::Prefix => {
                    let base = trimmed
                        .strip_suffix(".*")
                        .or_else(|| trimmed.strip_suffix('.'))
                        .unwrap_or(trimmed);
                    let (prefix, segments) = PlatformVersion::parse_with_segment_count(base)?;
                    prefix_routes.push(PrefixRoute {
                        prefix,
                        segments,
                        target,
                    });
                }
                MatchType::Range => {
                    let clauses = parse_range_clauses(trimmed)?;
                    range_routes.push(RangeRoute { clauses, target });
                }
            }
        }

        // Longest prefix wins; ties preserve declaration order.
        prefix_routes.sort_by_key(|r| Reverse(r.segments));

        Ok(Self {
            unknown_version_policy: routing.unknown_version_policy,
            fallback_upstream,
            exact_routes,
            prefix_routes,
            range_routes,
        })
    }

    fn apply_unknown_policy(&self, version: Option<&str>) -> Result<UpstreamTarget, String> {
        match self.unknown_version_policy {
            UnknownVersionPolicy::Fallback => self.fallback_upstream.clone().ok_or_else(|| {
                "routing.fallback_upstream is not configured".to_string()
            }),
            UnknownVersionPolicy::Reject => {
                let display_ver = version.unwrap_or("<не указана>");
                Err(format!(
                    "Отказано в подключении к хранилищу!\n\
                     Версия платформы Конфигуратора ({display_ver}) не настроена в маршрутизации прокси-сервера.\n\
                     Обратитесь к администратору хранилища для настройки маршрута или обновите платформу."
                ))
            }
        }
    }
}

impl RouteDispatcher for ConfigRouteDispatcher {
    fn resolve(
        &self,
        version: Option<&str>,
        current: Option<&UpstreamTarget>,
    ) -> Result<UpstreamTarget, String> {
        let Some(ver_str) = version else {
            if let Some(target) = current {
                return Ok(target.clone());
            }
            return self.apply_unknown_policy(None);
        };

        let Ok((parsed, v_segs)) = PlatformVersion::parse_with_segment_count(ver_str) else {
            return self.apply_unknown_policy(Some(ver_str));
        };

        if let Some(exact) = self.exact_routes.iter().find(|r| r.version == parsed) {
            return Ok(exact.target.clone());
        }

        if let Some(pref) = self
            .prefix_routes
            .iter()
            .find(|r| v_segs >= r.segments && segments_match(parsed, r.prefix, r.segments))
        {
            return Ok(pref.target.clone());
        }

        if let Some(range) = self
            .range_routes
            .iter()
            .find(|r| r.clauses.iter().all(|c| c.matches(parsed)))
        {
            return Ok(range.target.clone());
        }

        self.apply_unknown_policy(Some(ver_str))
    }
}

fn segments_match(version: PlatformVersion, prefix: PlatformVersion, segments: usize) -> bool {
    let v = [version.0, version.1, version.2, version.3];
    let p = [prefix.0, prefix.1, prefix.2, prefix.3];
    v[..segments] == p[..segments]
}

fn parse_range_clauses(expr: &str) -> Result<Vec<RangeClause>, String> {
    let parts: Vec<&str> = expr.split(',').map(|s| s.trim()).collect();
    if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
        return Err("empty clause in range expression".to_string());
    }

    let mut clauses = Vec::with_capacity(parts.len());
    for part in parts {
        if let Some(rest) = part.strip_prefix('~') {
            let (lower, segs) = PlatformVersion::parse_with_segment_count(rest.trim())?;
            let upper = match segs {
                1 => PlatformVersion(
                    lower
                        .0
                        .checked_add(1)
                        .ok_or_else(|| format!("tilde range '{part}' overflows u32"))?,
                    0,
                    0,
                    0,
                ),
                2 => PlatformVersion(
                    lower.0,
                    lower
                        .1
                        .checked_add(1)
                        .ok_or_else(|| format!("tilde range '{part}' overflows u32"))?,
                    0,
                    0,
                ),
                3 | 4 => PlatformVersion(
                    lower.0,
                    lower.1,
                    lower
                        .2
                        .checked_add(1)
                        .ok_or_else(|| format!("tilde range '{part}' overflows u32"))?,
                    0,
                ),
                _ => return Err(format!("invalid tilde range '{part}'")),
            };
            clauses.push(RangeClause::Tilde { lower, upper });
        } else if let Some(rest) = part.strip_prefix(">=") {
            clauses.push(RangeClause::Ge(rest.trim().parse()?));
        } else if let Some(rest) = part.strip_prefix("<=") {
            clauses.push(RangeClause::Le(rest.trim().parse()?));
        } else if let Some(rest) = part.strip_prefix('>') {
            clauses.push(RangeClause::Gt(rest.trim().parse()?));
        } else if let Some(rest) = part.strip_prefix('<') {
            clauses.push(RangeClause::Lt(rest.trim().parse()?));
        } else if let Some(rest) = part.strip_prefix('=') {
            clauses.push(RangeClause::Eq(rest.trim().parse()?));
        } else {
            clauses.push(RangeClause::Eq(part.parse()?));
        }
    }
    Ok(clauses)
}
