/**
 * ScamShield Deterministic Local Risk Scorer (Phase 1)
 *
 * Performs transparent, deterministic heuristic analysis on normalized URLs and hostnames.
 * Explicitly NOT a trained AI/ML model; designed with structured feature output
 * so Phase 4 ML inference can plug into the same contract.
 *
 * Security principle: Never blocks legitimate domains based solely on heuristic traits.
 * Only confirmed local blocklist matches return action: "block".
 */

import {
  extractHostname,
  getRegistrableDomain,
  isIPAddress,
  normalizeDomain,
  validateURL
} from './url-normalizer.js';

const SUSPICIOUS_HOST_KEYWORDS = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'secure',
  'account', 'update', 'wallet', 'banking', 'billing', 'support',
  'password', 'reset', 'confirm', 'auth', 'authenticate', 'claim', 'reward'
];

const HIGH_ABUSE_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click', 'link', 'zip', 'mov', 'work'
]);

/**
 * Checks if a normalized hostname matches any active entry in the local blocklist
 * (exact domain match or parent-domain match for subdomains).
 * @param {string} hostname
 * @param {Array<{ domain: string, reason?: string, source?: string, enabled?: boolean }>} blocklistEntries
 * @returns {{ matched: boolean, entry: object | null }}
 */
export function matchLocalBlocklist(hostname, blocklistEntries = []) {
  const normalizedHost = normalizeDomain(hostname);
  if (!normalizedHost || !Array.isArray(blocklistEntries)) {
    return { matched: false, entry: null };
  }

  for (const entry of blocklistEntries) {
    if (!entry || entry.enabled === false || !entry.domain) {
      continue;
    }
    const blockedDomain = normalizeDomain(entry.domain);
    if (!blockedDomain) {
      continue;
    }
    if (normalizedHost === blockedDomain || normalizedHost.endsWith(`.${blockedDomain}`)) {
      return { matched: true, entry };
    }
  }

  return { matched: false, entry: null };
}

/**
 * Extracts deterministic structural features for Phase 1 heuristics and Phase 4 ML compatibility.
 * @param {{ valid: boolean, normalizedUrl: string | null, hostname: string | null, protocol: string | null, port: string | null, pathname: string | null, hasUserInfo: boolean }} urlInfo
 */
export function extractUrlFeatures(urlInfo) {
  const host = urlInfo.hostname || '';
  const isIp = isIPAddress(host);
  const labels = isIp ? [] : host.split('.');
  const punycodeLabels = labels.filter((l) => l.startsWith('xn--'));
  const subdomainCount = isIp ? 0 : Math.max(0, labels.length - 2);
  const hyphenCount = (host.match(/-/g) || []).length;
  const digitCount = (host.match(/\d/g) || []).length;
  const fullUrl = urlInfo.normalizedUrl || '';
  const tld = labels.length > 0 ? labels[labels.length - 1] : '';

  const matchedKeywords = SUSPICIOUS_HOST_KEYWORDS.filter((kw) => host.includes(kw));

  return {
    is_ip_host: isIp,
    is_punycode: punycodeLabels.length > 0,
    punycode_label_count: punycodeLabels.length,
    subdomain_count: subdomainCount,
    host_length: host.length,
    url_length: fullUrl.length,
    hyphen_count: hyphenCount,
    digit_count: digitCount,
    has_userinfo_at: Boolean(urlInfo.hasUserInfo),
    is_http: urlInfo.protocol === 'http:',
    has_non_standard_port: Boolean(urlInfo.port),
    tld,
    high_abuse_tld: HIGH_ABUSE_TLDS.has(tld),
    suspicious_host_keywords: matchedKeywords,
    has_encoded_path: Boolean(urlInfo.pathname && /%[0-9a-f]{2}/i.test(urlInfo.pathname))
  };
}

/**
 * Scores a URL or domain deterministically against local blocklist and heuristic signals.
 * @param {string} targetInput - URL or hostname to evaluate
 * @param {Array<object>} [blocklistEntries=[]] - Local blocklist entries
 * @returns {object} Structured risk assessment result
 */
export function scoreTarget(targetInput, blocklistEntries = []) {
  const validation = validateURL(targetInput);

  if (!validation.valid || !validation.hostname) {
    return {
      valid: false,
      hostname: null,
      normalized_url: null,
      registrable_domain: null,
      risk_score: 0,
      verdict: 'invalid',
      reason: validation.error || 'Invalid URL input',
      reasons: [validation.error || 'Invalid URL input'],
      action: 'none',
      blocklist_match: false,
      matched_domain: null,
      engine: 'phase1-heuristic-v1',
      ml_ready_features: null
    };
  }

  const hostname = extractHostname(validation.normalizedUrl);
  const registrableDomain = getRegistrableDomain(hostname);
  const features = extractUrlFeatures(validation);
  const blockMatch = matchLocalBlocklist(hostname, blocklistEntries);

  // Confirmed local blocklist match takes highest priority
  if (blockMatch.matched) {
    return {
      valid: true,
      hostname,
      normalized_url: validation.normalizedUrl,
      registrable_domain: registrableDomain,
      risk_score: 95,
      verdict: 'malicious',
      reason: blockMatch.entry.reason || 'Local blocklist match',
      reasons: [blockMatch.entry.reason || 'Local blocklist match'],
      action: 'block',
      blocklist_match: true,
      matched_domain: blockMatch.entry.domain,
      engine: 'phase1-heuristic-v1',
      ml_ready_features: features
    };
  }

  // Deterministic heuristic scoring (advisory only; never auto-blocks unverified domains)
  let score = 0;
  const reasons = [];

  if (features.has_userinfo_at) {
    score += 35;
    reasons.push('URL contains @ userinfo authority obfuscation');
  }

  if (features.is_ip_host) {
    score += 25;
    reasons.push('Host uses direct IP address instead of domain name');
  }

  if (features.is_punycode) {
    score += 20;
    reasons.push('Domain uses Punycode/IDN encoding (potential homograph risk)');
  }

  if (features.subdomain_count >= 3) {
    score += 15;
    reasons.push(`Deep subdomain nesting (${features.subdomain_count} subdomains)`);
  }

  if (features.hyphen_count >= 3) {
    score += 12;
    reasons.push(`Excessive hyphens in hostname (${features.hyphen_count})`);
  }

  if (features.suspicious_host_keywords.length > 0) {
    const keywordPoints = Math.min(25, features.suspicious_host_keywords.length * 10);
    score += keywordPoints;
    reasons.push(`Sensitive keyword(s) in hostname: ${features.suspicious_host_keywords.join(', ')}`);
  }

  if (features.high_abuse_tld) {
    score += 10;
    reasons.push(`Higher-risk TLD (.${features.tld})`);
  }

  if (features.url_length > 140) {
    score += 10;
    reasons.push(`Unusually long URL (${features.url_length} characters)`);
  }

  if (features.has_non_standard_port) {
    score += 10;
    reasons.push(`Non-standard network port (${validation.port})`);
  }

  if (features.is_http && features.suspicious_host_keywords.length > 0) {
    score += 15;
    reasons.push('Unencrypted HTTP with login/account keywords');
  }

  const boundedScore = Math.min(85, score);

  let verdict = 'low_risk';
  let action = 'allow';
  if (boundedScore >= 40) {
    verdict = 'suspicious';
    action = 'warn';
  }

  const primaryReason = reasons.length > 0
    ? reasons[0]
    : 'No local blocklist match or heuristic risk indicators detected';

  return {
    valid: true,
    hostname,
    normalized_url: validation.normalizedUrl,
    registrable_domain: registrableDomain,
    risk_score: boundedScore,
    verdict,
    reason: primaryReason,
    reasons: reasons.length > 0 ? reasons : [primaryReason],
    action,
    blocklist_match: false,
    matched_domain: null,
    engine: 'phase1-heuristic-v1',
    ml_ready_features: features
  };
}
