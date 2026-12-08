/**
 * ScamShield Dynamic Blocking Rules Manager (Phase 1)
 *
 * Wraps chrome.declarativeNetRequest to manage dynamic redirect rules safely:
 * - Validates and normalizes domains before creating rules
 * - Prevents duplicate rules and maintains stable positive integer rule IDs
 * - Redirects matched main_frame requests strictly to warning/blocked.html
 * - Supports subdomains safely via requestDomains (no broad wildcard patterns)
 * - Respects Chromium DNR dynamic rule limits and handles sync errors cleanly
 */

import { isIPAddress, isValidHostname, normalizeDomain } from '../detection/url-normalizer.js';

export const MIN_RULE_ID = 1000;
export const FALLBACK_MAX_DYNAMIC_RULES = 5000;
const WARNING_PAGE_PATH = 'warning/blocked.html';

/**
 * Constructs and validates the extension's internal warning page URL.
 * Guarantees no arbitrary external or script URL can ever be used as a redirect target.
 * @param {string} domain
 * @param {number} ruleId
 * @returns {string}
 */
export function buildWarningRedirectUrl(domain, ruleId) {
  const baseWarningUrl = chrome.runtime.getURL(WARNING_PAGE_PATH);
  const url = new URL(baseWarningUrl);
  url.searchParams.set('domain', domain);
  url.searchParams.set('ruleId', String(ruleId));

  const finalUrl = url.toString();
  if (!finalUrl.startsWith(baseWarningUrl)) {
    throw new Error('Security violation: constructed warning URL escaped extension origin.');
  }
  return finalUrl;
}

/**
 * Validates and normalizes a domain or IP host input for blocklist storage and DNR rules.
 * Accepts either a domain/host string or a full URL (extracting its normalized hostname).
 * @param {string} rawInput
 * @returns {{ valid: boolean, domain: string | null, isIp: boolean, error: string | null }}
 */
export function validateAndNormalizeBlockTarget(rawInput) {
  if (typeof rawInput !== 'string' || !rawInput.trim()) {
    return { valid: false, domain: null, isIp: false, error: 'Domain cannot be empty.' };
  }

  let candidate = rawInput.trim();

  // If user pasted a full HTTP(S) URL into the domain input, extract hostname cleanly
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const parsed = new URL(candidate);
      candidate = parsed.hostname;
    } catch {
      return { valid: false, domain: null, isIp: false, error: 'Invalid URL format.' };
    }
  }

  const normalized = normalizeDomain(candidate);
  if (!normalized) {
    return {
      valid: false,
      domain: null,
      isIp: false,
      error: 'Enter a valid domain name (e.g., example.invalid) without paths or ports.'
    };
  }

  const isIp = isIPAddress(normalized);
  if (!isIp && !isValidHostname(normalized)) {
    return {
      valid: false,
      domain: null,
      isIp: false,
      error: 'Invalid hostname syntax.'
    };
  }

  return { valid: true, domain: normalized, isIp, error: null };
}

/**
 * Allocates the next stable, collision-free positive integer DNR rule ID.
 * @param {Array<{ ruleId?: number }>} existingEntries
 * @returns {number}
 */
export function allocateRuleId(existingEntries = []) {
  const usedIds = new Set();
  let maxId = MIN_RULE_ID - 1;

  for (const entry of existingEntries) {
    if (entry && Number.isInteger(entry.ruleId) && entry.ruleId >= MIN_RULE_ID) {
      usedIds.add(entry.ruleId);
      if (entry.ruleId > maxId) {
        maxId = entry.ruleId;
      }
    }
  }

  let candidate = maxId + 1;
  while (usedIds.has(candidate)) {
    candidate += 1;
  }
  return candidate;
}

/**
 * Builds a single Chromium MV3 Declarative Net Request rule for a blocklist entry.
 * Never accepts raw rule objects from UI or external sources.
 * @param {{ domain: string, ruleId: number, enabled?: boolean }} entry
 * @returns {chrome.declarativeNetRequest.Rule}
 */
export function buildDnrRule(entry) {
  if (!entry || typeof entry.domain !== 'string' || !Number.isInteger(entry.ruleId) || entry.ruleId < 1) {
    throw new Error('Invalid blocklist entry for DNR rule construction.');
  }

  const normalized = normalizeDomain(entry.domain);
  if (!normalized) {
    throw new Error(`Refusing to build DNR rule for invalid domain: ${entry.domain}`);
  }

  const redirectUrl = buildWarningRedirectUrl(normalized, entry.ruleId);
  const isIp = isIPAddress(normalized);

  // Use requestDomains for DNS hostnames (matches exact domain + subdomains safely without broad wildcards).
  // Use anchored urlFilter for IP literals since DNR requestDomains expects DNS hostnames.
  const condition = isIp
    ? {
        urlFilter: `||${normalized}^`,
        resourceTypes: ['main_frame']
      }
    : {
        requestDomains: [normalized],
        resourceTypes: ['main_frame']
      };

  return {
    id: entry.ruleId,
    priority: 1,
    action: {
      type: 'redirect',
      redirect: {
        url: redirectUrl
      }
    },
    condition
  };
}

/**
 * Returns the maximum number of dynamic DNR rules allowed by the current browser.
 * @returns {number}
 */
export function getDynamicRuleLimit() {
  if (
    typeof chrome !== 'undefined' &&
    chrome.declarativeNetRequest &&
    typeof chrome.declarativeNetRequest.MAX_NUMBER_OF_DYNAMIC_RULES === 'number'
  ) {
    return chrome.declarativeNetRequest.MAX_NUMBER_OF_DYNAMIC_RULES;
  }
  return FALLBACK_MAX_DYNAMIC_RULES;
}

/**
 * Lists currently active dynamic DNR rules from Chrome.
 * @returns {Promise<chrome.declarativeNetRequest.Rule[]>}
 */
export async function listCurrentDnrRules() {
  return chrome.declarativeNetRequest.getDynamicRules();
}

/**
 * Adds a validated domain entry to an in-memory blocklist array without duplicates.
 * @param {Array<object>} existingEntries
 * @param {string} domainInput
 * @param {{ source?: 'default' | 'custom', reason?: string, category?: string, enabled?: boolean }} [options]
 * @returns {{ ok: boolean, added: boolean, duplicate: boolean, entry: object | null, entries: Array<object>, error: string | null }}
 */
export function addDomainToEntries(existingEntries, domainInput, options = {}) {
  const validation = validateAndNormalizeBlockTarget(domainInput);
  if (!validation.valid || !validation.domain) {
    return {
      ok: false,
      added: false,
      duplicate: false,
      entry: null,
      entries: existingEntries,
      error: validation.error
    };
  }

  const normalized = validation.domain;
  const existing = existingEntries.find((item) => normalizeDomain(item.domain) === normalized);
  if (existing) {
    return {
      ok: false,
      added: false,
      duplicate: true,
      entry: existing,
      entries: existingEntries,
      error: `Domain "${normalized}" is already in the local blocklist.`
    };
  }

  const maxRules = getDynamicRuleLimit();
  if (existingEntries.length >= maxRules) {
    return {
      ok: false,
      added: false,
      duplicate: false,
      entry: null,
      entries: existingEntries,
      error: `Dynamic DNR rule limit reached (${maxRules}). Remove unused domains first.`
    };
  }

  const ruleId = allocateRuleId(existingEntries);
  const entry = {
    domain: normalized,
    ruleId,
    source: options.source === 'default' ? 'default' : 'custom',
    reason: typeof options.reason === 'string' && options.reason.trim()
      ? options.reason.trim().slice(0, 160)
      : 'Added to local ScamShield blocklist',
    category: typeof options.category === 'string' && options.category.trim()
      ? options.category.trim().slice(0, 64)
      : 'user-blocked',
    enabled: options.enabled !== false,
    addedAt: new Date().toISOString()
  };

  return {
    ok: true,
    added: true,
    duplicate: false,
    entry,
    entries: [...existingEntries, entry],
    error: null
  };
}

/**
 * Removes a domain from the blocklist entries array.
 * @param {Array<object>} existingEntries
 * @param {string} domainInput
 * @returns {{ ok: boolean, removed: boolean, removedEntry: object | null, entries: Array<object>, error: string | null }}
 */
export function removeDomainFromEntries(existingEntries, domainInput) {
  const validation = validateAndNormalizeBlockTarget(domainInput);
  const lookup = validation.valid && validation.domain
    ? validation.domain
    : (typeof domainInput === 'string' ? domainInput.trim().toLowerCase() : '');

  if (!lookup) {
    return {
      ok: false,
      removed: false,
      removedEntry: null,
      entries: existingEntries,
      error: 'Invalid domain specified for removal.'
    };
  }

  const idx = existingEntries.findIndex((item) => item.domain === lookup);
  if (idx === -1) {
    return {
      ok: false,
      removed: false,
      removedEntry: null,
      entries: existingEntries,
      error: `Domain "${lookup}" was not found in the blocklist.`
    };
  }

  const removedEntry = existingEntries[idx];
  const entries = [
    ...existingEntries.slice(0, idx),
    ...existingEntries.slice(idx + 1)
  ];

  return {
    ok: true,
    removed: true,
    removedEntry,
    entries,
    error: null
  };
}

/**
 * Updates metadata or enabled state for an existing blocklist entry.
 * @param {Array<object>} existingEntries
 * @param {string} domainInput
 * @param {{ enabled?: boolean, reason?: string }} updates
 */
export function updateDomainInEntries(existingEntries, domainInput, updates = {}) {
  const validation = validateAndNormalizeBlockTarget(domainInput);
  if (!validation.valid || !validation.domain) {
    return {
      ok: false,
      updated: false,
      entry: null,
      entries: existingEntries,
      error: validation.error
    };
  }

  const idx = existingEntries.findIndex((item) => item.domain === validation.domain);
  if (idx === -1) {
    return {
      ok: false,
      updated: false,
      entry: null,
      entries: existingEntries,
      error: `Domain "${validation.domain}" not found in blocklist.`
    };
  }

  const current = existingEntries[idx];
  const nextEntry = {
    ...current,
    enabled: typeof updates.enabled === 'boolean' ? updates.enabled : current.enabled,
    reason: typeof updates.reason === 'string' && updates.reason.trim()
      ? updates.reason.trim().slice(0, 160)
      : current.reason
  };

  const entries = [...existingEntries];
  entries[idx] = nextEntry;

  return {
    ok: true,
    updated: true,
    entry: nextEntry,
    entries,
    error: null
  };
}

/**
 * Synchronizes Chrome's dynamic DNR rules to match trusted persisted blocklist state.
 * Removes stale or duplicate rules, and disables all rules when protectionEnabled is false.
 * @param {{ protectionEnabled: boolean, blockedDomains: Array<object> }} state
 * @returns {Promise<{ activeRuleCount: number, removedCount: number, addedCount: number }>}
 */
export async function syncDynamicRules(state) {
  const protectionEnabled = Boolean(state?.protectionEnabled);
  const blockedDomains = Array.isArray(state?.blockedDomains) ? state.blockedDomains : [];
  const maxRules = getDynamicRuleLimit();

  const desiredRules = [];
  if (protectionEnabled) {
    const seenDomains = new Set();
    const seenIds = new Set();

    for (const entry of blockedDomains) {
      if (!entry || entry.enabled === false) {
        continue;
      }
      const normalized = normalizeDomain(entry.domain);
      if (!normalized || seenDomains.has(normalized)) {
        continue;
      }
      if (!Number.isInteger(entry.ruleId) || entry.ruleId < 1 || seenIds.has(entry.ruleId)) {
        continue;
      }
      if (desiredRules.length >= maxRules) {
        break;
      }

      seenDomains.add(normalized);
      seenIds.add(entry.ruleId);
      desiredRules.push(buildDnrRule({ ...entry, domain: normalized }));
    }
  }

  const currentRules = await listCurrentDnrRules();
  const removeRuleIds = currentRules.map((rule) => rule.id);

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds,
    addRules: desiredRules
  });

  return {
    activeRuleCount: desiredRules.length,
    removedCount: removeRuleIds.length,
    addedCount: desiredRules.length
  };
}
