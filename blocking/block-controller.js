/**
 * ScamShield Block Controller (Phase 1)
 *
 * Coordinates persistent state in chrome.storage.local, default rule loading,
 * serialized DNR rule synchronization, bounded event history, and warning verification.
 */

import { normalizeDomain } from '../detection/url-normalizer.js';
import {
  addDomainToEntries,
  allocateRuleId,
  listCurrentDnrRules,
  removeDomainFromEntries,
  syncDynamicRules,
  updateDomainInEntries
} from './rules-manager.js';

export const EXTENSION_VERSION = '1.0.0';
export const MAX_EVENT_HISTORY = 100;
const DEFAULT_RULES_PATH = 'rules/default-rules.json';

// Serializes state-mutating operations to prevent read-modify-write races.
let operationQueue = Promise.resolve();

function withStateLock(taskFn) {
  const next = operationQueue.then(taskFn, taskFn);
  operationQueue = next.catch(() => {});
  return next;
}

/**
 * Creates a fresh default state object matching the Phase 1 storage schema.
 * @returns {object}
 */
export function createEmptyState() {
  return {
    protectionEnabled: true,
    blockedDomains: [],
    blockedEvents: [],
    totalBlocked: 0,
    lastUpdated: null,
    version: EXTENSION_VERSION
  };
}

/**
 * Loads the packaged default test rules from rules/default-rules.json.
 * @returns {Promise<Array<object>>}
 */
export async function loadDefaultRuleDefinitions() {
  try {
    const url = chrome.runtime.getURL(DEFAULT_RULES_PATH);
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`Failed to fetch default-rules.json (${response.status})`);
    }
    const data = await response.json();
    return Array.isArray(data.defaultDomains) ? data.defaultDomains : [];
  } catch (error) {
    console.error('[ScamShield] Error loading default-rules.json:', error);
    // Safe fallback to the reserved RFC 2606 .invalid test domain only
    return [
      {
        domain: 'scamshield-test.invalid',
        reason: 'Default ScamShield reserved test domain (RFC 2606 .invalid)',
        category: 'test-verification',
        source: 'default',
        enabled: true
      }
    ];
  }
}

/**
 * Normalizes and repairs persisted storage state so every entry has valid fields and ruleId.
 * @param {object} rawState
 * @returns {object}
 */
function sanitizeLoadedState(rawState) {
  const base = createEmptyState();
  const protectionEnabled = typeof rawState?.protectionEnabled === 'boolean'
    ? rawState.protectionEnabled
    : base.protectionEnabled;

  const rawDomains = Array.isArray(rawState?.blockedDomains) ? rawState.blockedDomains : [];
  const sanitizedDomains = [];
  const seenDomains = new Set();
  const seenIds = new Set();

  for (const item of rawDomains) {
    if (!item || typeof item.domain !== 'string') {
      continue;
    }
    const normalized = normalizeDomain(item.domain);
    if (!normalized || seenDomains.has(normalized)) {
      continue;
    }
    seenDomains.add(normalized);

    const hasValidId =
      Number.isInteger(item.ruleId) && item.ruleId >= 1000 && !seenIds.has(item.ruleId);
    const ruleId = hasValidId ? item.ruleId : allocateRuleId(sanitizedDomains);
    seenIds.add(ruleId);

    sanitizedDomains.push({
      domain: normalized,
      ruleId,
      source: item.source === 'default' ? 'default' : 'custom',
      reason: typeof item.reason === 'string' && item.reason.trim()
        ? item.reason.trim().slice(0, 160)
        : 'Local blocklist entry',
      category: typeof item.category === 'string' && item.category.trim()
        ? item.category.trim().slice(0, 64)
        : 'user-blocked',
      enabled: item.enabled !== false,
      addedAt: typeof item.addedAt === 'string' ? item.addedAt : new Date().toISOString()
    });
  }

  const rawEvents = Array.isArray(rawState?.blockedEvents) ? rawState.blockedEvents : [];
  const sanitizedEvents = rawEvents
    .filter((ev) => ev && typeof ev.domain === 'string' && typeof ev.timestamp === 'string')
    .slice(0, MAX_EVENT_HISTORY);

  const totalBlocked = Number.isInteger(rawState?.totalBlocked) && rawState.totalBlocked >= 0
    ? rawState.totalBlocked
    : sanitizedEvents.length;

  return {
    protectionEnabled,
    blockedDomains: sanitizedDomains,
    blockedEvents: sanitizedEvents,
    totalBlocked,
    lastUpdated: typeof rawState?.lastUpdated === 'string' ? rawState.lastUpdated : null,
    version: EXTENSION_VERSION
  };
}

/**
 * Reads and sanitizes ScamShield state from chrome.storage.local.
 * @returns {Promise<object>}
 */
export async function readStorageState() {
  const stored = await chrome.storage.local.get([
    'protectionEnabled',
    'blockedDomains',
    'blockedEvents',
    'totalBlocked',
    'lastUpdated',
    'version'
  ]);
  return sanitizeLoadedState(stored);
}

/**
 * Persists ScamShield state to chrome.storage.local.
 * @param {object} nextState
 * @returns {Promise<object>}
 */
async function writeStorageState(nextState) {
  const payload = {
    ...nextState,
    lastUpdated: new Date().toISOString(),
    version: EXTENSION_VERSION
  };
  await chrome.storage.local.set(payload);
  return payload;
}

/**
 * Initializes state on fresh install or extension update, preserving user settings
 * and custom blocklist entries, and syncing dynamic DNR rules.
 * @param {{ reason?: string }} [details]
 * @returns {Promise<{ state: object, syncResult: object }>}
 */
export function initializeScamShield(details = {}) {
  return withStateLock(async () => {
    const raw = await chrome.storage.local.get(null);
    const hasExistingConfig = Object.prototype.hasOwnProperty.call(raw, 'blockedDomains');

    let state;
    if (!hasExistingConfig) {
      const defaults = await loadDefaultRuleDefinitions();
      let entries = [];
      for (const def of defaults) {
        const res = addDomainToEntries(entries, def.domain, {
          source: 'default',
          reason: def.reason,
          category: def.category,
          enabled: def.enabled !== false
        });
        if (res.ok) {
          entries = res.entries;
        }
      }

      state = await writeStorageState({
        ...createEmptyState(),
        protectionEnabled: typeof raw.protectionEnabled === 'boolean' ? raw.protectionEnabled : true,
        blockedDomains: entries
      });
    } else {
      state = sanitizeLoadedState(raw);
      state = await writeStorageState(state);
    }

    const syncResult = await syncDynamicRules(state);
    return { state, syncResult };
  });
}

/**
 * Restores and re-synchronizes dynamic DNR rules from saved storage state.
 * Safe to invoke on service worker restart, browser startup, or periodic alarm.
 * @returns {Promise<{ state: object, syncResult: object }>}
 */
export function restoreAndSyncRules() {
  return withStateLock(async () => {
    const raw = await chrome.storage.local.get(null);
    if (!Object.prototype.hasOwnProperty.call(raw, 'blockedDomains')) {
      const defaults = await loadDefaultRuleDefinitions();
      let entries = [];
      for (const def of defaults) {
        const res = addDomainToEntries(entries, def.domain, {
          source: 'default',
          reason: def.reason,
          category: def.category,
          enabled: def.enabled !== false
        });
        if (res.ok) {
          entries = res.entries;
        }
      }
      const initialized = await writeStorageState({
        ...createEmptyState(),
        blockedDomains: entries
      });
      const syncResult = await syncDynamicRules(initialized);
      return { state: initialized, syncResult };
    }

    const state = sanitizeLoadedState(raw);
    const syncResult = await syncDynamicRules(state);
    return { state, syncResult };
  });
}

/**
 * Returns full current state plus live DNR rule count for UI display.
 * @returns {Promise<object>}
 */
export async function getPublicState() {
  const state = await readStorageState();
  let activeDnrCount = 0;
  try {
    const rules = await listCurrentDnrRules();
    activeDnrCount = rules.length;
  } catch (error) {
    console.warn('[ScamShield] Unable to query active DNR rules:', error);
  }
  return {
    ...state,
    activeDnrCount
  };
}

/**
 * Enables or disables ScamShield protection and updates DNR rules accordingly.
 * @param {boolean} enabled
 * @returns {Promise<{ state: object, syncResult: object }>}
 */
export function setProtectionEnabled(enabled) {
  if (typeof enabled !== 'boolean') {
    throw new Error('protectionEnabled must be a boolean.');
  }

  return withStateLock(async () => {
    const current = await readStorageState();
    const updated = await writeStorageState({
      ...current,
      protectionEnabled: enabled
    });
    const syncResult = await syncDynamicRules(updated);
    return { state: updated, syncResult };
  });
}

/**
 * Adds a new domain to the local blocklist and updates dynamic DNR rules.
 * @param {string} domainInput
 * @param {{ reason?: string, category?: string }} [options]
 */
export function addBlockedDomain(domainInput, options = {}) {
  return withStateLock(async () => {
    const current = await readStorageState();
    const addRes = addDomainToEntries(current.blockedDomains, domainInput, {
      source: 'custom',
      reason: options.reason,
      category: options.category,
      enabled: true
    });

    if (!addRes.ok) {
      return {
        ok: false,
        duplicate: addRes.duplicate,
        error: addRes.error,
        state: current
      };
    }

    const updated = await writeStorageState({
      ...current,
      blockedDomains: addRes.entries
    });

    const syncResult = await syncDynamicRules(updated);
    return {
      ok: true,
      duplicate: false,
      entry: addRes.entry,
      state: updated,
      syncResult
    };
  });
}

/**
 * Removes a domain from the local blocklist (supports both custom and default test entries).
 * @param {string} domainInput
 */
export function removeBlockedDomain(domainInput) {
  return withStateLock(async () => {
    const current = await readStorageState();
    const remRes = removeDomainFromEntries(current.blockedDomains, domainInput);
    if (!remRes.ok) {
      return {
        ok: false,
        error: remRes.error,
        state: current
      };
    }

    const updated = await writeStorageState({
      ...current,
      blockedDomains: remRes.entries
    });

    const syncResult = await syncDynamicRules(updated);
    return {
      ok: true,
      removedEntry: remRes.removedEntry,
      state: updated,
      syncResult
    };
  });
}

/**
 * Updates an existing blocklist entry (e.g., toggle enabled or reason).
 * @param {string} domainInput
 * @param {{ enabled?: boolean, reason?: string }} updates
 */
export function updateBlockedDomain(domainInput, updates = {}) {
  return withStateLock(async () => {
    const current = await readStorageState();
    const updRes = updateDomainInEntries(current.blockedDomains, domainInput, updates);
    if (!updRes.ok) {
      return {
        ok: false,
        error: updRes.error,
        state: current
      };
    }

    const updated = await writeStorageState({
      ...current,
      blockedDomains: updRes.entries
    });
    const syncResult = await syncDynamicRules(updated);
    return {
      ok: true,
      entry: updRes.entry,
      state: updated,
      syncResult
    };
  });
}

/**
 * Records a blocked navigation event (strictly bounded to MAX_EVENT_HISTORY,
 * never storing query strings or authentication tokens).
 * @param {{ domain: string, reason: string, source?: string, sanitizedPath?: string | null }} eventInfo
 */
export function recordBlockedEvent(eventInfo) {
  return withStateLock(async () => {
    const current = await readStorageState();
    const domain = normalizeDomain(eventInfo?.domain);
    if (!domain) {
      return current;
    }

    // Deduplicate rapid double-fires for the same domain within 1500ms
    const latest = current.blockedEvents[0];
    if (latest && latest.domain === domain) {
      const elapsed = Date.now() - Date.parse(latest.timestamp);
      if (!Number.isNaN(elapsed) && elapsed >= 0 && elapsed < 1500) {
        return current;
      }
    }

    const eventRecord = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      domain,
      reason: typeof eventInfo.reason === 'string' && eventInfo.reason.trim()
        ? eventInfo.reason.trim().slice(0, 160)
        : 'Local blocklist match',
      source: eventInfo.source === 'default' ? 'default' : 'custom',
      path: typeof eventInfo.sanitizedPath === 'string' ? eventInfo.sanitizedPath.slice(0, 120) : '/',
      timestamp: new Date().toISOString()
    };

    const nextEvents = [eventRecord, ...current.blockedEvents].slice(0, MAX_EVENT_HISTORY);
    return writeStorageState({
      ...current,
      blockedEvents: nextEvents,
      totalBlocked: current.totalBlocked + 1
    });
  });
}

/**
 * Clears local blocked navigation event history while preserving blocklist and settings.
 */
export function clearBlockedHistory() {
  return withStateLock(async () => {
    const current = await readStorageState();
    return writeStorageState({
      ...current,
      blockedEvents: [],
      totalBlocked: 0
    });
  });
}

/**
 * Restores ScamShield to factory Phase 1 defaults using rules/default-rules.json.
 */
export function restoreDefaultSettings() {
  return withStateLock(async () => {
    const defaults = await loadDefaultRuleDefinitions();
    let entries = [];
    for (const def of defaults) {
      const res = addDomainToEntries(entries, def.domain, {
        source: 'default',
        reason: def.reason,
        category: def.category,
        enabled: def.enabled !== false
      });
      if (res.ok) {
        entries = res.entries;
      }
    }

    const resetState = await writeStorageState({
      ...createEmptyState(),
      protectionEnabled: true,
      blockedDomains: entries
    });
    const syncResult = await syncDynamicRules(resetState);
    return { state: resetState, syncResult };
  });
}

/**
 * Verifies untrusted query parameters from warning/blocked.html against trusted storage.
 * Never trusts arbitrary URL parameters; returns verified block metadata only if found in storage.
 * @param {{ domain?: string | null, ruleId?: number | null, pendingSanitizedUrl?: string | null }} params
 * @returns {Promise<object>}
 */
export async function verifyBlockedWarningContext({ domain, ruleId, pendingSanitizedUrl }) {
  const state = await readStorageState();
  const normalizedDomain = domain ? normalizeDomain(domain) : null;

  let matchedEntry = null;
  if (Number.isInteger(ruleId)) {
    matchedEntry = state.blockedDomains.find((item) => item.ruleId === ruleId) || null;
  }
  if (!matchedEntry && normalizedDomain) {
    matchedEntry = state.blockedDomains.find(
      (item) => normalizedDomain === item.domain || normalizedDomain.endsWith(`.${item.domain}`)
    ) || null;
  }

  if (!matchedEntry) {
    return {
      verified: false,
      protectionEnabled: state.protectionEnabled,
      blockedHostname: null,
      originalDestination: null,
      reason: 'Unverified navigation target (domain is not present in trusted local blocklist)',
      securityStatus: state.protectionEnabled ? 'Protection Active (Unverified Warning Target)' : 'Protection Disabled'
    };
  }

  // Only include pendingSanitizedUrl if its hostname actually matches the verified blocklist entry
  let safeDestination = `http(s)://${matchedEntry.domain}/`;
  let sanitizedPath = '/';
  if (typeof pendingSanitizedUrl === 'string' && pendingSanitizedUrl) {
    try {
      const parsed = new URL(pendingSanitizedUrl);
      const pendingHost = normalizeDomain(parsed.hostname);
      if (
        pendingHost &&
        (pendingHost === matchedEntry.domain || pendingHost.endsWith(`.${matchedEntry.domain}`))
      ) {
        // Never include search/query string or hash in displayed/logged destination
        safeDestination = `${parsed.protocol}//${pendingHost}${parsed.pathname || '/'}`;
        sanitizedPath = parsed.pathname || '/';
      }
    } catch {
      // Ignore malformed pending URL
    }
  }

  return {
    verified: true,
    protectionEnabled: state.protectionEnabled,
    blockedHostname: matchedEntry.domain,
    originalDestination: safeDestination,
    sanitizedPath,
    reason: matchedEntry.reason,
    source: matchedEntry.source,
    ruleId: matchedEntry.ruleId,
    securityStatus: state.protectionEnabled
      ? 'Blocked by Local Security Policy (Protection Active)'
      : 'Protection Currently Paused'
  };
}
