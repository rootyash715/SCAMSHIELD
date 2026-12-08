/**
 * ScamShield Background Service Worker (Manifest V3)
 *
 * Event-driven architecture:
 * - Never assumes continuous background uptime
 * - Reconstructs / verifies dynamic DNR rules after worker restarts and browser startups
 * - Validates all incoming runtime messages against an explicit sender + action allowlist
 * - Never accepts raw DNR rules from UI or web pages
 */

import {
  addBlockedDomain,
  clearBlockedHistory,
  getPublicState,
  initializeScamShield,
  recordBlockedEvent,
  removeBlockedDomain,
  restoreAndSyncRules,
  restoreDefaultSettings,
  setProtectionEnabled,
  updateBlockedDomain,
  verifyBlockedWarningContext
} from '../blocking/block-controller.js';
import { listCurrentDnrRules } from '../blocking/rules-manager.js';
import { scoreTarget } from '../detection/risk-scorer.js';
import { normalizeDomain } from '../detection/url-normalizer.js';

const SYNC_ALARM_NAME = 'scamshield-rule-sync';
const SYNC_INTERVAL_MINUTES = 15;

const ALLOWED_ACTIONS = new Set([
  'GET_STATE',
  'SET_PROTECTION',
  'ADD_DOMAIN',
  'REMOVE_DOMAIN',
  'UPDATE_DOMAIN',
  'SCAN_URL',
  'LIST_DNR_RULES',
  'SYNC_RULES',
  'CLEAR_HISTORY',
  'RESTORE_DEFAULTS',
  'GET_BLOCK_DETAILS',
  'RETURN_TO_SAFETY'
]);

// Ephemeral per-tab sanitized URL cache (origin + pathname only, no query/hash)
// Used solely to show sanitized destination path on warning/blocked.html.
const tabPendingNavigation = new Map();

let initPromise = null;

/**
 * Ensures storage and DNR rules are synchronized when the service worker wakes up.
 */
function ensureInitialized() {
  if (!initPromise) {
    initPromise = restoreAndSyncRules().catch((error) => {
      console.error('[ScamShield] Service worker initialization error:', error);
      initPromise = null;
      throw error;
    });
  }
  return initPromise;
}

/**
 * Registers the periodic DNR integrity check alarm idempotently.
 */
async function ensureSyncAlarm() {
  try {
    const existing = await chrome.alarms.get(SYNC_ALARM_NAME);
    if (!existing) {
      await chrome.alarms.create(SYNC_ALARM_NAME, { periodInMinutes: SYNC_INTERVAL_MINUTES });
    }
  } catch (error) {
    console.error('[ScamShield] Failed to configure sync alarm:', error);
  }
}

/**
 * Updates the extension badge to reflect protection status.
 * @param {boolean} protectionEnabled
 */
async function updateActionBadge(protectionEnabled) {
  try {
    if (protectionEnabled) {
      await chrome.action.setBadgeText({ text: '' });
    } else {
      await chrome.action.setBadgeText({ text: 'OFF' });
      await chrome.action.setBadgeBackgroundColor({ color: '#ef4444' });
    }
  } catch (error) {
    console.warn('[ScamShield] Badge update warning:', error);
  }
}

chrome.runtime.onInstalled.addListener((details) => {
  initPromise = initializeScamShield({ reason: details.reason })
    .then(async ({ state }) => {
      await ensureSyncAlarm();
      await updateActionBadge(state.protectionEnabled);
    })
    .catch((error) => {
      console.error('[ScamShield] onInstalled error:', error);
      initPromise = null;
    });
});

chrome.runtime.onStartup.addListener(() => {
  initPromise = restoreAndSyncRules()
    .then(async ({ state }) => {
      await ensureSyncAlarm();
      await updateActionBadge(state.protectionEnabled);
    })
    .catch((error) => {
      console.error('[ScamShield] onStartup error:', error);
      initPromise = null;
    });
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm?.name !== SYNC_ALARM_NAME) {
    return;
  }
  restoreAndSyncRules()
    .then(({ state }) => updateActionBadge(state.protectionEnabled))
    .catch((error) => console.error('[ScamShield] Periodic rule sync error:', error));
});

// Observe tab navigation URLs strictly to capture sanitized origin+pathname before redirect
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (!changeInfo?.url || !/^https?:\/\//i.test(changeInfo.url)) {
    return;
  }
  try {
    const parsed = new URL(changeInfo.url);
    const normalizedHost = normalizeDomain(parsed.hostname);
    if (!normalizedHost) {
      return;
    }
    // Strip query parameters and fragments for privacy
    const sanitizedUrl = `${parsed.protocol}//${normalizedHost}${parsed.pathname || '/'}`;
    tabPendingNavigation.set(tabId, {
      sanitizedUrl,
      capturedAt: Date.now()
    });
  } catch {
    // Ignore invalid transient URLs
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabPendingNavigation.delete(tabId);
});

/**
 * Handles validated internal extension messages.
 * @param {object} message
 * @param {chrome.runtime.MessageSender} sender
 */
async function handleMessage(message, sender) {
  // Reject messages from any external extension or web content script
  if (!sender || sender.id !== chrome.runtime.id) {
    return { ok: false, error: 'Unauthorized message sender.' };
  }

  if (!message || typeof message !== 'object' || typeof message.action !== 'string') {
    return { ok: false, error: 'Invalid message envelope.' };
  }

  if (!ALLOWED_ACTIONS.has(message.action)) {
    return { ok: false, error: `Action "${message.action}" is not allowed.` };
  }

  await ensureInitialized();

  switch (message.action) {
    case 'GET_STATE': {
      const state = await getPublicState();
      await updateActionBadge(state.protectionEnabled);
      return { ok: true, data: state };
    }

    case 'SET_PROTECTION': {
      if (typeof message.enabled !== 'boolean') {
        return { ok: false, error: 'Field "enabled" must be a boolean.' };
      }
      const result = await setProtectionEnabled(message.enabled);
      await updateActionBadge(result.state.protectionEnabled);
      const publicState = await getPublicState();
      return { ok: true, data: { state: publicState, syncResult: result.syncResult } };
    }

    case 'ADD_DOMAIN': {
      if (typeof message.domain !== 'string') {
        return { ok: false, error: 'Field "domain" must be a string.' };
      }
      const res = await addBlockedDomain(message.domain, {
        reason: typeof message.reason === 'string' ? message.reason : undefined,
        category: typeof message.category === 'string' ? message.category : undefined
      });
      if (!res.ok) {
        return { ok: false, duplicate: res.duplicate, error: res.error };
      }
      const publicState = await getPublicState();
      return { ok: true, data: { entry: res.entry, state: publicState, syncResult: res.syncResult } };
    }

    case 'REMOVE_DOMAIN': {
      if (typeof message.domain !== 'string') {
        return { ok: false, error: 'Field "domain" must be a string.' };
      }
      const res = await removeBlockedDomain(message.domain);
      if (!res.ok) {
        return { ok: false, error: res.error };
      }
      const publicState = await getPublicState();
      return { ok: true, data: { removedEntry: res.removedEntry, state: publicState, syncResult: res.syncResult } };
    }

    case 'UPDATE_DOMAIN': {
      if (typeof message.domain !== 'string') {
        return { ok: false, error: 'Field "domain" must be a string.' };
      }
      const updates = {
        enabled: typeof message.enabled === 'boolean' ? message.enabled : undefined,
        reason: typeof message.reason === 'string' ? message.reason : undefined
      };
      const res = await updateBlockedDomain(message.domain, updates);
      if (!res.ok) {
        return { ok: false, error: res.error };
      }
      const publicState = await getPublicState();
      return { ok: true, data: { entry: res.entry, state: publicState, syncResult: res.syncResult } };
    }

    case 'SCAN_URL': {
      if (typeof message.url !== 'string') {
        return { ok: false, error: 'Field "url" must be a string.' };
      }
      const state = await getPublicState();
      const result = scoreTarget(message.url, state.blockedDomains);
      return { ok: true, data: result };
    }

    case 'LIST_DNR_RULES': {
      const rules = await listCurrentDnrRules();
      return { ok: true, data: rules };
    }

    case 'SYNC_RULES': {
      const res = await restoreAndSyncRules();
      await updateActionBadge(res.state.protectionEnabled);
      const publicState = await getPublicState();
      return { ok: true, data: { state: publicState, syncResult: res.syncResult } };
    }

    case 'CLEAR_HISTORY': {
      await clearBlockedHistory();
      const publicState = await getPublicState();
      return { ok: true, data: publicState };
    }

    case 'RESTORE_DEFAULTS': {
      const res = await restoreDefaultSettings();
      await updateActionBadge(res.state.protectionEnabled);
      const publicState = await getPublicState();
      return { ok: true, data: { state: publicState, syncResult: res.syncResult } };
    }

    case 'GET_BLOCK_DETAILS': {
      const tabId = sender.tab?.id;
      let pendingSanitizedUrl = null;
      if (typeof tabId === 'number' && tabPendingNavigation.has(tabId)) {
        const cached = tabPendingNavigation.get(tabId);
        // Only honor pending navigation captured within the last 10 seconds
        if (cached && Date.now() - cached.capturedAt < 10000) {
          pendingSanitizedUrl = cached.sanitizedUrl;
        }
        tabPendingNavigation.delete(tabId);
      }

      const rawRuleId = message.ruleId !== undefined && message.ruleId !== null
        ? Number.parseInt(String(message.ruleId), 10)
        : null;
      const parsedRuleId = Number.isInteger(rawRuleId) ? rawRuleId : null;

      const context = await verifyBlockedWarningContext({
        domain: typeof message.domain === 'string' ? message.domain : null,
        ruleId: parsedRuleId,
        pendingSanitizedUrl
      });

      if (context.verified && message.recordEvent === true) {
        await recordBlockedEvent({
          domain: context.blockedHostname,
          reason: context.reason,
          source: context.source,
          sanitizedPath: context.sanitizedPath
        });
      }

      return { ok: true, data: context };
    }

    case 'RETURN_TO_SAFETY': {
      const tabId = sender.tab?.id;
      if (typeof tabId === 'number') {
        await chrome.tabs.update(tabId, { url: 'chrome://newtab/' }).catch(async () => {
          // Fallback for Chromium forks where chrome://newtab/ differs
          await chrome.tabs.update(tabId, { url: 'about:blank' });
        });
      }
      return { ok: true, data: { redirected: true } };
    }

    default:
      return { ok: false, error: 'Unsupported action.' };
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender)
    .then((response) => sendResponse(response))
    .catch((error) => {
      console.error('[ScamShield] Message handler error:', error);
      sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : 'Unexpected background error.'
      });
    });

  // Keep message channel open for async response
  return true;
});

// Run non-blocking initialization when service worker boots
ensureInitialized()
  .then(({ state }) => {
    ensureSyncAlarm();
    updateActionBadge(state.protectionEnabled);
  })
  .catch(() => {});
