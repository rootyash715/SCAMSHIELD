/**
 * ScamShield Warning Page Controller (Phase 1)
 *
 * Security invariants:
 * - Never trusts query parameters directly for rendering or redirects
 * - Queries the background service worker to verify the domain against chrome.storage.local
 * - Uses textContent exclusively (never innerHTML)
 * - Never performs automatic redirects to blocked destinations
 */

const blockedHostnameEl = document.getElementById('blockedHostname');
const originalDestinationEl = document.getElementById('originalDestination');
const detectionReasonEl = document.getElementById('detectionReason');
const securityStatusBadgeEl = document.getElementById('securityStatusBadge');
const alertSummaryEl = document.getElementById('alertSummary');
const returnSafetyBtn = document.getElementById('returnSafetyBtn');
const openSettingsBtn = document.getElementById('openSettingsBtn');

function readUntrustedQueryHints() {
  const params = new URLSearchParams(window.location.search);
  const rawDomain = params.get('domain');
  const rawRuleId = params.get('ruleId');
  return {
    domain: typeof rawDomain === 'string' ? rawDomain.slice(0, 255) : null,
    ruleId: typeof rawRuleId === 'string' && /^\d+$/.test(rawRuleId) ? rawRuleId : null
  };
}

function renderVerifiedWarning(context) {
  if (!context || !context.verified) {
    blockedHostnameEl.textContent = 'Unverified or unlisted destination';
    originalDestinationEl.textContent = 'Unavailable (untrusted parameters rejected)';
    detectionReasonEl.textContent = context?.reason
      || 'The requested target could not be verified against ScamShield local rules.';
    securityStatusBadgeEl.textContent = context?.securityStatus || 'Verification Failed';
    alertSummaryEl.textContent =
      'ScamShield blocked an unverified warning-page request. No external redirect will occur.';
    return;
  }

  blockedHostnameEl.textContent = context.blockedHostname;
  originalDestinationEl.textContent = context.originalDestination || `http(s)://${context.blockedHostname}/`;
  detectionReasonEl.textContent = context.reason;
  securityStatusBadgeEl.textContent = context.securityStatus;
}

async function initWarningPage() {
  const hints = readUntrustedQueryHints();

  try {
    const response = await chrome.runtime.sendMessage({
      action: 'GET_BLOCK_DETAILS',
      domain: hints.domain,
      ruleId: hints.ruleId,
      recordEvent: true
    });

    if (response && response.ok) {
      renderVerifiedWarning(response.data);
    } else {
      renderVerifiedWarning({
        verified: false,
        reason: response?.error || 'Unable to verify block record.'
      });
    }
  } catch {
    renderVerifiedWarning({
      verified: false,
      reason: 'ScamShield background service is unavailable.'
    });
  }
}

returnSafetyBtn.addEventListener('click', async () => {
  try {
    await chrome.runtime.sendMessage({ action: 'RETURN_TO_SAFETY' });
  } catch {
    window.location.replace('about:blank');
  }
});

openSettingsBtn.addEventListener('click', () => {
  chrome.runtime.openOptionsPage();
});

initWarningPage();
