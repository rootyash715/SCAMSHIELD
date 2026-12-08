/**
 * ScamShield Popup Controller (Phase 1)
 * Uses safe DOM creation (textContent only, never innerHTML) and communicates
 * strictly with the background service worker via validated runtime messages.
 */

const elements = {
  statusBadge: document.getElementById('statusBadge'),
  statusBadgeText: document.getElementById('statusBadgeText'),
  protectionCard: document.querySelector('.protection-card'),
  protectionToggle: document.getElementById('protectionToggle'),
  securityStatusText: document.getElementById('securityStatusText'),
  blockedDomainsCount: document.getElementById('blockedDomainsCount'),
  blockedEventsCount: document.getElementById('blockedEventsCount'),
  dnrSyncLabel: document.getElementById('dnrSyncLabel'),
  feedbackBanner: document.getElementById('feedbackBanner'),
  scanForm: document.getElementById('scanForm'),
  scanUrlInput: document.getElementById('scanUrlInput'),
  scanResultBox: document.getElementById('scanResultBox'),
  scanVerdictBadge: document.getElementById('scanVerdictBadge'),
  scanScoreText: document.getElementById('scanScoreText'),
  scanHostname: document.getElementById('scanHostname'),
  scanBlocklistMatch: document.getElementById('scanBlocklistMatch'),
  scanReason: document.getElementById('scanReason'),
  blockScannedBtn: document.getElementById('blockScannedBtn'),
  addDomainForm: document.getElementById('addDomainForm'),
  addDomainInput: document.getElementById('addDomainInput'),
  defaultDomainsList: document.getElementById('defaultDomainsList'),
  customDomainsList: document.getElementById('customDomainsList'),
  recentActivityList: document.getElementById('recentActivityList'),
  aboutPanel: document.getElementById('aboutPanel'),
  aboutBtn: document.getElementById('aboutBtn'),
  closeAboutBtn: document.getElementById('closeAboutBtn'),
  openSettingsBtn: document.getElementById('openSettingsBtn'),
  versionLabel: document.getElementById('versionLabel')
};

let lastScannedHost = null;
let feedbackTimer = null;

async function sendAction(payload) {
  const response = await chrome.runtime.sendMessage(payload);
  if (!response || typeof response !== 'object') {
    throw new Error('No response from ScamShield background worker.');
  }
  return response;
}

function showFeedback(message, type = 'success') {
  clearTimeout(feedbackTimer);
  elements.feedbackBanner.textContent = message;
  elements.feedbackBanner.className = `feedback-banner ${
    type === 'error' ? 'feedback-error' : 'feedback-success'
  }`;
  feedbackTimer = setTimeout(() => {
    elements.feedbackBanner.classList.add('hidden');
  }, 4000);
}

function formatTimestamp(isoString) {
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return 'Unknown time';
  }
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}

function createEmptyItem(message) {
  const li = document.createElement('li');
  li.className = 'empty-state';
  li.textContent = message;
  return li;
}

function renderDomainList(container, items, emptyMessage) {
  container.replaceChildren();
  if (!items || items.length === 0) {
    container.appendChild(createEmptyItem(emptyMessage));
    return;
  }

  for (const entry of items) {
    const li = document.createElement('li');
    li.className = 'list-item';

    const main = document.createElement('div');
    main.className = 'item-main';

    const domainEl = document.createElement('span');
    domainEl.className = 'item-domain';
    domainEl.textContent = entry.domain;

    const metaEl = document.createElement('span');
    metaEl.className = 'item-meta';
    metaEl.textContent = entry.reason || 'Local blocklist entry';

    main.appendChild(domainEl);
    main.appendChild(metaEl);

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'remove-btn';
    removeBtn.textContent = 'Remove';
    removeBtn.setAttribute('aria-label', `Remove ${entry.domain}`);
    removeBtn.addEventListener('click', () => handleRemoveDomain(entry.domain));

    li.appendChild(main);
    li.appendChild(removeBtn);
    container.appendChild(li);
  }
}

function renderRecentActivity(events) {
  elements.recentActivityList.replaceChildren();
  if (!events || events.length === 0) {
    elements.recentActivityList.appendChild(
      createEmptyItem('No blocked navigation events recorded yet.')
    );
    return;
  }

  for (const ev of events.slice(0, 8)) {
    const li = document.createElement('li');
    li.className = 'list-item';

    const main = document.createElement('div');
    main.className = 'item-main';

    const domainEl = document.createElement('span');
    domainEl.className = 'item-domain';
    domainEl.textContent = ev.domain;

    const metaEl = document.createElement('span');
    metaEl.className = 'item-meta';
    metaEl.textContent = `${formatTimestamp(ev.timestamp)} • ${ev.reason}`;

    main.appendChild(domainEl);
    main.appendChild(metaEl);
    li.appendChild(main);
    elements.recentActivityList.appendChild(li);
  }
}

function renderState(state) {
  const enabled = Boolean(state.protectionEnabled);
  elements.protectionToggle.checked = enabled;

  if (enabled) {
    elements.statusBadge.className = 'status-pill status-active';
    elements.statusBadgeText.textContent = 'PROTECTED';
    elements.protectionCard.classList.remove('is-paused');
    elements.securityStatusText.textContent = 'Active local DNR blocking is enabled.';
  } else {
    elements.statusBadge.className = 'status-pill status-paused';
    elements.statusBadgeText.textContent = 'PAUSED';
    elements.protectionCard.classList.add('is-paused');
    elements.securityStatusText.textContent = 'Protection disabled. Browser is not protected.';
  }

  const domains = Array.isArray(state.blockedDomains) ? state.blockedDomains : [];
  const defaultDomains = domains.filter((d) => d.source === 'default');
  const customDomains = domains.filter((d) => d.source !== 'default');

  elements.blockedDomainsCount.textContent = String(domains.length);
  elements.blockedEventsCount.textContent = String(state.totalBlocked || 0);
  elements.dnrSyncLabel.textContent = `${state.activeDnrCount ?? 0} DNR Rules`;
  elements.versionLabel.textContent = `Version ${state.version || '1.0.0'}`;

  renderDomainList(
    elements.defaultDomainsList,
    defaultDomains,
    'Default test domain removed. Restore in Settings if needed.'
  );
  renderDomainList(
    elements.customDomainsList,
    customDomains,
    'No custom blocked domains added.'
  );
  renderRecentActivity(state.blockedEvents || []);
}

function renderScanResult(result) {
  elements.scanResultBox.classList.remove('hidden');

  if (!result.valid) {
    elements.scanVerdictBadge.className = 'tag tag-danger';
    elements.scanVerdictBadge.textContent = 'INVALID';
    elements.scanScoreText.textContent = 'Score: -';
    elements.scanHostname.textContent = 'Invalid URL';
    elements.scanBlocklistMatch.textContent = 'No';
    elements.scanReason.textContent = result.reason || 'Malformed URL input.';
    elements.blockScannedBtn.classList.add('hidden');
    lastScannedHost = null;
    return;
  }

  lastScannedHost = result.hostname;
  elements.scanHostname.textContent = result.hostname || '-';
  elements.scanScoreText.textContent = `Score: ${result.risk_score}/100`;
  elements.scanBlocklistMatch.textContent = result.blocklist_match
    ? `Matched (${result.matched_domain})`
    : 'Not listed';
  elements.scanReason.textContent = result.reason || '-';

  if (result.verdict === 'malicious') {
    elements.scanVerdictBadge.className = 'tag tag-danger';
    elements.scanVerdictBadge.textContent = 'MALICIOUS';
    elements.blockScannedBtn.classList.add('hidden');
  } else if (result.verdict === 'suspicious') {
    elements.scanVerdictBadge.className = 'tag tag-warn';
    elements.scanVerdictBadge.textContent = 'SUSPICIOUS';
    elements.blockScannedBtn.classList.remove('hidden');
  } else {
    elements.scanVerdictBadge.className = 'tag tag-safe';
    elements.scanVerdictBadge.textContent = 'LOW RISK';
    elements.blockScannedBtn.classList.remove('hidden');
  }
}

async function loadInitialState() {
  try {
    const res = await sendAction({ action: 'GET_STATE' });
    if (res.ok) {
      renderState(res.data);
    } else {
      showFeedback(res.error || 'Failed to load ScamShield state.', 'error');
    }
  } catch (error) {
    showFeedback(error.message, 'error');
  }

  // Prefill URL scanner input with active tab URL if it is HTTP/HTTPS
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const activeUrl = tabs?.[0]?.url;
    if (activeUrl && /^https?:\/\//i.test(activeUrl) && !elements.scanUrlInput.value) {
      elements.scanUrlInput.value = activeUrl;
    }
  } catch {
    // Active tab lookup is optional convenience
  }
}

async function handleToggleProtection() {
  const nextEnabled = elements.protectionToggle.checked;
  try {
    const res = await sendAction({ action: 'SET_PROTECTION', enabled: nextEnabled });
    if (res.ok) {
      renderState(res.data.state);
      showFeedback(
        nextEnabled ? 'ScamShield protection enabled.' : 'ScamShield protection paused.',
        nextEnabled ? 'success' : 'error'
      );
    } else {
      elements.protectionToggle.checked = !nextEnabled;
      showFeedback(res.error || 'Failed to update protection setting.', 'error');
    }
  } catch (error) {
    elements.protectionToggle.checked = !nextEnabled;
    showFeedback(error.message, 'error');
  }
}

async function handleScanSubmit(event) {
  event.preventDefault();
  const targetUrl = elements.scanUrlInput.value.trim();
  if (!targetUrl) {
    showFeedback('Enter a URL to scan.', 'error');
    return;
  }

  try {
    const res = await sendAction({ action: 'SCAN_URL', url: targetUrl });
    if (res.ok) {
      renderScanResult(res.data);
    } else {
      showFeedback(res.error || 'URL scan failed.', 'error');
    }
  } catch (error) {
    showFeedback(error.message, 'error');
  }
}

async function handleAddDomain(domainValue, reason) {
  try {
    const res = await sendAction({
      action: 'ADD_DOMAIN',
      domain: domainValue,
      reason: reason || 'Added via ScamShield popup'
    });
    if (res.ok) {
      elements.addDomainInput.value = '';
      renderState(res.data.state);
      showFeedback(`Blocked domain added: ${res.data.entry.domain}`, 'success');

      // Refresh scan panel if the newly added domain matches the scanned host
      if (lastScannedHost && elements.scanUrlInput.value.trim()) {
        const scanRes = await sendAction({ action: 'SCAN_URL', url: elements.scanUrlInput.value.trim() });
        if (scanRes.ok) {
          renderScanResult(scanRes.data);
        }
      }
    } else {
      showFeedback(res.error || 'Could not add domain.', 'error');
    }
  } catch (error) {
    showFeedback(error.message, 'error');
  }
}

async function handleRemoveDomain(domain) {
  try {
    const res = await sendAction({ action: 'REMOVE_DOMAIN', domain });
    if (res.ok) {
      renderState(res.data.state);
      showFeedback(`Removed "${domain}" from local blocklist.`, 'success');
    } else {
      showFeedback(res.error || 'Failed to remove domain.', 'error');
    }
  } catch (error) {
    showFeedback(error.message, 'error');
  }
}

elements.protectionToggle.addEventListener('change', handleToggleProtection);
elements.scanForm.addEventListener('submit', handleScanSubmit);

elements.addDomainForm.addEventListener('submit', (event) => {
  event.preventDefault();
  const domain = elements.addDomainInput.value.trim();
  handleAddDomain(domain);
});

elements.blockScannedBtn.addEventListener('click', () => {
  if (lastScannedHost) {
    handleAddDomain(lastScannedHost, 'Blocked after URL scanner inspection');
  }
});

elements.openSettingsBtn.addEventListener('click', () => {
  chrome.runtime.openOptionsPage();
});

elements.aboutBtn.addEventListener('click', () => {
  elements.aboutPanel.classList.toggle('hidden');
});

elements.closeAboutBtn.addEventListener('click', () => {
  elements.aboutPanel.classList.add('hidden');
});

loadInitialState();
