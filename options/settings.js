/**
 * ScamShield Options / Settings Controller (Phase 1)
 * Uses safe DOM methods (textContent only) and validated runtime messaging.
 */

const els = {
  versionPill: document.getElementById('versionPill'),
  privacyVersionText: document.getElementById('privacyVersionText'),
  disabledWarningBanner: document.getElementById('disabledWarningBanner'),
  settingsFeedback: document.getElementById('settingsFeedback'),
  protectionToggle: document.getElementById('settingsProtectionToggle'),
  protectionDescription: document.getElementById('protectionDescription'),
  activeDnrCountValue: document.getElementById('activeDnrCountValue'),
  totalBlockedValue: document.getElementById('totalBlockedValue'),
  lastUpdatedValue: document.getElementById('lastUpdatedValue'),
  syncRulesBtn: document.getElementById('syncRulesBtn'),
  clearHistoryBtn: document.getElementById('clearHistoryBtn'),
  restoreDefaultsBtn: document.getElementById('restoreDefaultsBtn'),
  settingsAddForm: document.getElementById('settingsAddForm'),
  settingsDomainInput: document.getElementById('settingsDomainInput'),
  settingsReasonInput: document.getElementById('settingsReasonInput'),
  blocklistCountBadge: document.getElementById('blocklistCountBadge'),
  settingsDefaultList: document.getElementById('settingsDefaultList'),
  settingsCustomList: document.getElementById('settingsCustomList')
};

let toastTimer = null;

async function sendAction(payload) {
  const response = await chrome.runtime.sendMessage(payload);
  if (!response || typeof response !== 'object') {
    throw new Error('No response from ScamShield service worker.');
  }
  return response;
}

function showFeedback(message, type = 'success') {
  clearTimeout(toastTimer);
  els.settingsFeedback.textContent = message;
  els.settingsFeedback.className = `feedback ${
    type === 'error' ? 'feedback-error' : 'feedback-success'
  }`;
  toastTimer = setTimeout(() => {
    els.settingsFeedback.classList.add('hidden');
  }, 4500);
}

function renderDomainRows(container, items, emptyMessage) {
  container.replaceChildren();
  if (!items || items.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'empty-row';
    empty.textContent = emptyMessage;
    container.appendChild(empty);
    return;
  }

  for (const entry of items) {
    const li = document.createElement('li');
    li.className = 'domain-row';

    const info = document.createElement('div');
    info.className = 'domain-info';

    const name = document.createElement('span');
    name.className = 'domain-name';
    name.textContent = entry.domain;

    const meta = document.createElement('span');
    meta.className = 'domain-meta';
    meta.textContent = `Rule #${entry.ruleId} • ${entry.reason}`;

    info.appendChild(name);
    info.appendChild(meta);

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'btn btn-danger';
    removeBtn.textContent = 'Remove';
    removeBtn.addEventListener('click', () => handleRemoveDomain(entry.domain));

    li.appendChild(info);
    li.appendChild(removeBtn);
    container.appendChild(li);
  }
}

function renderState(state) {
  const enabled = Boolean(state.protectionEnabled);
  els.protectionToggle.checked = enabled;
  els.disabledWarningBanner.classList.toggle('hidden', enabled);

  els.protectionDescription.textContent = enabled
    ? 'Real-time local domain blocking via Chromium Declarative Net Request is active.'
    : 'Browser protection is OFF. Malicious domains on your blocklist will NOT be blocked.';

  const version = state.version || '1.0.0';
  els.versionPill.textContent = `Version ${version}`;
  els.privacyVersionText.textContent = version;

  els.activeDnrCountValue.textContent = String(state.activeDnrCount ?? 0);
  els.totalBlockedValue.textContent = String(state.totalBlocked || 0);
  els.lastUpdatedValue.textContent = state.lastUpdated
    ? new Date(state.lastUpdated).toLocaleString()
    : 'Not yet updated';

  const domains = Array.isArray(state.blockedDomains) ? state.blockedDomains : [];
  els.blocklistCountBadge.textContent = `${domains.length} ${domains.length === 1 ? 'entry' : 'entries'}`;

  const defaultItems = domains.filter((d) => d.source === 'default');
  const customItems = domains.filter((d) => d.source !== 'default');

  renderDomainRows(
    els.settingsDefaultList,
    defaultItems,
    'No default test entries present. Use "Restore Defaults" to restore scamshield-test.invalid.'
  );
  renderDomainRows(
    els.settingsCustomList,
    customItems,
    'No custom domains added yet.'
  );
}

async function refreshState() {
  try {
    const res = await sendAction({ action: 'GET_STATE' });
    if (res.ok) {
      renderState(res.data);
    } else {
      showFeedback(res.error || 'Failed to load settings.', 'error');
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

els.protectionToggle.addEventListener('change', async () => {
  const nextEnabled = els.protectionToggle.checked;
  try {
    const res = await sendAction({ action: 'SET_PROTECTION', enabled: nextEnabled });
    if (res.ok) {
      renderState(res.data.state);
      showFeedback(
        nextEnabled ? 'ScamShield protection enabled.' : 'ScamShield protection disabled.',
        nextEnabled ? 'success' : 'error'
      );
    } else {
      els.protectionToggle.checked = !nextEnabled;
      showFeedback(res.error || 'Failed to update protection toggle.', 'error');
    }
  } catch (error) {
    els.protectionToggle.checked = !nextEnabled;
    showFeedback(error.message, 'error');
  }
});

els.settingsAddForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const domain = els.settingsDomainInput.value.trim();
  const reason = els.settingsReasonInput.value.trim();

  try {
    const res = await sendAction({
      action: 'ADD_DOMAIN',
      domain,
      reason: reason || 'Added via ScamShield Settings'
    });
    if (res.ok) {
      els.settingsDomainInput.value = '';
      els.settingsReasonInput.value = '';
      renderState(res.data.state);
      showFeedback(`Added "${res.data.entry.domain}" (Rule #${res.data.entry.ruleId}).`, 'success');
    } else {
      showFeedback(res.error || 'Failed to add domain.', 'error');
    }
  } catch (error) {
    showFeedback(error.message, 'error');
  }
});

els.syncRulesBtn.addEventListener('click', async () => {
  try {
    const res = await sendAction({ action: 'SYNC_RULES' });
    if (res.ok) {
      renderState(res.data.state);
      showFeedback(`Synchronized ${res.data.syncResult.activeRuleCount} active DNR rule(s).`, 'success');
    } else {
      showFeedback(res.error || 'Rule synchronization failed.', 'error');
    }
  } catch (error) {
    showFeedback(error.message, 'error');
  }
});

els.clearHistoryBtn.addEventListener('click', async () => {
  try {
    const res = await sendAction({ action: 'CLEAR_HISTORY' });
    if (res.ok) {
      renderState(res.data);
      showFeedback('Local blocked navigation history cleared.', 'success');
    } else {
      showFeedback(res.error || 'Failed to clear history.', 'error');
    }
  } catch (error) {
    showFeedback(error.message, 'error');
  }
});

els.restoreDefaultsBtn.addEventListener('click', async () => {
  try {
    const res = await sendAction({ action: 'RESTORE_DEFAULTS' });
    if (res.ok) {
      renderState(res.data.state);
      showFeedback('Restored Phase 1 default settings and test domain.', 'success');
    } else {
      showFeedback(res.error || 'Failed to restore defaults.', 'error');
    }
  } catch (error) {
    showFeedback(error.message, 'error');
  }
});

refreshState();
