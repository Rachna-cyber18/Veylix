/*  ============================================================
    VEYLIX Chrome Extension — Background Service Worker
    ============================================================
    Handles:
    1. Right-click context menu: "Scan with Veylix"
    2. Passes clicked URL to popup for analysis
    ============================================================ */

/* ---------- Create context menu on install ---------- */
chrome.runtime.onInstalled.addListener(function() {
  chrome.contextMenus.create({
    id: 'veylix-scan-link',
    title: 'Scan with Veylix',
    contexts: ['link']
  });

  chrome.contextMenus.create({
    id: 'veylix-scan-page',
    title: 'Scan this page with Veylix',
    contexts: ['page']
  });
});

/* ---------- Handle context menu clicks ---------- */
chrome.contextMenus.onClicked.addListener(function(info, tab) {
  var url = '';

  if (info.menuItemId === 'veylix-scan-link') {
    url = info.linkUrl || '';
  } else if (info.menuItemId === 'veylix-scan-page') {
    url = info.pageUrl || (tab && tab.url) || '';
  }

  if (url) {
    // Store the URL so popup can read it when it opens
    chrome.storage.local.set({ pendingUrl: url }, function() {
      // Open the popup (programmatic popup opening)
      // Note: Chrome doesn't allow programmatic popup —
      // we store the URL and the popup reads it on open
      // The user clicks the extension icon to see the result
    });

    // Also try sending directly to popup if it's already open
    chrome.runtime.sendMessage({
      action: 'scanUrl',
      url: url
    }).catch(function() {
      // Popup not open — URL is stored, it'll pick it up on next open
    });
  }
});
