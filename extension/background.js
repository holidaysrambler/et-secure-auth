// SecureAuth background service worker
// Handles device authorization push notifications
chrome.runtime.onInstalled.addListener(() => {
  console.log('SecureAuth extension installed');
});

// Listen for auth approval requests from the server
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'AUTH_REQUEST') {
    chrome.notifications.create({
      type: 'basic',
      iconUrl: 'assets/icon-48.png',
      title: 'SecureAuth — Device Authorization',
      message: `${message.device} is requesting access. Approve?`,
      buttons: [{ title: 'Approve' }, { title: 'Deny' }],
      requireInteraction: true
    });
  }
  sendResponse({ status: 'ok' });
  return true;
});
