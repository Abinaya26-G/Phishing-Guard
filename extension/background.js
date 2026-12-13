
const DEFAULT_API_BASE = "http://127.0.0.1:8000";

chrome.runtime.onInstalled.addListener(async () => {
  const current = await chrome.storage.sync.get(["apiBase"]);

  if (!current.apiBase) {
    await chrome.storage.sync.set({
      apiBase: DEFAULT_API_BASE
    });
  }
});

async function getApiConfig() {
  const config = await chrome.storage.sync.get([
    "apiBase",
    "apiKey"
  ]);

  const apiBase = (config.apiBase || DEFAULT_API_BASE)
    .replace(/\/+$/, "");

  const apiKey = config.apiKey?.trim();

  if (!apiKey) {
    throw new Error("API key missing. Open extension settings.");
  }

  return { apiBase, apiKey };
}

async function checkUrl(url) {
  const { apiBase, apiKey } = await getApiConfig();

  const response = await fetch(`${apiBase}/api/check`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": apiKey
    },
    body: JSON.stringify({
      url,
      source: "chrome-extension"
    })
  });

  if (!response.ok) {
    throw new Error(`API returned ${response.status}`);
  }

  return await response.json();
}

async function checkAndWarn(url, tabId) {
  try {
    const verdict = await checkUrl(url);

    if (verdict.verdict === "phishing" && tabId >= 0) {
      const warningUrl =
        chrome.runtime.getURL("warning.html") +
        "?url=" + encodeURIComponent(url) +
        "&reasons=" + encodeURIComponent(
          JSON.stringify(verdict.reasons || [])
        );

      await chrome.tabs.update(tabId, {
        url: warningUrl
      });
    }

    return { ok: true, verdict };

  } catch (error) {
    return {
      ok: false,
      error: error.message
    };
  }
}

// Automatically check URLs when a website navigation starts.
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0 || details.tabId < 0) {
    return;
  }

  let target;

  try {
    target = new URL(details.url);
  } catch {
    return;
  }

  if (!["http:", "https:"].includes(target.protocol)) {
    return;
  }

  // Do not scan the local Phishing Guard dashboard/API.
  if (
    target.hostname === "localhost" ||
    target.hostname === "127.0.0.1"
  ) {
    return;
  }

  checkAndWarn(details.url, details.tabId);
});

// Handle false-positive reports and existing manual URL checks.
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (
    message?.type !== "CHECK_URL" &&
    message?.type !== "REPORT_FALSE_POSITIVE"
  ) {
    return;
  }

  (async () => {
    try {
      const { apiBase, apiKey } = await getApiConfig();

      if (message.type === "REPORT_FALSE_POSITIVE") {
        const response = await fetch(`${apiBase}/api/reports`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": apiKey
          },
          body: JSON.stringify({
            url: message.url,
            reason: message.reason
          })
        });

        if (!response.ok) {
          throw new Error(`Report failed: ${response.status}`);
        }

        sendResponse({
          ok: true,
          data: await response.json()
        });

        return;
      }

      const result = await checkAndWarn(
        message.url,
        sender.tab?.id ?? -1
      );

      sendResponse(result);

    } catch (error) {
      sendResponse({
        ok: false,
        error: error.message
      });
    }
  })();

  return true;
});
