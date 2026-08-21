const els = {
  scannerStatus: document.getElementById("scannerStatus"),
  countSafe: document.getElementById("countSafe"),
  countSuspicious: document.getElementById("countSuspicious"),
  countDangerous: document.getElementById("countDangerous"),
  countUnknown: document.getElementById("countUnknown"),
  autoScanLinks: document.getElementById("autoScanLinks"),
  autoScanFiles: document.getElementById("autoScanFiles"),
  autoUploadUnknownFiles: document.getElementById("autoUploadUnknownFiles"),
  sandboxDownloads: document.getElementById("sandboxDownloads"),
  pauseBtn: document.getElementById("pauseBtn"),
  clearCacheBtn: document.getElementById("clearCacheBtn"),
  openSettingsBtn: document.getElementById("openSettingsBtn"),
  vtQuickKey: document.getElementById("vtQuickKey"),
  saveVtKeyBtn: document.getElementById("saveVtKeyBtn"),
  testVtKeyBtn: document.getElementById("testVtKeyBtn"),
  getVtKeyBtn: document.getElementById("getVtKeyBtn"),
  urlscanQuickKey: document.getElementById("urlscanQuickKey"),
  saveUrlscanKeyBtn: document.getElementById("saveUrlscanKeyBtn"),
  testUrlscanKeyBtn: document.getElementById("testUrlscanKeyBtn"),
  getUrlscanKeyBtn: document.getElementById("getUrlscanKeyBtn"),
  metadefenderQuickKey: document.getElementById("metadefenderQuickKey"),
  saveMetaDefenderKeyBtn: document.getElementById("saveMetaDefenderKeyBtn"),
  testMetaDefenderKeyBtn: document.getElementById("testMetaDefenderKeyBtn"),
  getMetaDefenderKeyBtn: document.getElementById("getMetaDefenderKeyBtn"),
  geminiQuickKey: document.getElementById("geminiQuickKey"),
  saveGeminiKeyBtn: document.getElementById("saveGeminiKeyBtn"),
  popupMessage: document.getElementById("popupMessage")
};

init().catch((error) => {
  renderMessage(error.message || "Failed to initialize popup", true);
});

async function init() {
  const settingsRes = await sendRuntimeMessage({ type: "GET_SETTINGS" });
  const statsRes = await sendRuntimeMessage({ type: "GET_STATS" });

  if (settingsRes?.ok) {
    hydrateSettings(settingsRes.settings);
  }
  if (statsRes?.ok) {
    hydrateStats(statsRes.stats);
  }

  bindEvents();
}

function bindEvents() {
  els.autoScanLinks.addEventListener("change", () => persistToggle("autoScanLinks", els.autoScanLinks.checked));
  els.autoScanFiles.addEventListener("change", () => persistToggle("autoScanFiles", els.autoScanFiles.checked));
  els.autoUploadUnknownFiles.addEventListener("change", () =>
    persistToggle("autoUploadUnknownFiles", els.autoUploadUnknownFiles.checked)
  );
  els.sandboxDownloads.addEventListener("change", () =>
    persistToggle("sandboxDownloads", els.sandboxDownloads.checked)
  );

  els.pauseBtn.addEventListener("click", async () => {
    const res = await sendRuntimeMessage({ type: "TOGGLE_PAUSE" });
    if (!res?.ok) {
      renderMessage("Failed to toggle scanner", true);
      return;
    }
    els.scannerStatus.textContent = `Status: ${res.paused ? "Paused" : "Active"}`;
    els.pauseBtn.textContent = res.paused ? "Resume Scanner" : "Pause Scanner";
    renderMessage(`Scanner ${res.paused ? "paused" : "resumed"}.`);
  });

  els.clearCacheBtn.addEventListener("click", async () => {
    const res = await sendRuntimeMessage({ type: "CLEAR_CACHE" });
    await sendRuntimeMessage({ type: "RESET_STATS" });
    await refreshStats();
    renderMessage(res?.ok ? "Cache and counters cleared. Rescanning WhatsApp..." : "Failed to clear cache.", !res?.ok);
  });

  els.saveVtKeyBtn.addEventListener("click", async () => {
    const key = els.vtQuickKey.value.trim();
    const saveRes = await sendRuntimeMessage({ type: "SAVE_SETTINGS", settings: { virustotalApiKey: key } });
    if (!saveRes?.ok) {
      renderMessage("Could not save VirusTotal key.", true);
      return;
    }
    await sendRuntimeMessage({ type: "RESET_STATS" });
    await refreshStats();
    renderMessage("VirusTotal key saved. Rescanning WhatsApp...");
  });

  els.testVtKeyBtn.addEventListener("click", async () => {
    const key = els.vtQuickKey.value.trim();
    const testRes = await sendRuntimeMessage({ type: "TEST_VT_KEY", apiKey: key });
    if (!testRes?.ok) {
      renderMessage("VirusTotal test failed.", true);
      return;
    }
    if (testRes.valid && testRes.reason === "rate-limited") {
      renderMessage("VirusTotal key valid (rate limited).");
      return;
    }
    renderMessage(testRes.valid ? "VirusTotal key connected." : "VirusTotal key invalid.", !testRes.valid);
  });

  els.getVtKeyBtn.addEventListener("click", async () => {
    await chrome.tabs.create({ url: "https://www.virustotal.com/gui/my-apikey" });
  });

  els.saveUrlscanKeyBtn.addEventListener("click", async () => {
    const key = els.urlscanQuickKey.value.trim();
    const saveRes = await sendRuntimeMessage({ type: "SAVE_SETTINGS", settings: { urlscanApiKey: key } });
    if (!saveRes?.ok) {
      renderMessage("Could not save urlscan key.", true);
      return;
    }
    await sendRuntimeMessage({ type: "RESET_STATS" });
    await refreshStats();
    renderMessage("urlscan sandbox key saved. Rescanning WhatsApp...");
  });

  els.testUrlscanKeyBtn.addEventListener("click", async () => {
    const key = els.urlscanQuickKey.value.trim();
    const testRes = await sendRuntimeMessage({ type: "TEST_URLSCAN_KEY", apiKey: key });
    if (!testRes?.ok) {
      renderMessage("urlscan key test failed.", true);
      return;
    }
    if (testRes.valid && testRes.reason === "rate-limited") {
      renderMessage("urlscan key valid, but currently rate limited.");
      return;
    }
    renderMessage(testRes.valid ? "urlscan sandbox key connected." : "urlscan sandbox key invalid.", !testRes.valid);
  });

  els.getUrlscanKeyBtn.addEventListener("click", async () => {
    await chrome.tabs.create({ url: "https://urlscan.io/user/apikey" });
  });

  els.saveMetaDefenderKeyBtn.addEventListener("click", async () => {
    const key = els.metadefenderQuickKey.value.trim();
    const saveRes = await sendRuntimeMessage({ type: "SAVE_SETTINGS", settings: { metadefenderApiKey: key } });
    if (!saveRes?.ok) {
      renderMessage("Could not save MetaDefender key.", true);
      return;
    }
    renderMessage("MetaDefender file key saved.");
  });

  els.testMetaDefenderKeyBtn.addEventListener("click", async () => {
    const key = els.metadefenderQuickKey.value.trim();
    const testRes = await sendRuntimeMessage({ type: "TEST_METADEFENDER_KEY", apiKey: key });
    if (!testRes?.ok) {
      renderMessage("MetaDefender key test failed.", true);
      return;
    }
    if (testRes.valid && testRes.reason === "rate-limited") {
      renderMessage("MetaDefender key valid, but rate limited.");
      return;
    }
    renderMessage(testRes.valid ? "MetaDefender file key connected." : "MetaDefender file key invalid.", !testRes.valid);
  });

  els.getMetaDefenderKeyBtn.addEventListener("click", async () => {
    await chrome.tabs.create({ url: "https://metadefender.com/" });
  });

  els.saveGeminiKeyBtn.addEventListener("click", async () => {
    const key = els.geminiQuickKey.value.trim();
    const saveRes = await sendRuntimeMessage({ type: "SAVE_SETTINGS", settings: { geminiApiKey: key, aiImageScan: Boolean(key) } });
    renderMessage(saveRes?.ok ? "Cloud fallback key saved." : "Could not save fallback key.", !saveRes?.ok);
  });

  els.openSettingsBtn.addEventListener("click", () => {
    chrome.runtime.openOptionsPage();
  });
}

function hydrateSettings(settings) {
  els.autoScanLinks.checked = Boolean(settings.autoScanLinks);
  els.autoScanFiles.checked = Boolean(settings.autoScanFiles);
  els.autoUploadUnknownFiles.checked = Boolean(settings.autoUploadUnknownFiles);
  els.sandboxDownloads.checked = Boolean(settings.sandboxDownloads);
  els.vtQuickKey.value = settings.virustotalApiKey || "";
  els.urlscanQuickKey.value = settings.urlscanApiKey || "";
  els.metadefenderQuickKey.value = settings.metadefenderApiKey || "";
  els.geminiQuickKey.value = settings.geminiApiKey || "";
  els.scannerStatus.textContent = `Status: ${settings.paused ? "Paused" : "Active"}`;
  els.pauseBtn.textContent = settings.paused ? "Resume Scanner" : "Pause Scanner";
  if (settings.sandboxDownloads) {
    renderMessage(`Sandbox download folder active: ${settings.sandboxFolderName || "WhatsAppThreatScanner-Sandbox"}.`);
  } else if (settings.safeBrowsingLookup && !settings.googleSafeBrowsingApiKey) {
    renderMessage("Safe Browsing optional key not set; VT/urlscan/local heuristics still run.");
  } else if (!settings.virustotalApiKey) {
    renderMessage("VirusTotal API key missing: verdicts may stay UNKNOWN.");
  }
}

function hydrateStats(stats) {
  els.countSafe.textContent = String(stats.safe || 0);
  els.countSuspicious.textContent = String(stats.suspicious || 0);
  els.countDangerous.textContent = String(stats.dangerous || 0);
  els.countUnknown.textContent = String(stats.unknown || 0);
}

async function refreshStats() {
  const statsRes = await sendRuntimeMessage({ type: "GET_STATS" });
  if (statsRes?.ok) {
    hydrateStats(statsRes.stats);
  }
}

async function persistToggle(key, value) {
  const res = await sendRuntimeMessage({ type: "SAVE_SETTINGS", settings: { [key]: value } });
  renderMessage(res?.ok ? "Saved." : "Save failed.", !res?.ok);
}

function renderMessage(message, isError = false) {
  els.popupMessage.textContent = message;
  els.popupMessage.style.color = isError ? "#b42318" : "#0f5132";
}

function sendRuntimeMessage(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(payload, (response) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
        return;
      }
      resolve(response);
    });
  });
}
