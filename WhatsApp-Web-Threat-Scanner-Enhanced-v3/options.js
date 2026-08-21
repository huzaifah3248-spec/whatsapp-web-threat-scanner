const fields = {
  virustotalApiKey: document.getElementById("virustotalApiKey"),
  urlscanApiKey: document.getElementById("urlscanApiKey"),
  metadefenderApiKey: document.getElementById("metadefenderApiKey"),
  geminiApiKey: document.getElementById("geminiApiKey"),
  googleSafeBrowsingApiKey: document.getElementById("googleSafeBrowsingApiKey"),
  autoScanLinks: document.getElementById("autoScanLinks"),
  autoScanFiles: document.getElementById("autoScanFiles"),
  autoUploadUnknownFiles: document.getElementById("autoUploadUnknownFiles"),
  aiImageScan: document.getElementById("aiImageScan"),
  safeBrowsingLookup: document.getElementById("safeBrowsingLookup"),
  sandboxLinks: document.getElementById("sandboxLinks"),
  markSafeMessages: document.getElementById("markSafeMessages"),
  sandboxDownloads: document.getElementById("sandboxDownloads"),
  clearCacheOnWhatsAppClose: document.getElementById("clearCacheOnWhatsAppClose"),
  sandboxFolderName: document.getElementById("sandboxFolderName"),
  warnAfterWhatsAppDownload: document.getElementById("warnAfterWhatsAppDownload"),
  cacheRetentionHours: document.getElementById("cacheRetentionHours"),
  saveBtn: document.getElementById("saveBtn"),
  testVtBtn: document.getElementById("testVtBtn"),
  openVtKeyPageBtn: document.getElementById("openVtKeyPageBtn"),
  openUrlscanKeyPageBtn: document.getElementById("openUrlscanKeyPageBtn"),
  testMetaDefenderBtn: document.getElementById("testMetaDefenderBtn"),
  openMetaDefenderKeyPageBtn: document.getElementById("openMetaDefenderKeyPageBtn"),
  clearCacheBtn: document.getElementById("clearCacheBtn"),
  message: document.getElementById("settingsMessage")
};

init().catch((error) => {
  renderMessage(error.message || "Failed to initialize settings", true);
});

async function init() {
  const res = await sendRuntimeMessage({ type: "GET_SETTINGS" });
  if (!res?.ok) {
    throw new Error("Could not load settings.");
  }
  hydrate(res.settings);
  bindEvents();
}

function hydrate(settings) {
  fields.virustotalApiKey.value = settings.virustotalApiKey || "";
  fields.urlscanApiKey.value = settings.urlscanApiKey || "";
  fields.metadefenderApiKey.value = settings.metadefenderApiKey || "";
  fields.geminiApiKey.value = settings.geminiApiKey || "";
  fields.googleSafeBrowsingApiKey.value = settings.googleSafeBrowsingApiKey || "";
  fields.autoScanLinks.checked = Boolean(settings.autoScanLinks);
  fields.autoScanFiles.checked = Boolean(settings.autoScanFiles);
  fields.autoUploadUnknownFiles.checked = Boolean(settings.autoUploadUnknownFiles);
  fields.aiImageScan.checked = Boolean(settings.aiImageScan);
  fields.safeBrowsingLookup.checked = Boolean(settings.safeBrowsingLookup);
  fields.sandboxLinks.checked = Boolean(settings.sandboxLinks);
  fields.markSafeMessages.checked = Boolean(settings.markSafeMessages);
  fields.sandboxDownloads.checked = Boolean(settings.sandboxDownloads);
  fields.clearCacheOnWhatsAppClose.checked = Boolean(settings.clearCacheOnWhatsAppClose);
  fields.sandboxFolderName.value = settings.sandboxFolderName || "WhatsAppThreatScanner-Sandbox";
  fields.warnAfterWhatsAppDownload.checked = Boolean(settings.warnAfterWhatsAppDownload);
  fields.cacheRetentionHours.value = String(settings.cacheRetentionHours || 24);
}

function bindEvents() {
  fields.saveBtn.addEventListener("click", onSave);
  fields.testVtBtn.addEventListener("click", onTestVt);
  fields.openVtKeyPageBtn.addEventListener("click", onOpenVtKeyPage);
  fields.openUrlscanKeyPageBtn.addEventListener("click", onOpenUrlscanKeyPage);
  fields.testMetaDefenderBtn.addEventListener("click", onTestMetaDefender);
  fields.openMetaDefenderKeyPageBtn.addEventListener("click", onOpenMetaDefenderKeyPage);
  fields.clearCacheBtn.addEventListener("click", onClearCache);
}

async function onSave() {
  const settings = {
    virustotalApiKey: fields.virustotalApiKey.value.trim(),
    urlscanApiKey: fields.urlscanApiKey.value.trim(),
    metadefenderApiKey: fields.metadefenderApiKey.value.trim(),
    geminiApiKey: fields.geminiApiKey.value.trim(),
    googleSafeBrowsingApiKey: fields.googleSafeBrowsingApiKey.value.trim(),
    autoScanLinks: fields.autoScanLinks.checked,
    autoScanFiles: fields.autoScanFiles.checked,
    autoUploadUnknownFiles: fields.autoUploadUnknownFiles.checked,
    aiImageScan: fields.aiImageScan.checked,
    safeBrowsingLookup: fields.safeBrowsingLookup.checked,
    sandboxLinks: fields.sandboxLinks.checked,
    markSafeMessages: fields.markSafeMessages.checked,
    sandboxDownloads: fields.sandboxDownloads.checked,
    clearCacheOnWhatsAppClose: fields.clearCacheOnWhatsAppClose.checked,
    sandboxFolderName: fields.sandboxFolderName.value.trim() || "WhatsAppThreatScanner-Sandbox",
    warnAfterWhatsAppDownload: fields.warnAfterWhatsAppDownload.checked,
    cacheRetentionHours: Number(fields.cacheRetentionHours.value || 24)
  };

  const res = await sendRuntimeMessage({ type: "SAVE_SETTINGS", settings });
  renderMessage(res?.ok ? "Settings saved." : "Could not save settings.", !res?.ok);
}

async function onClearCache() {
  const res = await sendRuntimeMessage({ type: "CLEAR_CACHE" });
  await sendRuntimeMessage({ type: "RESET_STATS" });
  renderMessage(res?.ok ? "Scan cache and counters cleared." : "Could not clear cache.", !res?.ok);
}

async function onTestVt() {
  const key = fields.virustotalApiKey.value.trim();
  const res = await sendRuntimeMessage({ type: "TEST_VT_KEY", apiKey: key });
  if (!res?.ok) {
    renderMessage("VirusTotal key test failed.", true);
    return;
  }
  if (res.valid && res.reason === "rate-limited") {
    renderMessage("VirusTotal key valid (rate limited).");
    return;
  }
  renderMessage(res.valid ? "VirusTotal key is valid." : "VirusTotal key is invalid.", !res.valid);
}

async function onOpenVtKeyPage() {
  await chrome.tabs.create({ url: "https://www.virustotal.com/gui/my-apikey" });
}

async function onOpenUrlscanKeyPage() {
  await chrome.tabs.create({ url: "https://urlscan.io/user/apikey" });
}

async function onTestMetaDefender() {
  const key = fields.metadefenderApiKey.value.trim();
  const res = await sendRuntimeMessage({ type: "TEST_METADEFENDER_KEY", apiKey: key });
  if (!res?.ok) {
    renderMessage("MetaDefender key test failed.", true);
    return;
  }
  if (res.valid && res.reason === "rate-limited") {
    renderMessage("MetaDefender key valid (rate limited).");
    return;
  }
  renderMessage(res.valid ? "MetaDefender key is valid." : "MetaDefender key is invalid.", !res.valid);
}

async function onOpenMetaDefenderKeyPage() {
  await chrome.tabs.create({ url: "https://metadefender.com/" });
}

function renderMessage(msg, isError = false) {
  fields.message.textContent = msg;
  fields.message.style.color = isError ? "#b42318" : "#0f5132";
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
