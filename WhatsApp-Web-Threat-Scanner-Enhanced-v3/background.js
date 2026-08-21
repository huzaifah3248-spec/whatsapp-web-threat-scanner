const DEFAULT_SETTINGS = {
  virustotalApiKey: "89894e001d6a926b19b855c5ebf447e018e63b381bc5a166c8768a5d95a38b6b",
  urlscanApiKey: "019e6366-3101-7038-9efe-0b30695a828f",
  metadefenderApiKey: "f656ca4a1753f230cf74ab8e90eff690",
  googleSafeBrowsingApiKey: "",
  autoScanLinks: true,
  autoScanFiles: true,
  autoUploadUnknownFiles: true,
  geminiApiKey: "",
  aiImageScan: true,
  safeBrowsingLookup: true,
  sandboxLinks: true,
  markSafeMessages: true,
  paused: false,
  cacheRetentionHours: 24,
  clearCacheOnWhatsAppClose: true,
  sandboxDownloads: true,
  sandboxFolderName: "WhatsAppThreatScanner-Sandbox",
  warnAfterWhatsAppDownload: true
};

const DEFAULT_STATS = {
  safe: 0,
  suspicious: 0,
  dangerous: 0,
  unknown: 0,
  lastResetAt: Date.now()
};

const CACHE_KEY = "scanCache";
const SETTINGS_KEY = "settings";
const STATS_KEY = "stats";
const CLEANUP_ALARM = "cleanup-cache";
const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const SUSPICIOUS_THRESHOLD = 1;
const CACHE_SCHEMA_VERSION = 4;
const LOCAL_HEURISTIC_DATASET_VERSION = "wts-local-security-rules-2026-05-31-v3";
const URL_FETCH_TIMEOUT_MS = 5000;
const API_FETCH_TIMEOUT_MS = 6000;
const FILE_SANDBOX_TIMEOUT_MS = 12000;
const MAX_MEDIA_FETCH_BYTES = 10 * 1024 * 1024;
const MAX_DOWNLOAD_FILENAME_LENGTH = 180;
const SANDBOX_POLL_ATTEMPTS = 6;
const SANDBOX_POLL_DELAY_MS = 2000;
const RISK_SCORE = {
  UNKNOWN: 0,
  SAFE: 1,
  SUSPICIOUS: 2,
  DANGEROUS: 3
};
const RISKY_FILE_EXTENSIONS = new Set([
  "apk",
  "bat",
  "cmd",
  "com",
  "dll",
  "exe",
  "hta",
  "iso",
  "jar",
  "js",
  "jse",
  "lnk",
  "docm",
  "dotm",
  "ppam",
  "potm",
  "pptm",
  "xlam",
  "xlsm",
  "msi",
  "pif",
  "reg",
  "mshta",
  "xll",
  "chm",
  "cpl",
  "ps1",
  "scr",
  "vbs",
  "wsf"
]);

const SUSPICIOUS_TLDS = new Set([
  "beauty", "buzz", "cam", "click", "country", "download", "fit", "gq", "loan", "lol", "mom",
  "mov", "party", "quest", "rest", "review", "ru", "stream", "support", "tk", "top", "wang", "win", "work", "xyz", "zip"
]);
const TRUSTED_LOW_RISK_HOSTS = new Set([
  "google.com",
  "www.google.com",
  "accounts.google.com",
  "youtube.com",
  "www.youtube.com",
  "youtu.be",
  "whatsapp.com",
  "web.whatsapp.com",
  "microsoft.com",
  "www.microsoft.com",
  "github.com",
  "www.github.com",
  "niit.edu.pk",
  "www.niit.edu.pk"
]);
const TRUSTED_PUBLIC_SUFFIXES = [".edu.pk", ".gov.pk"];
const BRAND_DOMAINS = {
  google: ["google.com", "googleusercontent.com", "gstatic.com"],
  whatsapp: ["whatsapp.com", "web.whatsapp.com"],
  microsoft: ["microsoft.com", "live.com", "office.com", "office365.com"],
  facebook: ["facebook.com", "fb.com"],
  instagram: ["instagram.com"],
  github: ["github.com"],
  paypal: ["paypal.com"],
  netflix: ["netflix.com"]
};
const SENSITIVE_BRANDS = new Set(["google", "whatsapp", "microsoft", "facebook", "instagram", "github", "paypal", "netflix", "binance", "bank", "meezan", "hbl", "ubl"]);
const PHISHING_KEYWORDS = [
  "login", "verify", "verification", "account", "password", "signin", "sign-in", "security", "update",
  "wallet", "bank", "otp", "2fa", "unlock", "confirm", "recover", "free", "gift", "prize", "claim", "airdrop", "bonus", "kyc", "invoice", "payment", "refund", "limited", "urgent", "suspend", "blocked"
];
const URL_FILE_EXTENSIONS = new Set([
  "apk", "bat", "cmd", "com", "dll", "exe", "hta", "iso", "jar", "js", "jse", "lnk", "msi",
  "pif", "ps1", "reg", "scr", "vbs", "wsf", "xll", "chm", "cpl", "docm", "xlsm", "pptm", "xlam"
]);

const LOW_RISK_DOCUMENT_EXTENSIONS = new Set(["pdf", "pptx", "docx", "xlsx", "txt", "csv", "rtf"]);
const LEGACY_DOCUMENT_EXTENSIONS = new Set(["doc", "xls", "ppt"]);
const MACRO_DOCUMENT_EXTENSIONS = new Set(["docm", "dotm", "xlsm", "xlam", "pptm", "ppam", "potm"]);
const ARCHIVE_EXTENSIONS = new Set(["zip", "rar", "7z", "gz", "tar", "iso"]);

const KNOWN_SHORTENER_HOSTS = new Set([
  "bit.ly",
  "cutt.ly",
  "goo.gl",
  "buff.ly",
  "dub.sh",
  "igit.me",
  "is.gd",
  "lnkd.in",
  "ow.ly",
  "rb.gy",
  "rebrand.ly",
  "s.id",
  "shorturl.at",
  "short.gy",
  "t.ly",
  "t.co",
  "tiny.one",
  "tiny.cc",
  "tinyurl.com",
  "trib.al",
  "urlzs.com"
]);

chrome.runtime.onInstalled.addListener(async () => {
  const data = await chrome.storage.local.get([SETTINGS_KEY, STATS_KEY, CACHE_KEY]);
  const mergedSettings = { ...DEFAULT_SETTINGS, ...(data[SETTINGS_KEY] || {}) };
  const mergedStats = { ...DEFAULT_STATS, ...(data[STATS_KEY] || {}) };

  await chrome.storage.local.set({
    [SETTINGS_KEY]: mergedSettings,
    [STATS_KEY]: mergedStats
  });
  await getCacheStorage().set({ [CACHE_KEY]: {} });
  await chrome.storage.local.remove(CACHE_KEY);

  chrome.alarms.create(CLEANUP_ALARM, { periodInMinutes: 60 });
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== CLEANUP_ALARM) {
    return;
  }
  await cleanupCache();
});


if (chrome.downloads?.onDeterminingFilename) {
  chrome.downloads.onDeterminingFilename.addListener((downloadItem, suggest) => {
    (async () => {
      const settings = await getSettings();
      if (!settings.sandboxDownloads || !isWhatsAppDownload(downloadItem)) {
        suggest();
        return;
      }

      const safeFolder = sanitizeDownloadFolder(settings.sandboxFolderName || DEFAULT_SETTINGS.sandboxFolderName);
      const originalName = sanitizeDownloadFilename(downloadItem.filename || extractFilenameFromUrl(downloadItem.url) || "whatsapp-attachment.bin");
      const filename = `${safeFolder}/${originalName}`;
      suggest({ filename, conflictAction: "uniquify" });

      const staticVerdict = localDownloadStaticVerdict(originalName);
      if (settings.warnAfterWhatsAppDownload) {
        await createDownloadNotification(originalName, staticVerdict);
      }
    })().catch(() => suggest());
    return true;
  });
}

if (chrome.downloads?.onChanged) {
  chrome.downloads.onChanged.addListener(async (delta) => {
    if (!delta?.state || delta.state.current !== "complete") {
      return;
    }
    const settings = await getSettings();
    if (!settings.sandboxDownloads || !settings.warnAfterWhatsAppDownload) {
      return;
    }
    const items = await chrome.downloads.search({ id: delta.id });
    const item = items?.[0];
    if (!item || !isWhatsAppDownload(item)) {
      return;
    }
    const name = sanitizeDownloadFilename(item.filename?.split(/[\\/]/).pop() || "WhatsApp attachment");
    const verdict = localDownloadStaticVerdict(name);
    await createDownloadNotification(name, verdict, true);
  });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  (async () => {
    switch (message?.type) {
      case "GET_SETTINGS":
        return { ok: true, settings: await getSettings() };
      case "SAVE_SETTINGS":
        return { ok: true, settings: await saveSettings(message.settings || {}) };
      case "CLEAR_CACHE":
        await clearAllScanCache();
        await notifyContentTabs({ type: "RESCAN_NOW" });
        return { ok: true };
      case "WHATSAPP_PAGE_CLOSED": {
        const settings = await getSettings();
        if (settings.clearCacheOnWhatsAppClose) {
          await clearAllScanCache();
        }
        return { ok: true };
      }
      case "RESET_STATS":
        await chrome.storage.local.set({ [STATS_KEY]: { ...DEFAULT_STATS, lastResetAt: Date.now() } });
        return { ok: true };
      case "GET_STATS":
        return { ok: true, stats: await getStats() };
      case "GET_DOWNLOAD_POLICY": {
        const settings = await getSettings();
        return { ok: true, sandboxDownloads: settings.sandboxDownloads, sandboxFolderName: settings.sandboxFolderName };
      }
      case "TOGGLE_PAUSE": {
        const settings = await getSettings();
        const next = await saveSettings({ paused: !settings.paused });
        return { ok: true, paused: next.paused };
      }
      case "SCAN_URL":
        return await scanUrlFlow(message.url || "");
      case "SCAN_FILE_HASH":
        return await scanFileHashFlow({
          sha256: message.sha256 || "",
          hashes: message.hashes || {},
          fileName: message.fileName || "",
          fileType: message.fileType || "",
          fileSize: message.fileSize || 0,
          magic: message.magic || null,
          itemType: message.itemType || ""
        });
      case "SCAN_FILE_UPLOAD":
        return await scanFileUploadFlow({
          fileBase64: message.fileBase64 || "",
          fileName: message.fileName || "",
          fileType: message.fileType || "",
          magic: message.magic || null,
          itemType: message.itemType || ""
        });
      case "SCAN_IMAGE_AI":
        return await scanImageWithGemini(message.imageBase64 || "", message.fileName || "", message.fileType || "");
      case "FETCH_MEDIA_BYTES":
        return await fetchMediaBytes(message.url || "", message.fileName || "");
      case "TEST_VT_KEY":
        return await testVirusTotalKey(message.apiKey || "");
      case "TEST_URLSCAN_KEY":
        return await testUrlscanKey(message.apiKey || "");
      case "TEST_METADEFENDER_KEY":
        return await testMetaDefenderKey(message.apiKey || "");
      default:
        return { ok: false, error: "Unknown message type." };
    }
  })()
    .then((result) => sendResponse(result))
    .catch((error) => sendResponse({ ok: false, error: error?.message || "Unexpected error." }));

  return true;
});

async function getSettings() {
  const data = await chrome.storage.local.get(SETTINGS_KEY);
  return { ...DEFAULT_SETTINGS, ...(data[SETTINGS_KEY] || {}) };
}

async function saveSettings(partial) {
  const current = await getSettings();
  const next = { ...current, ...partial };
  await chrome.storage.local.set({ [SETTINGS_KEY]: next });
  if (
    (Object.prototype.hasOwnProperty.call(partial, "virustotalApiKey") &&
      partial.virustotalApiKey !== current.virustotalApiKey) ||
    (Object.prototype.hasOwnProperty.call(partial, "urlscanApiKey") &&
      partial.urlscanApiKey !== current.urlscanApiKey)
  ) {
    await clearUntrustedCacheEntries();
    await notifyContentTabs({ type: "RESCAN_NOW" });
  }
  await notifySettingsChange(next);
  return next;
}

async function getStats() {
  const data = await chrome.storage.local.get(STATS_KEY);
  return { ...DEFAULT_STATS, ...(data[STATS_KEY] || {}) };
}

async function incrementStats(riskLevel) {
  const stats = await getStats();
  const key = (riskLevel || "unknown").toLowerCase();
  if (Object.prototype.hasOwnProperty.call(stats, key)) {
    stats[key] += 1;
  } else {
    stats.unknown += 1;
  }
  await chrome.storage.local.set({ [STATS_KEY]: stats });
}

async function getCache() {
  const data = await getCacheStorage().get(CACHE_KEY);
  return data[CACHE_KEY] || {};
}

async function setCache(cache) {
  await getCacheStorage().set({ [CACHE_KEY]: cache });
}

function getCacheStorage() {
  return chrome.storage.session || chrome.storage.local;
}

async function clearAllScanCache() {
  await getCacheStorage().set({ [CACHE_KEY]: {} });
  await chrome.storage.local.remove(CACHE_KEY);
}

async function getCacheEntry(key) {
  const cache = await getCache();
  const entry = cache[key];
  if (!entry) {
    return null;
  }

  const maxAgeMs = cacheTtlMs(entry);
  if (Date.now() - entry.timestamp > maxAgeMs) {
    delete cache[key];
    await setCache(cache);
    return null;
  }

  // Older builds stored mock URL verdicts; discard those so real logic can rerun.
  if (
    entry?.cacheVersion !== CACHE_SCHEMA_VERSION ||
    ["mock", "mock-no-key", "no-virustotal-key"].includes(entry?.source)
  ) {
    delete cache[key];
    await setCache(cache);
    return null;
  }

  return entry;
}

function cacheTtlMs(entry) {
  const sourceText = [entry?.source, ...(entry?.sources || [])].join(" ").toLowerCase();
  if (sourceText.includes("error") || sourceText.includes("unavailable") || sourceText.includes("rate-limit")) {
    return 15 * 60 * 1000;
  }
  if (entry?.riskLevel === "UNKNOWN") {
    return 60 * 60 * 1000;
  }
  if (entry?.riskLevel === "SUSPICIOUS" || entry?.riskLevel === "DANGEROUS") {
    return 7 * 24 * 60 * 60 * 1000;
  }
  return 24 * 60 * 60 * 1000;
}

async function putCacheEntry(key, value) {
  const cache = await getCache();
  cache[key] = { ...value, cacheVersion: CACHE_SCHEMA_VERSION, timestamp: Date.now() };
  await setCache(cache);
}

async function clearUntrustedCacheEntries() {
  const cache = await getCache();
  let mutated = false;

  Object.keys(cache).forEach((key) => {
    const entry = cache[key];
    if (
      entry?.cacheVersion !== CACHE_SCHEMA_VERSION ||
      ["mock", "mock-no-key", "no-virustotal-key"].includes(entry?.source) ||
      entry?.riskLevel === "UNKNOWN"
    ) {
      delete cache[key];
      mutated = true;
    }
  });

  if (mutated) {
    await setCache(cache);
  }
}

async function cleanupCache() {
  const settings = await getSettings();
  const cache = await getCache();
  const maxAgeMs = settings.cacheRetentionHours * 60 * 60 * 1000;

  let mutated = false;
  Object.keys(cache).forEach((key) => {
    if (Date.now() - cache[key].timestamp > maxAgeMs) {
      mutated = true;
      delete cache[key];
    }
  });

  if (mutated) {
    await setCache(cache);
  }
}

async function scanUrlFlow(rawUrl) {
  const settings = await getSettings();
  if (settings.paused || !settings.autoScanLinks) {
    return {
      ok: true,
      riskLevel: "UNKNOWN",
      source: "scanner-paused",
      reason: settings.paused ? "paused" : "autoScanLinks-disabled"
    };
  }

  const normalizedUrl = normalizeUrl(rawUrl);
  if (!normalizedUrl) {
    return { ok: true, riskLevel: "UNKNOWN", source: "invalid-url" };
  }

  const isShortLink = isKnownShortener(normalizedUrl);
  const redirectInfo = isShortLink
    ? await resolveUrlRedirects(normalizedUrl)
    : { finalUrl: normalizedUrl, chain: [normalizedUrl], status: null };
  const targetUrl = redirectInfo.finalUrl || normalizedUrl;
  const cacheKey = `url:${targetUrl}`;
  const cached = await getCacheEntry(cacheKey);
  if (cached) {
    return {
      ok: true,
      ...cached,
      originalUrl: normalizedUrl,
      finalUrl: targetUrl,
      redirectChain: redirectInfo.chain,
      fromCache: true
    };
  }

  const localHeuristic = buildUrlHeuristicResult(targetUrl, normalizedUrl, redirectInfo);
  let result = localHeuristic;

  if (settings.virustotalApiKey) {
    result = combineScanResults(localHeuristic, await scanUrlWithFallbacks(targetUrl, normalizedUrl, settings.virustotalApiKey));
  } else if (localHeuristic.riskLevel === "UNKNOWN") {
    result = {
      ...localHeuristic,
      source: "local-heuristic-no-api-key",
      reason: "No VirusTotal key configured and no strong local URL indicator found. Treat as unverified, not safe.",
      probability: 45
    };
  }

  if (settings.safeBrowsingLookup && settings.googleSafeBrowsingApiKey) {
    result = combineScanResults(
      result,
      await scanUrlWithGoogleSafeBrowsing(targetUrl, settings.googleSafeBrowsingApiKey)
    );
  }

  if (isShortLink && result.riskLevel === "UNKNOWN" && !redirectInfo.finalUrl) {
    result = combineScanResults(result, {
      riskLevel: "SUSPICIOUS",
      source: "shortener-unresolved",
      reason: "Short link could not be resolved safely before scanning.",
      probability: 60,
      stats: normalizeStats({ suspicious: 1 })
    });
  }

  if (settings.sandboxLinks && settings.urlscanApiKey) {
    try {
      const sandbox = await submitToUrlscan(targetUrl, settings.urlscanApiKey);
      if (sandbox?.reportUrl) {
        result.sandboxReportUrl = sandbox.reportUrl;
      }
      if (sandbox?.riskLevel && RISK_SCORE[sandbox.riskLevel] > RISK_SCORE[result.riskLevel]) {
        result = combineScanResults(result, sandbox);
        result.source = "urlscan-sandbox";
      }
      if (sandbox?.reportUrl && result.riskLevel === "UNKNOWN" && isShortLink) {
        result.riskLevel = "SUSPICIOUS";
        result.source = "urlscan-submitted";
        result.reason = "Short link submitted to sandbox; report is available.";
        result.probability = Math.max(normalizeProbability(result.probability), 55);
      }
      if (sandbox?.error && !result.reason) {
        result.reason = sandbox.reason || sandbox.error;
      }
    } catch (error) {
      result.reason = result.reason || `Sandbox timed out: ${error?.message || "urlscan unavailable"}.`;
    }
  }

  result.originalUrl = normalizedUrl;
  result.finalUrl = targetUrl;
  result.redirectChain = redirectInfo.chain;
  result.probability = normalizeProbability(result.probability);
  result.riskBand = riskBandFromProbability(result.probability);
  result.cia = buildCiaReport();

  if (result.riskLevel !== "UNKNOWN") {
    await putCacheEntry(cacheKey, result);
  }
  await incrementStats(result.riskLevel);

  return { ok: true, ...result, fromCache: false };
}

async function scanFileHashFlow(fileMeta) {
  const settings = await getSettings();
  if (settings.paused || !settings.autoScanFiles) {
    return {
      ok: true,
      riskLevel: "UNKNOWN",
      source: "scanner-paused",
      reason: settings.paused ? "paused" : "autoScanFiles-disabled"
    };
  }

  const cleanedHash = String(fileMeta.sha256 || "").trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(cleanedHash)) {
    return { ok: false, error: "Invalid SHA-256 hash." };
  }

  const cacheKey = `file:${cleanedHash}`;
  const cached = await getCacheEntry(cacheKey);
  if (cached) {
    return { ok: true, ...cached, fromCache: true };
  }

  let result = {
    riskLevel: "UNKNOWN",
    source: "local-file-static",
    stats: normalizeStats({}),
    probability: 35
  };

  if (settings.virustotalApiKey) {
    result = combineScanResults(result, await virusTotalFileHashScan(cleanedHash, settings.virustotalApiKey));
  }
  if (settings.metadefenderApiKey) {
    result = combineScanResults(result, await metaDefenderHashLookup(cleanedHash, settings.metadefenderApiKey));
  }

  result.fileName = fileMeta.fileName;
  result.fileType = fileMeta.fileType;
  result.fileSize = fileMeta.fileSize;
  result.hashes = normalizeHashes(fileMeta.hashes, cleanedHash);
  result.sha256 = cleanedHash;
  result.magic = fileMeta.magic || null;
  result.itemType = fileMeta.itemType || classifyFileItemType(fileMeta.fileName, fileMeta.fileType, fileMeta.magic);

  result = enrichFileResult(result);

  if (result.riskLevel !== "UNKNOWN") {
    await putCacheEntry(cacheKey, result);
  }
  await incrementStats(result.riskLevel);

  return { ok: true, ...result, fromCache: false };
}

async function scanFileUploadFlow({ fileBase64, fileName, fileType, magic, itemType }) {
  const settings = await getSettings();
  if (!settings.autoUploadUnknownFiles) {
    return { ok: false, error: "Auto upload unknown files is disabled." };
  }
  if (!settings.virustotalApiKey && !settings.metadefenderApiKey) {
    return { ok: false, error: "No file scanning API key configured." };
  }

  const byteLength = estimateBase64Bytes(fileBase64);
  if (byteLength > MAX_UPLOAD_BYTES) {
    return {
      ok: false,
      error: `File too large for direct VirusTotal upload (${Math.round(byteLength / (1024 * 1024))}MB).`
    };
  }

  const bytes = base64ToUint8Array(fileBase64);
  try {
    let result = {
      riskLevel: "UNKNOWN",
      source: "file-upload",
      stats: normalizeStats({}),
      probability: 50
    };

    if (settings.virustotalApiKey) {
      result = combineScanResults(
        result,
        await virusTotalFileUpload(bytes, fileName, fileType, settings.virustotalApiKey)
      );
    }
    if (settings.metadefenderApiKey) {
      result = combineScanResults(
        result,
        await metaDefenderFileUpload(bytes, fileName, fileType, settings.metadefenderApiKey)
      );
    }

    result.fileName = fileName;
    result.fileType = fileType;
    result.fileSize = bytes.byteLength;
    result.magic = magic || null;
    result.itemType = itemType || classifyFileItemType(fileName, fileType, magic);
    result = enrichFileResult(result);

    await incrementStats(result.riskLevel);
    return { ok: true, ...result };
  } finally {
    bytes.fill(0);
  }
}


async function scanImageWithGemini(imageBase64, fileName, fileType) {
  const settings = await getSettings();
  if (!settings.aiImageScan) {
    return { ok: false, error: "Cloud fallback analysis is disabled." };
  }
  if (!settings.geminiApiKey) {
    return { ok: false, error: "Cloud fallback API key is missing." };
  }
  const mimeType = fileType && fileType.startsWith("image/") ? fileType : "image/jpeg";
  const cleanBase64 = String(imageBase64 || "").replace(/^data:[^,]+,/, "");
  if (!cleanBase64) {
    return { ok: false, error: "Image bytes are not available." };
  }

  const prompt = `You are a cybersecurity risk triage engine for WhatsApp Web content.

Analyze the provided item for phishing, scam, social engineering, fake payment proof, QR scam, credential theft, malware-delivery hints, suspicious links, urgency language, impersonation, or unsafe instructions.

Do not claim guaranteed malware detection.
Return only JSON:
{
  "risk_level": "low|medium|high|unknown",
  "confidence": 0-100,
  "risk_signals": [],
  "recommended_action": "",
  "short_reason": ""
}

File name: ${fileName || "whatsapp-image"}.`;

  const body = {
    contents: [
      {
        role: "user",
        parts: [
          { text: prompt },
          { inline_data: { mime_type: mimeType, data: cleanBase64 } }
        ]
      }
    ],
    generationConfig: {
      temperature: 0.1,
      maxOutputTokens: 512,
      response_mime_type: "application/json"
    }
  };

  const url = `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${encodeURIComponent(settings.geminiApiKey)}`;
  const res = await fetchWithTimeout(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  }, 12000);

  if (!res.ok) {
    return {
      ok: false,
      riskLevel: "UNKNOWN",
      source: "cloud-fallback-error",
      error: await safeReadText(res),
      probability: 35,
      stats: normalizeStats({})
    };
  }

  const data = await res.json();
  const text = data?.candidates?.[0]?.content?.parts?.map((p) => p.text || "").join("\n") || "{}";
  let parsed = {};
  try {
    parsed = JSON.parse(text.replace(/^```json\s*/i, "").replace(/```$/g, ""));
  } catch {
    parsed = { risk_level: "unknown", confidence: 40, short_reason: text.slice(0, 240), risk_signals: [] };
  }

  const fallbackRisk = normalizeFallbackRisk(parsed.risk_level || parsed.riskLevel);
  const riskLevel = fallbackRisk === "HIGH"
    ? "SUSPICIOUS"
    : fallbackRisk === "MEDIUM"
    ? "SUSPICIOUS"
    : fallbackRisk === "LOW"
    ? "SAFE"
    : "UNKNOWN";
  const probability = normalizeProbability(
    Number(parsed.confidence || parsed.probability || (riskLevel === "SAFE" ? 15 : riskLevel === "SUSPICIOUS" ? 60 : 40))
  );

  return {
    ok: true,
    riskLevel,
    displayLabel: riskLevel,
    probability,
    riskBand: riskBandFromProbability(probability),
    source: "cloud-fallback-analysis",
    reason: parsed.short_reason || parsed.reason || "Cloud fallback analysis completed.",
    recommendedAction: parsed.recommended_action || recommendedActionForRisk(riskLevel),
    indicators: Array.isArray(parsed.risk_signals)
      ? parsed.risk_signals.slice(0, 8)
      : Array.isArray(parsed.indicators)
      ? parsed.indicators.slice(0, 8)
      : [],
    stats: normalizeStats({}),
    cia: buildCiaReport()
  };
}

function normalizeFallbackRisk(value) {
  const normalized = String(value || "").trim().toUpperCase();
  if (["HIGH", "DANGEROUS"].includes(normalized)) return "HIGH";
  if (["MEDIUM", "SUSPICIOUS"].includes(normalized)) return "MEDIUM";
  if (["LOW", "SAFE"].includes(normalized)) return "LOW";
  return "UNKNOWN";
}

async function fetchMediaBytes(rawUrl, fileNameHint) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, error: "Invalid media URL." };
  }

  const allowedHosts = new Set(["mmg.whatsapp.net", "web.whatsapp.com"]);
  if (!["https:", "http:"].includes(parsed.protocol) || !allowedHosts.has(parsed.hostname.toLowerCase())) {
    return { ok: false, error: "Media fetch blocked by host allowlist." };
  }

  const response = await fetchWithTimeout(parsed.toString(), {
    method: "GET",
    cache: "no-store",
    credentials: "include"
  }, FILE_SANDBOX_TIMEOUT_MS);

  if (!response.ok) {
    return { ok: false, error: `Media fetch failed (${response.status}).` };
  }

  const contentLength = Number(response.headers.get("content-length") || 0);
  if (contentLength > MAX_MEDIA_FETCH_BYTES) {
    return { ok: false, error: "Media is too large for background fetch." };
  }

  const contentType = response.headers.get("content-type") || "application/octet-stream";
  const buffer = await response.arrayBuffer();
  if (buffer.byteLength > MAX_MEDIA_FETCH_BYTES) {
    return { ok: false, error: "Media is too large for background fetch." };
  }

  const bytes = new Uint8Array(buffer);
  try {
    return {
      ok: true,
      fileName: normalizeFetchedMediaName(fileNameHint, contentType, parsed.pathname),
      fileType: contentType,
      fileSize: bytes.byteLength,
      base64: uint8ToBase64(bytes)
    };
  } finally {
    bytes.fill(0);
  }
}

function normalizeFetchedMediaName(fileNameHint, contentType, pathname) {
  if (fileNameHint && /\.[a-z0-9]{2,12}$/i.test(fileNameHint)) {
    return fileNameHint;
  }

  const extensionByMime = {
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/webp": "webp",
    "image/gif": "gif",
    "video/mp4": "mp4",
    "application/pdf": "pdf"
  };
  const pathName = extractFilenameFromUrl(`https://example.invalid${pathname || ""}`);
  if (pathName && /\.[a-z0-9]{2,12}$/i.test(pathName)) {
    return sanitizeDownloadFilename(pathName);
  }

  const extension = extensionByMime[String(contentType || "").split(";")[0].toLowerCase()] || "bin";
  return `whatsapp-media.${extension}`;
}

function buildUrlHeuristicResult(targetUrl, originalUrl, redirectInfo = {}) {
  const knownTestVerdict = classifyKnownSecurityTestUrl(targetUrl) || classifyKnownSecurityTestUrl(originalUrl);
  if (knownTestVerdict) {
    return {
      ...knownTestVerdict,
      modelVersion: LOCAL_HEURISTIC_DATASET_VERSION,
      urlHeuristics: [knownTestVerdict.reason],
      cia: buildCiaReport()
    };
  }

  const signals = [];
  let score = 0;
  let parsed;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return {
      riskLevel: "UNKNOWN",
      source: "local-url-heuristic",
      reason: "URL could not be parsed for local heuristic analysis.",
      stats: normalizeStats({}),
      probability: 50,
      modelVersion: LOCAL_HEURISTIC_DATASET_VERSION,
      cia: buildCiaReport()
    };
  }

  const host = parsed.hostname.replace(/^www\./, "").toLowerCase();
  const labels = host.split(".").filter(Boolean);
  const tld = labels[labels.length - 1] || "";
  const pathAndQuery = `${parsed.pathname} ${parsed.search}`.toLowerCase();
  const fullLower = String(targetUrl || "").toLowerCase();

  if (isTrustedDomain(host) && parsed.protocol === "https:" && !hasCredentialPath(pathAndQuery)) {
    return {
      riskLevel: "SAFE",
      source: "local-trusted-domain",
      reason: "Trusted HTTPS domain matched; malicious external API results can still override this local low-risk result.",
      stats: normalizeStats({ harmless: 1 }),
      probability: 10,
      modelVersion: LOCAL_HEURISTIC_DATASET_VERSION,
      urlHeuristics: ["trusted_https_domain"],
      cia: buildCiaReport()
    };
  }

  if (parsed.protocol !== "https:") {
    score += 20;
    signals.push("URL is not HTTPS.");
  }
  if (parsed.username || parsed.password || fullLower.includes("@")) {
    score += 45;
    signals.push("URL contains username/password or @ redirection trick.");
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    score += 35;
    signals.push("URL uses raw IP address instead of normal domain.");
  }
  if (host.includes("xn--")) {
    score += 40;
    signals.push("Punycode/homograph domain indicator found.");
  }
  if (SUSPICIOUS_TLDS.has(tld)) {
    score += 18;
    signals.push(`Suspicious/high-abuse TLD .${tld}.`);
  }
  if (labels.length >= 4) {
    score += 15;
    signals.push("Too many subdomains; possible deception.");
  }
  if (host.length > 45) {
    score += 12;
    signals.push("Unusually long domain name.");
  }
  if (/\d{5,}/.test(host)) {
    score += 10;
    signals.push("Domain contains long numeric sequence.");
  }
  if (/-{2,}/.test(host)) {
    score += 10;
    signals.push("Domain contains repeated hyphens.");
  }
  if (isKnownShortener(originalUrl) || isKnownShortener(targetUrl)) {
    score += 25;
    signals.push("Known URL shortener hides the final destination.");
  }
  if ((redirectInfo.chain || []).length > 1 && sameSiteHost(originalUrl) !== sameSiteHost(targetUrl)) {
    score += 20;
    signals.push("Redirect changed the destination domain.");
  }

  const keywordHits = PHISHING_KEYWORDS.filter((word) => pathAndQuery.includes(word));
  if (keywordHits.length > 0) {
    score += Math.min(30, keywordHits.length * 8);
    signals.push(`Credential/social-engineering keywords: ${keywordHits.slice(0, 4).join(", ")}.`);
  }

  const fileExt = getUrlPathExtension(parsed.pathname);
  if (URL_FILE_EXTENSIONS.has(fileExt)) {
    score += 55;
    signals.push(`Direct download link contains high-risk file extension .${fileExt}.`);
  }

  const impersonatedBrand = detectBrandImpersonation(host, pathAndQuery);
  if (impersonatedBrand) {
    score += 45;
    signals.push(`Possible ${impersonatedBrand} brand impersonation.`);
  }

  if ((fullLower.match(/%[0-9a-f]{2}/g) || []).length >= 4) {
    score += 12;
    signals.push("Heavily encoded URL path/query.");
  }

  if (isTrustedDomain(host) && score > 0 && !signals.some((signal) => /malicious|executable|impersonation|punycode|raw IP/i.test(signal))) {
    score = Math.min(score, 15);
    signals.push("Trusted/public education/government domain cap applied to avoid false positives.");
  }

  const probability = normalizeProbability(signals.length ? Math.max(score, score >= 45 ? 45 : score >= 20 ? 20 : 10) : 35);
  const riskLevel = score >= 45 ? "DANGEROUS" : score >= 20 ? "SUSPICIOUS" : "UNKNOWN";
  return {
    riskLevel,
    source: "local-url-heuristic",
    reason: signals.length ? signals.join(" ") : "No strong local URL indicator found; waiting for reputation/sandbox signal.",
    stats: normalizeStats({ suspicious: riskLevel === "SUSPICIOUS" ? 1 : 0, malicious: riskLevel === "DANGEROUS" ? 1 : 0 }),
    probability,
    modelVersion: LOCAL_HEURISTIC_DATASET_VERSION,
    urlHeuristics: signals,
    staticAnalysis: {
      urlHost: host,
      tld,
      protocol: parsed.protocol.replace(":", ""),
      shortener: isKnownShortener(originalUrl) || isKnownShortener(targetUrl),
      fileExtension: fileExt || "n/a",
      brandImpersonation: impersonatedBrand || "no"
    },
    cia: buildCiaReport()
  };
}

function hasCredentialPath(pathAndQuery) {
  return ["login", "signin", "password", "verify", "otp", "account", "security"].some((word) =>
    String(pathAndQuery || "").includes(word)
  );
}

function isTrustedDomain(host) {
  const normalized = String(host || "").replace(/^www\./, "").toLowerCase();
  return (
    TRUSTED_LOW_RISK_HOSTS.has(normalized) ||
    Array.from(TRUSTED_LOW_RISK_HOSTS).some((trusted) => normalized.endsWith(`.${trusted.replace(/^www\./, "")}`)) ||
    TRUSTED_PUBLIC_SUFFIXES.some((suffix) => normalized.endsWith(suffix))
  );
}

function sameSiteHost(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "").toLowerCase();
  } catch {
    return "";
  }
}

function getUrlPathExtension(pathname) {
  const match = String(pathname || "").toLowerCase().match(/\.([a-z0-9]{1,8})(?:$|[?#/])/);
  return match ? match[1] : "";
}

function detectBrandImpersonation(host, pathAndQuery) {
  const value = `${host} ${pathAndQuery}`.toLowerCase();
  for (const [brand, officialDomains] of Object.entries(BRAND_DOMAINS)) {
    if (!value.includes(brand)) {
      continue;
    }
    const isOfficial = officialDomains.some((domain) => host === domain || host.endsWith(`.${domain}`));
    if (!isOfficial) {
      return brand;
    }
  }
  return "";
}

function normalizeUrl(raw) {
  try {
    const url = new URL(raw);
    if (!["http:", "https:"].includes(url.protocol)) {
      return null;
    }
    url.hash = "";
    return url.toString();
  } catch {
    return null;
  }
}

async function scanUrlWithFallbacks(targetUrl, originalUrl, apiKey) {
  const knownTestVerdict = classifyKnownSecurityTestUrl(targetUrl);
  if (knownTestVerdict) {
    return knownTestVerdict;
  }

  const primary = await virusTotalUrlScan(targetUrl, apiKey);
  if (primary.riskLevel !== "UNKNOWN") {
    return primary;
  }

  if (targetUrl !== originalUrl) {
    const original = await virusTotalUrlScan(originalUrl, apiKey);
    if (original.riskLevel !== "UNKNOWN") {
      return {
        ...original,
        source: `${original.source}-original-url`
      };
    }
  }

  return primary;
}

async function scanUrlWithGoogleSafeBrowsing(url, apiKey) {
  const trimmed = String(apiKey || "").trim();
  if (!trimmed) {
    return null;
  }

  const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(trimmed)}`;
  const body = {
    client: {
      clientId: "whatsapp-threat-scanner-extension",
      clientVersion: "0.3.0"
    },
    threatInfo: {
      threatTypes: [
        "MALWARE",
        "SOCIAL_ENGINEERING",
        "UNWANTED_SOFTWARE",
        "POTENTIALLY_HARMFUL_APPLICATION"
      ],
      platformTypes: ["ANY_PLATFORM"],
      threatEntryTypes: ["URL"],
      threatEntries: [{ url }]
    }
  };

  const res = await fetchWithTimeout(endpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body)
  }, API_FETCH_TIMEOUT_MS);

  if (!res.ok) {
    return {
      riskLevel: "UNKNOWN",
      source: "google-safe-browsing-error",
      error: await safeReadText(res),
      stats: normalizeStats({}),
      probability: 50,
      modelVersion: LOCAL_HEURISTIC_DATASET_VERSION
    };
  }

  const data = await res.json();
  const matches = Array.isArray(data?.matches) ? data.matches : [];
  if (matches.length === 0) {
    return {
      riskLevel: "SAFE",
      source: "google-safe-browsing",
      reason: "Google Safe Browsing returned no threat matches for this URL.",
      stats: normalizeStats({ harmless: 1 }),
      probability: 10,
      modelVersion: LOCAL_HEURISTIC_DATASET_VERSION
    };
  }

  const threatTypes = matches.map((match) => match.threatType).filter(Boolean);
  return {
    riskLevel: "DANGEROUS",
    source: "google-safe-browsing",
    reason: `Google Safe Browsing match: ${threatTypes.slice(0, 4).join(", ") || "threat match"}.`,
    stats: normalizeStats({ malicious: 1 }),
    probability: 95,
    modelVersion: LOCAL_HEURISTIC_DATASET_VERSION
  };
}

async function resolveUrlRedirects(url) {
  const chain = [url];

  try {
    const res = await fetchWithTimeout(url, {
      method: "GET",
      redirect: "follow",
      cache: "no-store",
      credentials: "omit"
    }, URL_FETCH_TIMEOUT_MS);

    const finalUrl = normalizeUrl(res.url);
    if (finalUrl && finalUrl !== url) {
      chain.push(finalUrl);
      return { finalUrl, chain, status: res.status };
    }

    return { finalUrl: url, chain, status: res.status };
  } catch (error) {
    return { finalUrl: null, chain, error: error?.message || "redirect-resolution-failed" };
  }
}

function isKnownShortener(url) {
  try {
    const host = new URL(url).hostname.replace(/^www\./, "").toLowerCase();
    return KNOWN_SHORTENER_HOSTS.has(host);
  } catch {
    return false;
  }
}

function classifyKnownSecurityTestUrl(url) {
  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    const path = parsed.pathname.toLowerCase();

    if (host === "testsafebrowsing.appspot.com" && path.includes("/phishing")) {
      return {
      riskLevel: "DANGEROUS",
      source: "known-safe-browsing-test",
      reason: "Google Safe Browsing phishing test URL.",
      stats: { malicious: 1, suspicious: 0, harmless: 0, undetected: 0 },
      probability: 95,
      modelVersion: LOCAL_HEURISTIC_DATASET_VERSION
    };
    }

    if (host === "testsafebrowsing.appspot.com" && path.includes("/malware")) {
      return {
      riskLevel: "DANGEROUS",
      source: "known-safe-browsing-test",
      reason: "Google Safe Browsing malware test URL.",
      stats: { malicious: 1, suspicious: 0, harmless: 0, undetected: 0 },
      probability: 95,
      modelVersion: LOCAL_HEURISTIC_DATASET_VERSION
    };
    }
  } catch {
    return null;
  }

  return null;
}

async function virusTotalUrlScan(url, apiKey) {
  const urlId = toBase64Url(url);
  const existingRes = await fetchWithTimeout(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
    headers: { "x-apikey": apiKey }
  }, API_FETCH_TIMEOUT_MS);

  if (existingRes.ok) {
    const data = await existingRes.json();
    const stats = data?.data?.attributes?.last_analysis_stats || {};
    return {
      riskLevel: classifyRisk(stats),
      source: "virustotal-cache",
      stats: normalizeStats(stats),
      probability: probabilityFromStats(stats)
    };
  }

  const submitRes = await fetchWithTimeout("https://www.virustotal.com/api/v3/urls", {
    method: "POST",
    headers: {
      "x-apikey": apiKey,
      "content-type": "application/x-www-form-urlencoded"
    },
    body: `url=${encodeURIComponent(url)}`
  }, API_FETCH_TIMEOUT_MS);

  if (!submitRes.ok) {
    return { riskLevel: "UNKNOWN", source: "virustotal-error", error: await safeReadText(submitRes) };
  }

  const submitData = await submitRes.json();
  const analysisId = submitData?.data?.id;
  if (!analysisId) {
    return { riskLevel: "UNKNOWN", source: "virustotal-error", error: "analysis id missing" };
  }

  const analysis = await pollAnalysis(analysisId, apiKey, 2, 1000);
  const stats = analysis?.attributes?.stats || {};

  return {
    riskLevel: classifyRisk(stats),
    source: "virustotal-live",
    stats: normalizeStats(stats),
    probability: probabilityFromStats(stats)
  };
}

async function virusTotalFileHashScan(sha256, apiKey) {
  const res = await fetchWithTimeout(`https://www.virustotal.com/api/v3/files/${sha256}`, {
    headers: { "x-apikey": apiKey }
  }, API_FETCH_TIMEOUT_MS);

  if (res.status === 404) {
    return {
      riskLevel: "UNKNOWN",
      source: "virustotal-file-miss",
      stats: normalizeStats({}),
      probability: 35
    };
  }

  if (!res.ok) {
    return {
      riskLevel: "UNKNOWN",
      source: "virustotal-file-error",
      error: await safeReadText(res),
      stats: normalizeStats({}),
      probability: 50
    };
  }

  const data = await res.json();
  const stats = data?.data?.attributes?.last_analysis_stats || {};
  return {
    riskLevel: classifyRisk(stats),
    source: "virustotal-file",
    stats: normalizeStats(stats),
    probability: probabilityFromStats(stats)
  };
}

async function virusTotalFileUpload(bytes, fileName, fileType, apiKey) {
  const file = new File([bytes.slice()], fileName || "attachment", {
    type: fileType || "application/octet-stream"
  });
  const formData = new FormData();
  formData.append("file", file);

  const uploadRes = await fetchWithTimeout("https://www.virustotal.com/api/v3/files", {
    method: "POST",
    headers: {
      "x-apikey": apiKey
    },
    body: formData
  }, FILE_SANDBOX_TIMEOUT_MS);

  if (!uploadRes.ok) {
    return {
      riskLevel: "UNKNOWN",
      source: "virustotal-upload-error",
      error: await safeReadText(uploadRes),
      stats: normalizeStats({}),
      probability: 50
    };
  }

  const uploadData = await uploadRes.json();
  const analysisId = uploadData?.data?.id;
  if (!analysisId) {
    return {
      riskLevel: "UNKNOWN",
      source: "virustotal-upload-error",
      error: "analysis id missing",
      stats: normalizeStats({}),
      probability: 50
    };
  }

  const analysis = await pollAnalysis(analysisId, apiKey, 2, 1000);
  const stats = analysis?.attributes?.stats || {};
  return {
    riskLevel: classifyRisk(stats),
    source: "virustotal-upload",
    stats: normalizeStats(stats),
    probability: probabilityFromStats(stats),
    analysisId
  };
}

async function metaDefenderHashLookup(hash, apiKey) {
  const res = await fetchWithTimeout(`https://api.metadefender.com/v4/hash/${hash}`, {
    method: "GET",
    headers: { apikey: apiKey }
  }, API_FETCH_TIMEOUT_MS);

  if (res.status === 404) {
    return {
      riskLevel: "UNKNOWN",
      source: "metadefender-hash-miss",
      stats: normalizeStats({}),
      probability: 35
    };
  }

  if (!res.ok) {
    return {
      riskLevel: "UNKNOWN",
      source: "metadefender-hash-error",
      error: await safeReadText(res),
      stats: normalizeStats({}),
      probability: 50
    };
  }

  const data = await res.json();
  return metaDefenderResultFromReport(data, "metadefender-hash");
}

async function metaDefenderFileUpload(bytes, fileName, fileType, apiKey) {
  const file = new File([bytes.slice()], fileName || "attachment", {
    type: fileType || "application/octet-stream"
  });

  const res = await fetchWithTimeout("https://api.metadefender.com/v4/file", {
    method: "POST",
    headers: {
      apikey: apiKey,
      filename: fileName || "attachment",
      "Content-Type": file.type || "application/octet-stream"
    },
    body: file
  }, FILE_SANDBOX_TIMEOUT_MS);

  if (!res.ok) {
    return {
      riskLevel: "UNKNOWN",
      source: "metadefender-upload-error",
      error: await safeReadText(res),
      stats: normalizeStats({}),
      probability: 50
    };
  }

  const uploadData = await res.json();
  const dataId = uploadData?.data_id || uploadData?.dataId;
  if (!dataId) {
    return {
      riskLevel: "UNKNOWN",
      source: "metadefender-upload",
      reason: "MetaDefender accepted upload but data_id was not returned yet.",
      stats: normalizeStats({}),
      probability: 50
    };
  }

  const report = await pollMetaDefenderFile(dataId, apiKey);
  return report || {
    riskLevel: "SUSPICIOUS",
    source: "metadefender-upload-pending",
    reason: "MetaDefender cloud scan is pending; treat file as unverified until report completes.",
    stats: normalizeStats({}),
    probability: 55,
    metaDefenderDataId: dataId
  };
}

async function pollMetaDefenderFile(dataId, apiKey) {
  for (let i = 0; i < 3; i += 1) {
    await sleep(1500);
    const res = await fetchWithTimeout(`https://api.metadefender.com/v4/file/${dataId}`, {
      method: "GET",
      headers: { apikey: apiKey }
    }, API_FETCH_TIMEOUT_MS);

    if (!res.ok) {
      continue;
    }

    const data = await res.json();
    const progress = Number(data?.scan_results?.progress_percentage || 0);
    if (progress >= 100 || data?.scan_results?.scan_all_result_i !== undefined) {
      return {
        ...metaDefenderResultFromReport(data, "metadefender-upload"),
        metaDefenderDataId: dataId
      };
    }
  }

  return null;
}

function metaDefenderResultFromReport(data, source) {
  const scanResults = data?.scan_results || data?.file_info?.scan_results || {};
  const total = Number(scanResults.total_avs || scanResults.total_detected_avs || 0);
  const detected = Number(scanResults.total_detected_avs || 0);
  const resultCode = Number(scanResults.scan_all_result_i ?? 0);
  const stats = {
    malicious: detected,
    suspicious: resultCode > 0 && detected === 0 ? 1 : 0,
    harmless: detected === 0 && total > 0 ? total : 0,
    undetected: 0
  };

  return {
    riskLevel: classifyRisk(stats),
    source,
    stats: normalizeStats(stats),
    probability: probabilityFromStats(stats),
    reason: scanResults.scan_all_result_a || data?.process_info?.result || "",
    metaDefenderReport: data?.data_id || data?.file_id || null
  };
}

async function submitToUrlscan(url, apiKey) {
  const res = await fetchWithTimeout("https://urlscan.io/api/v1/scan/", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "API-Key": apiKey
    },
    body: JSON.stringify({
      url,
      visibility: "private"
    })
  }, API_FETCH_TIMEOUT_MS);

  if (!res.ok) {
    return {
      riskLevel: "UNKNOWN",
      reason: `urlscan submit failed (${res.status}).`,
      error: await safeReadText(res)
    };
  }

  const data = await res.json();
  const reportUrl = data?.result || null;
  const uuid = data?.uuid || data?.task?.uuid || extractUrlscanUuid(reportUrl);
  const verdict = uuid ? await pollUrlscanVerdict(uuid, apiKey) : null;
  return { reportUrl, ...(verdict || {}) };
}

async function pollUrlscanVerdict(uuid, apiKey) {
  for (let i = 0; i < SANDBOX_POLL_ATTEMPTS; i += 1) {
    await sleep(SANDBOX_POLL_DELAY_MS);
    const res = await fetchWithTimeout(`https://urlscan.io/api/v1/result/${uuid}/`, {
      headers: { "API-Key": apiKey }
    }, API_FETCH_TIMEOUT_MS);

    if (res.status === 404) {
      continue;
    }
    if (!res.ok) {
      return null;
    }

    const data = await res.json();
    const overall = data?.verdicts?.overall || {};
    const score = Number(overall.score || 0);
    const malicious = Boolean(overall.malicious);

    if (malicious || score >= 70) {
      return {
        riskLevel: "DANGEROUS",
        source: "urlscan-sandbox",
        reason: `urlscan sandbox score ${score}.`,
        probability: Math.max(80, score),
        stats: { score, malicious }
      };
    }
    if (score >= 30 || data?.verdicts?.engines?.malicious) {
      return {
        riskLevel: "SUSPICIOUS",
        source: "urlscan-sandbox",
        reason: `urlscan sandbox score ${score}.`,
        probability: Math.max(55, score),
        stats: { score, malicious }
      };
    }
    return {
      riskLevel: "SAFE",
      source: "urlscan-sandbox",
      reason: `urlscan sandbox score ${score}.`,
      probability: Math.min(20, score),
      stats: { score, malicious }
    };
  }

  return null;
}

function extractUrlscanUuid(reportUrl) {
  const match = String(reportUrl || "").match(/\/result\/([a-f0-9-]+)/i);
  return match ? match[1] : "";
}

function classifyRisk(stats) {
  const malicious = Number(stats.malicious || 0);
  const suspicious = Number(stats.suspicious || 0);
  const harmless = Number(stats.harmless || 0);
  const undetected = Number(stats.undetected || 0);
  const hasSignal = ["malicious", "suspicious", "harmless", "undetected"].some((key) =>
    Object.prototype.hasOwnProperty.call(stats || {}, key)
  );

  if (!hasSignal) {
    return "UNKNOWN";
  }
  if (malicious > 0) {
    return "DANGEROUS";
  }
  if (suspicious >= SUSPICIOUS_THRESHOLD) {
    return "SUSPICIOUS";
  }
  if (malicious === 0 && suspicious === 0 && (harmless > 0 || undetected > 0)) {
    return "SAFE";
  }
  return "UNKNOWN";
}

function normalizeStats(stats) {
  return {
    malicious: Number(stats.malicious || 0),
    suspicious: Number(stats.suspicious || 0),
    harmless: Number(stats.harmless || 0),
    undetected: Number(stats.undetected || 0)
  };
}

function probabilityFromStats(stats) {
  const normalized = normalizeStats(stats);
  const total =
    normalized.malicious + normalized.suspicious + normalized.harmless + normalized.undetected;
  if (total <= 0) {
    return 50;
  }

  const weighted = normalized.malicious * 100 + normalized.suspicious * 55;
  const base = Math.round(weighted / total);
  if (normalized.malicious > 0) {
    return Math.max(80, base);
  }
  if (normalized.suspicious >= SUSPICIOUS_THRESHOLD) {
    return Math.max(45, base);
  }
  return Math.min(25, base);
}

function combineScanResults(current, incoming) {
  if (!incoming) {
    return current;
  }

  const currentScore = RISK_SCORE[current.riskLevel] ?? 0;
  const incomingScore = RISK_SCORE[incoming.riskLevel] ?? 0;
  const chosen = incomingScore > currentScore ? incoming : current;
  const probability = Math.max(
    normalizeProbability(current.probability),
    normalizeProbability(incoming.probability)
  );

  return {
    ...current,
    ...chosen,
    probability,
    sources: [...(current.sources || [current.source].filter(Boolean)), incoming.source].filter(Boolean),
    vendorResults: [...(current.vendorResults || []), incoming]
  };
}

function normalizeProbability(value) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) {
    return 50;
  }
  return Math.max(0, Math.min(100, Math.round(numeric)));
}

function riskBandFromProbability(probability) {
  const score = normalizeProbability(probability);
  if (score >= 80) {
    return "High Risk";
  }
  if (score >= 55) {
    return "Medium Risk";
  }
  if (score >= 25) {
    return "Low Risk";
  }
  return "No Clear Risk";
}

function enrichFileResult(result) {
  const extension = getFileExtension(result.fileName);
  const embeddedRiskExtension = getEmbeddedRiskExtension(result.fileName);
  const magic = result.magic || null;
  const magicExecutableDisguised = Boolean(magic?.executableDisguised);
  const magicMismatch = Boolean(magic?.mismatch);
  const riskyExtension = RISKY_FILE_EXTENSIONS.has(extension) || Boolean(embeddedRiskExtension);
  const macroDocument = MACRO_DOCUMENT_EXTENSIONS.has(extension);
  const archiveContainer = ARCHIVE_EXTENSIONS.has(extension);
  const legacyDocument = LEGACY_DOCUMENT_EXTENSIONS.has(extension);
  const standardDocument = LOW_RISK_DOCUMENT_EXTENSIONS.has(extension);
  const itemType = result.itemType || classifyFileItemType(result.fileName, result.fileType, magic);
  const baseProbability = normalizeProbability(result.probability);
  const noReputation = isNoReputationResult(result);
  const strongRisky = riskyExtension || macroDocument;
  const boostedProbability = magicExecutableDisguised
    ? Math.max(baseProbability, 92)
    : magicMismatch
    ? Math.max(baseProbability, 55)
    : strongRisky
    ? Math.max(baseProbability, embeddedRiskExtension ? 88 : macroDocument ? 72 : 78)
    : archiveContainer
    ? Math.max(baseProbability, 45)
    : legacyDocument
    ? Math.max(baseProbability, 38)
    : standardDocument
    ? Math.min(Math.max(baseProbability, 18), 35)
    : baseProbability;
  const finalProbability = noReputation ? boostedProbability : boostedProbability;
  const riskLevel = magicExecutableDisguised
    ? "DANGEROUS"
    : magicMismatch
    ? (result.riskLevel === "DANGEROUS" ? "DANGEROUS" : "SUSPICIOUS")
    : strongRisky
    ? "DANGEROUS"
    : archiveContainer || legacyDocument
    ? (result.riskLevel === "DANGEROUS" ? "DANGEROUS" : "SUSPICIOUS")
    : standardDocument && result.riskLevel === "UNKNOWN"
    ? "SAFE"
    : (noReputation && result.riskLevel === "UNKNOWN" ? "SUSPICIOUS" : result.riskLevel);
  const displayLabel = magicExecutableDisguised
    ? "DISGUISED EXE"
    : magicMismatch
    ? "TYPE MISMATCH"
    : strongRisky
    ? (macroDocument ? "MACRO FILE" : "RISKY FILE")
    : archiveContainer
    ? "ARCHIVE CHECK"
    : legacyDocument
    ? "LEGACY DOC CHECK"
    : standardDocument && riskLevel === "SAFE"
    ? "DOCUMENT"
    : (noReputation ? "UNVERIFIED FILE" : result.displayLabel);
  const documentCategory = macroDocument
    ? "macro-enabled-document"
    : archiveContainer
    ? "archive-container"
    : legacyDocument
    ? "legacy-office-document"
    : standardDocument
    ? "standard-document"
    : "other";

  return {
    ...result,
    riskLevel,
    displayLabel,
    itemType,
    magic,
    reason: magicExecutableDisguised
      ? `Magic bytes show an executable (MZ header) but filename extension is .${extension || "unknown"}; this is a disguised executable.`
      : magicMismatch
      ? `File signature mismatch: extension .${extension || "unknown"} expected ${magic?.expectedSignature || "unknown"} but header looks like ${magic?.signature || "unknown"}.`
      : macroDocument
      ? `Macro-enabled Office file .${extension} can contain executable macro code.`
      : riskyExtension
      ? `High-risk filename extension detected${embeddedRiskExtension ? `: embedded .${embeddedRiskExtension}` : `: .${extension}`}.`
      : archiveContainer
      ? `Archive/container .${extension} needs hash/cloud scan because hidden contents cannot be judged by filename alone.`
      : legacyDocument
      ? `Legacy Office file .${extension} may support older active-content features; hash scan is recommended.`
      : standardDocument && riskLevel === "SAFE"
      ? `Standard document type .${extension}; no local risky extension indicator and no malicious reputation signal was found. Hash is shown for integrity when available.`
      : noReputation
      ? "No VirusTotal reputation exists for this file hash; treat as unverified."
      : result.reason,
    extension,
    riskyExtension: strongRisky,
    probability: finalProbability,
    riskBand: riskBandFromProbability(finalProbability),
    modelVersion: LOCAL_HEURISTIC_DATASET_VERSION,
    cia: buildCiaReport(),
    recommendedAction: recommendedActionForRisk(riskLevel),
    cryptoStatus: result.hashes?.sha256
      ? "MD5, SHA-1, and SHA-256 were calculated locally before reputation lookup."
      : "Hash metadata unavailable; select/download file to calculate cryptographic fingerprints.",
    staticAnalysis: {
      itemType,
      extension,
      embeddedRiskExtension,
      riskyExtension: strongRisky,
      magic,
      documentCategory,
      fileType: result.fileType || "unknown",
      fileSize: Number(result.fileSize || 0)
    }
  };
}

function isNoReputationResult(result) {
  const sources = new Set([result.source, ...(result.sources || [])].filter(Boolean));
  return (
    sources.has("virustotal-file-miss") ||
    sources.has("metadefender-hash-miss") ||
    (result.riskLevel === "UNKNOWN" && normalizeProbability(result.probability) <= 50)
  );
}

function normalizeHashes(hashes, sha256) {
  return {
    md5: String(hashes?.md5 || "").toLowerCase(),
    sha1: String(hashes?.sha1 || "").toLowerCase(),
    sha256: String(hashes?.sha256 || sha256 || "").toLowerCase()
  };
}

function classifyFileItemType(fileName, fileType, magic) {
  const extension = getFileExtension(fileName);
  if (RISKY_FILE_EXTENSIONS.has(extension) || magic?.signature === "exe") {
    return "executable_attachment";
  }
  if (ARCHIVE_EXTENSIONS.has(extension) || ["rar", "7z"].includes(magic?.signature)) {
    return "archive_attachment";
  }
  if (String(fileType || "").startsWith("image/") || ["jpg", "png", "gif", "image"].includes(magic?.signature)) {
    return "image_attachment";
  }
  if (String(fileType || "").startsWith("video/")) {
    return "video_attachment";
  }
  if (String(fileType || "").startsWith("audio/")) {
    return "audio_attachment";
  }
  if (
    LOW_RISK_DOCUMENT_EXTENSIONS.has(extension) ||
    LEGACY_DOCUMENT_EXTENSIONS.has(extension) ||
    MACRO_DOCUMENT_EXTENSIONS.has(extension) ||
    (magic?.signature === "zip-container" && ["docx", "xlsx", "pptx", "docm", "xlsm", "pptm"].includes(extension))
  ) {
    return "document_attachment";
  }
  return "unknown_media";
}

function recommendedActionForRisk(riskLevel) {
  if (riskLevel === "SAFE") {
    return "May open with normal caution.";
  }
  if (riskLevel === "SUSPICIOUS") {
    return "Avoid opening unless sender and scan result are verified.";
  }
  if (riskLevel === "DANGEROUS") {
    return "Do not open. Delete, report, or isolate it.";
  }
  return "Do not open until it is selected/downloaded and scanned.";
}

function getFileExtension(fileName) {
  const match = String(fileName || "").toLowerCase().match(/\.([a-z0-9]{1,12})$/);
  return match ? match[1] : "";
}

function getEmbeddedRiskExtension(fileName) {
  const extensions = Array.from(String(fileName || "").toLowerCase().matchAll(/\.([a-z0-9]{1,12})/g)).map(
    (match) => match[1]
  );
  return extensions.find((extension) => RISKY_FILE_EXTENSIONS.has(extension)) || "";
}


function isWhatsAppDownload(downloadItem) {
  const values = [
    downloadItem?.url,
    downloadItem?.finalUrl,
    downloadItem?.referrer,
    downloadItem?.tabUrl,
    downloadItem?.byExtensionName
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();

  return values.includes("web.whatsapp.com") || values.includes("mmg.whatsapp.net") || values.includes("whatsapp");
}

function sanitizeDownloadFolder(folderName) {
  const cleaned = String(folderName || "WhatsAppThreatScanner-Sandbox")
    .replace(/[\\:*?"<>|]+/g, "-")
    .replace(/^\.+/, "")
    .replace(/\s+/g, "-")
    .slice(0, 80);
  return cleaned || "WhatsAppThreatScanner-Sandbox";
}

function sanitizeDownloadFilename(filename) {
  const rawName = String(filename || "whatsapp-attachment.bin").split(/[\\/]/).pop() || "whatsapp-attachment.bin";
  const cleaned = rawName.replace(/[\\:*?"<>|]+/g, "-").replace(/^\.+/, "").trim();
  return (cleaned || "whatsapp-attachment.bin").slice(0, MAX_DOWNLOAD_FILENAME_LENGTH);
}

function extractFilenameFromUrl(url) {
  try {
    const parsed = new URL(url);
    return decodeURIComponent(parsed.pathname.split("/").pop() || "");
  } catch {
    return "";
  }
}

function localDownloadStaticVerdict(fileName) {
  const extension = getFileExtension(fileName);
  const embeddedRiskExtension = getEmbeddedRiskExtension(fileName);
  const risky = RISKY_FILE_EXTENSIONS.has(extension) || Boolean(embeddedRiskExtension) || MACRO_DOCUMENT_EXTENSIONS.has(extension);
  if (risky) {
    return {
      riskLevel: "DANGEROUS",
      probability: embeddedRiskExtension ? 88 : MACRO_DOCUMENT_EXTENSIONS.has(extension) ? 72 : 78,
      modelVersion: LOCAL_HEURISTIC_DATASET_VERSION,
      reason: embeddedRiskExtension
        ? `Embedded executable/script extension .${embeddedRiskExtension} detected.`
        : MACRO_DOCUMENT_EXTENSIONS.has(extension)
        ? `Macro-enabled Office file .${extension} detected.`
        : `High-risk executable/script extension .${extension} detected.`
    };
  }
  if (ARCHIVE_EXTENSIONS.has(extension) || LEGACY_DOCUMENT_EXTENSIONS.has(extension)) {
    return {
      riskLevel: "SUSPICIOUS",
      probability: ARCHIVE_EXTENSIONS.has(extension) ? 45 : 38,
      modelVersion: LOCAL_HEURISTIC_DATASET_VERSION,
      reason: "Downloaded to quarantine folder. Container/legacy document should be hash-scanned before opening."
    };
  }
  if (LOW_RISK_DOCUMENT_EXTENSIONS.has(extension)) {
    return {
      riskLevel: "UNKNOWN",
      probability: 35,
      modelVersion: LOCAL_HEURISTIC_DATASET_VERSION,
      reason: "Standard document type redirected to quarantine folder; scan hashes/magic bytes before opening."
    };
  }
  return {
    riskLevel: "SUSPICIOUS",
    probability: 55,
    modelVersion: LOCAL_HEURISTIC_DATASET_VERSION,
    reason: "Downloaded to quarantine folder. Hash-scan before opening."
  };
}

async function createDownloadNotification(fileName, verdict, completed = false) {
  if (!chrome.notifications?.create) {
    return;
  }
  const title = completed ? "WhatsApp attachment downloaded to sandbox folder" : "WhatsApp attachment redirected to sandbox folder";
  const message = `${fileName}: ${verdict.riskLevel} ${verdict.probability}%. ${verdict.reason}`;
  await chrome.notifications.create(`wts-download-${Date.now()}`, {
    type: "basic",
    iconUrl: "icon128.png",
    title,
    message,
    priority: verdict.riskLevel === "DANGEROUS" ? 2 : 1
  }).catch(() => null);
}

function buildCiaReport() {
  return {
    confidentiality: "No message text or file bytes are stored permanently.",
    integrity: "MD5, SHA-1, and SHA-256 fingerprints identify file changes.",
    availability: "Cache and background scanning keep WhatsApp Web responsive."
  };
}

function toBase64Url(text) {
  return btoa(unescape(encodeURIComponent(text))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function pollAnalysis(analysisId, apiKey, attempts, delayMs) {
  for (let i = 0; i < attempts; i += 1) {
    const res = await fetchWithTimeout(`https://www.virustotal.com/api/v3/analyses/${analysisId}`, {
      headers: { "x-apikey": apiKey }
    }, API_FETCH_TIMEOUT_MS);

    if (res.ok) {
      const data = await res.json();
      const attributes = data?.data?.attributes;
      if (attributes?.status === "completed") {
        return attributes;
      }
      if (attributes?.stats && Object.keys(attributes.stats).length > 0) {
        return attributes;
      }
    }

    await sleep(delayMs);
  }

  return null;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchWithTimeout(url, options = {}, timeoutMs = API_FETCH_TIMEOUT_MS) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal
    });
  } finally {
    clearTimeout(timeoutId);
  }
}

async function safeReadText(response) {
  try {
    return await response.text();
  } catch {
    return "";
  }
}

function estimateBase64Bytes(base64) {
  const normalized = String(base64 || "").replace(/\s/g, "");
  if (!normalized) {
    return 0;
  }
  const padding = (normalized.match(/=+$/) || [""])[0].length;
  return (normalized.length * 3) / 4 - padding;
}

function base64ToUint8Array(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function uint8ToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

async function notifySettingsChange(nextSettings) {
  await notifyContentTabs({ type: "SETTINGS_UPDATED", settings: nextSettings });
}

async function notifyContentTabs(message) {
  const tabs = await chrome.tabs.query({ url: "https://web.whatsapp.com/*" });
  await Promise.all(
    tabs.map((tab) =>
      chrome.tabs
        .sendMessage(tab.id, message)
        .catch(() => null)
    )
  );
}

async function testVirusTotalKey(apiKey) {
  const trimmed = String(apiKey || "").trim();
  if (!trimmed) {
    return { ok: false, valid: false, reason: "missing-key" };
  }

  const endpoint = `https://www.virustotal.com/api/v3/users/${encodeURIComponent(trimmed)}/api_usage`;
  const res = await fetch(endpoint, {
    method: "GET",
    headers: { "x-apikey": trimmed }
  });

  if (res.ok) {
    return { ok: true, valid: true, reason: "connected" };
  }

  if (res.status === 401 || res.status === 403) {
    return { ok: true, valid: false, reason: "invalid-key", status: res.status };
  }

  if (res.status === 429) {
    return { ok: true, valid: true, reason: "rate-limited", status: res.status };
  }

  const body = await safeReadText(res);
  return { ok: false, valid: false, reason: "request-failed", status: res.status, error: body };
}

async function testUrlscanKey(apiKey) {
  const trimmed = String(apiKey || "").trim();
  if (!trimmed) {
    return { ok: false, valid: false, reason: "missing-key" };
  }

  const res = await fetchWithTimeout("https://urlscan.io/user/quotas/", {
    method: "GET",
    headers: { "API-Key": trimmed }
  }, API_FETCH_TIMEOUT_MS);

  if (res.ok) {
    return { ok: true, valid: true, reason: "connected" };
  }
  if (res.status === 401 || res.status === 403) {
    return { ok: true, valid: false, reason: "invalid-key", status: res.status };
  }
  if (res.status === 429) {
    return { ok: true, valid: true, reason: "rate-limited", status: res.status };
  }

  return {
    ok: false,
    valid: false,
    reason: "request-failed",
    status: res.status,
    error: await safeReadText(res)
  };
}

async function testMetaDefenderKey(apiKey) {
  const trimmed = String(apiKey || "").trim();
  if (!trimmed) {
    return { ok: false, valid: false, reason: "missing-key" };
  }

  const res = await fetchWithTimeout("https://api.metadefender.com/v4/apikey/limits/status", {
    method: "GET",
    headers: { apikey: trimmed }
  }, API_FETCH_TIMEOUT_MS);

  if (res.ok) {
    return { ok: true, valid: true, reason: "connected" };
  }
  if (res.status === 401 || res.status === 403) {
    return { ok: true, valid: false, reason: "invalid-key", status: res.status };
  }
  if (res.status === 429) {
    return { ok: true, valid: true, reason: "rate-limited", status: res.status };
  }

  return {
    ok: false,
    valid: false,
    reason: "request-failed",
    status: res.status,
    error: await safeReadText(res)
  };
}
