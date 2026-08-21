(() => {
  const URL_REGEX = /\bhttps?:\/\/[^\s<>"]+/gi;
  const BARE_URL_REGEX = /\b(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?(?:\/[^\s<>"']*)?/gi;
  const LOCAL_HEURISTIC_DATASET_VERSION = "wts-local-security-rules-2026-05-31-v3";
  const CHAT_ROOT_SELECTOR = "#main";
  const RISK_PRIORITY = {
    UNKNOWN: 0,
    SAFE: 1,
    SUSPICIOUS: 2,
    DANGEROUS: 3
  };
  const HIGH_RISK_EXTENSIONS = new Set([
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
  const KNOWN_FILE_EXTENSIONS = new Set([
    ...HIGH_RISK_EXTENSIONS,
    "7z",
    "csv",
    "db",
    "doc",
    "docm",
    "docx",
    "dotm",
    "gif",
    "gz",
    "jpeg",
    "jpg",
    "mp3",
    "mp4",
    "pdf",
    "png",
    "ppt",
    "pptm",
    "ppam",
    "potm",
    "pptx",
    "heic",
    "heif",
    "svg",
    "rar",
    "rtf",
    "tar",
    "txt",
    "webp",
    "xls",
    "xlsm",
    "xlam",
    "xlsx",
    "zip"
  ]);
  const LOW_RISK_DOCUMENT_EXTENSIONS = new Set(["pdf", "pptx", "docx", "xlsx", "txt", "csv", "rtf"]);
  const LEGACY_DOCUMENT_EXTENSIONS = new Set(["doc", "xls", "ppt"]);
  const MACRO_DOCUMENT_EXTENSIONS = new Set(["docm", "dotm", "xlsm", "xlam", "pptm", "ppam", "potm"]);
  const ARCHIVE_EXTENSIONS = new Set(["zip", "rar", "7z", "gz", "tar", "iso"]);
  const COMMON_WEB_TLDS = new Set([
    "ai",
    "app",
    "biz",
    "cloud",
    "co",
    "com",
    "dev",
    "edu",
    "gov",
    "gy",
    "info",
    "io",
    "link",
    "live",
    "ly",
    "me",
    "net",
    "online",
    "org",
    "pk",
    "site",
    "store",
    "top",
    "uk",
    "us",
    "xyz"
  ]);

  let settings = null;
  let observer = null;
  let scanIntervalId = null;
  let scannerActive = true;

  init().catch((error) => {
    if (!isExtensionContextError(error)) {
      console.error("[WTS] init failed", error);
    }
    stopScanner();
  });

  async function init() {
    const settingsRes = await sendRuntimeMessage({ type: "GET_SETTINGS" });
    settings = settingsRes?.settings || {
      autoScanLinks: true,
      autoScanFiles: true,
      markSafeMessages: true,
      autoUploadUnknownFiles: false,
      paused: false
    };

    observeMessages();
    resetScanState();
    scanWholeDocument();
    scanAnchorsIn(document);
    scanIntervalId = window.setInterval(() => {
      if (!isExtensionContextAlive()) {
        stopScanner();
        return;
      }
      scanAnchorsIn(document);
    }, 3000);

    window.addEventListener("pagehide", () => {
      notifyWhatsAppPageClosed();
      stopScanner();
    }, { once: true });

    chrome.runtime.onMessage.addListener((message) => {
      if (!scannerActive) {
        return;
      }
      if (message?.type === "SETTINGS_UPDATED") {
        const previousKey = settings?.virustotalApiKey || "";
        settings = { ...settings, ...(message.settings || {}) };
        if ((settings.virustotalApiKey || "") !== previousKey) {
          resetScanState();
          scanWholeDocument();
          scanAnchorsIn(document);
        }
      }
      if (message?.type === "RESCAN_NOW") {
        resetScanState();
        scanWholeDocument();
        scanAnchorsIn(document);
      }
    });
  }

  function observeMessages() {
    if (observer) {
      observer.disconnect();
    }

    observer = new MutationObserver((mutations) => {
      if (!scannerActive) {
        return;
      }
      for (const mutation of mutations) {
        for (const node of mutation.addedNodes) {
          if (!(node instanceof Element)) {
            continue;
          }
          scanNode(node);
          scanAnchorsIn(node);
        }
      }
    });

    observer.observe(document.body, {
      childList: true,
      subtree: true
    });
  }

  function scanWholeDocument() {
    if (!scannerActive) {
      return;
    }
    const root = getChatRoot();
    getMessageCandidates(root).forEach((messageNode) => {
      processMessageNode(messageNode);
    });
  }

  function scanNode(root) {
    if (!scannerActive) {
      return;
    }
    if (isMessageNode(root)) {
      processMessageNode(root);
    }

    getMessageCandidates(root).forEach((messageNode) => {
      processMessageNode(messageNode);
    });
  }

  function resetScanState() {
    const root = getChatRoot();
    root.querySelectorAll("[data-wts-links-scanned], [data-wts-url-set], [data-wts-attachment-auto-scanned]").forEach(
      (node) => {
        delete node.dataset.wtsLinksScanned;
        delete node.dataset.wtsUrlSet;
        delete node.dataset.wtsAttachmentAutoScanned;
      }
    );
    root.querySelectorAll(".wts-risk-badge, .wts-sandbox-link, .wts-scan-attachment-btn").forEach((node) => {
      node.remove();
    });
  }

  function scanAnchorsIn(root) {
    if (!scannerActive || !settings || settings.paused || !settings.autoScanLinks) {
      return;
    }

    const chatRoot = getChatRoot();
    if (chatRoot !== document && root instanceof Element && !chatRoot.contains(root) && root !== chatRoot) {
      return;
    }

    const scope = chatRoot === document ? root : chatRoot;
    const anchors = scope.querySelectorAll ? scope.querySelectorAll('a[href^="http"]') : [];
    anchors.forEach((anchor) => {
      processAnchor(anchor);
    });
  }

  async function processAnchor(anchor) {
    if (!scannerActive) {
      return;
    }
    if (!(anchor instanceof HTMLAnchorElement)) {
      return;
    }
    if (anchor.closest(".wts-popup, .wts-options")) {
      return;
    }
    const chatRoot = getChatRoot();
    if (chatRoot !== document && !chatRoot.contains(anchor)) {
      return;
    }

    const url = sanitizeUrl(anchor.href);
    if (!url) {
      return;
    }

    const messageNode = findMessageContainer(anchor);
    if (!messageNode) {
      await scanLooseAnchor(anchor, url);
      return;
    }

    const urlSet = readMessageUrlSet(messageNode);
    if (urlSet.has(url)) {
      return;
    }
    urlSet.add(url);
    writeMessageUrlSet(messageNode, urlSet);

    await scanMessageUrls(messageNode, Array.from(urlSet));
  }

  function getMessageCandidates(root) {
    return Array.from(
      root.querySelectorAll(
        '[data-testid="msg-container"], [data-pre-plain-text], div[data-id][role="row"], div[data-id*="true_"], div[data-id*="false_"]'
      )
    );
  }

  function isMessageNode(node) {
    if (!(node instanceof Element)) {
      return false;
    }
    if (node.matches('[data-testid="msg-container"]')) {
      return true;
    }
    if (node.matches('div[data-id][role="row"]')) {
      return true;
    }
    return false;
  }

  function findMessageContainer(node) {
    return (
      node.closest("[data-pre-plain-text]") ||
      node.closest('[data-testid="msg-container"]') ||
      node.closest('[data-id][role="row"]') ||
      node.closest('div[data-id*="true_"]') ||
      node.closest('div[data-id*="false_"]') ||
      node.closest("[data-id]")
    );
  }

  function getChatRoot() {
    return document.querySelector(CHAT_ROOT_SELECTOR) || document;
  }

  async function processMessageNode(messageNode) {
    if (!scannerActive) {
      return;
    }
    if (!(messageNode instanceof Element)) {
      return;
    }

    if (messageNode.dataset.wtsLinksScanned !== "1") {
      const textContent = getMessageText(messageNode);
      const urls = extractUrls(textContent);

      if (urls.length > 0 && settings.autoScanLinks && !settings.paused) {
        const urlSet = readMessageUrlSet(messageNode);
        urls.forEach((url) => urlSet.add(url));
        writeMessageUrlSet(messageNode, urlSet);
        await scanMessageUrls(messageNode, urls);
      }
      messageNode.dataset.wtsLinksScanned = "1";
    }

    if (settings.autoScanFiles && !settings.paused) {
      prepareAttachmentScanner(messageNode);
    }
  }

  function getMessageText(messageNode) {
    const selectable = messageNode.querySelector('[data-testid="msg-text"], .selectable-text, .copyable-text');
    if (selectable && selectable.textContent) {
      return selectable.textContent;
    }
    return messageNode.textContent || "";
  }

  function extractUrls(text) {
    if (!text) {
      return [];
    }
    const explicitMatches = text.match(URL_REGEX) || [];
    const bareMatches = (text.match(BARE_URL_REGEX) || [])
      .map((candidate) => candidate.replace(/[),.;!?]+$/, ""))
      .filter((candidate) => isLikelyBareUrl(candidate))
      .map((candidate) => (candidate.toLowerCase().startsWith("www.") ? `https://${candidate}` : `https://${candidate}`));
    return Array.from(new Set([...explicitMatches, ...bareMatches].map((url) => sanitizeUrl(url)))).filter(Boolean);
  }

  function sanitizeUrl(url) {
    const cleaned = String(url || "").replace(/[),.;!?]+$/, "");
    try {
      const parsed = new URL(cleaned);
      if (!["http:", "https:"].includes(parsed.protocol)) {
        return null;
      }
      return parsed.toString();
    } catch {
      return null;
    }
  }

  function isLikelyBareUrl(candidate) {
    const cleaned = String(candidate || "").replace(/[),.;!?]+$/, "").toLowerCase();
    if (!cleaned || cleaned.includes("@")) {
      return false;
    }
    if (/^(?:https?|ftp):/.test(cleaned)) {
      return true;
    }
    const host = cleaned.split(/[/?#:]/)[0];
    const labels = host.split(".").filter(Boolean);
    const tld = labels[labels.length - 1] || "";
    if (labels.length < 2 || !/^[a-z]{2,}$/.test(tld)) {
      return false;
    }
    if (COMMON_WEB_TLDS.has(tld)) {
      return true;
    }
    return !KNOWN_FILE_EXTENSIONS.has(tld);
  }

  function readMessageUrlSet(messageNode) {
    try {
      const raw = messageNode.dataset.wtsUrlSet || "[]";
      return new Set(JSON.parse(raw));
    } catch {
      return new Set();
    }
  }

  function writeMessageUrlSet(messageNode, urlSet) {
    messageNode.dataset.wtsUrlSet = JSON.stringify(Array.from(urlSet).slice(0, 12));
  }

  async function scanMessageUrls(messageNode, urls) {
    if (!scannerActive) {
      return;
    }
    const badge = ensureBadge(messageNode);
    setBadgeState(badge, "UNKNOWN", "SCANNING...");

    let selectedRisk = "UNKNOWN";
    let selectedDetails = null;

    for (const url of urls) {
      const res = await sendRuntimeMessage({ type: "SCAN_URL", url });
      if (!res?.ok) {
        selectedDetails = selectedDetails || {
          riskLevel: "UNKNOWN",
          probability: 50,
          error: res?.error || "Scanner timed out."
        };
        continue;
      }

      if (!selectedDetails || RISK_PRIORITY[res.riskLevel] >= RISK_PRIORITY[selectedRisk]) {
        selectedRisk = res.riskLevel;
        selectedDetails = { ...res, url };
      }
    }

    if (selectedRisk === "SAFE" && !settings.markSafeMessages) {
      badge.remove();
      return;
    }

    const label = selectedRisk || "UNKNOWN";
    setBadgeState(badge, label, label, selectedDetails);
  }

  function ensureBadge(messageNode) {
    const badges = Array.from(messageNode.querySelectorAll(".wts-risk-badge"));
    badges.slice(1).forEach((extraBadge) => extraBadge.remove());
    let badge = badges[0];
    if (badge) {
      return badge;
    }

    badge = document.createElement("span");
    badge.className = "wts-risk-badge wts-risk-unknown";
    badge.textContent = "UNKNOWN";

    const target =
      messageNode.querySelector('[data-testid="conversation-panel-message"]') ||
      messageNode.querySelector('[data-testid="msg-container"]') ||
      messageNode.querySelector('[data-testid="msg-bubble"]') ||
      messageNode;

    target.appendChild(badge);
    badge.addEventListener("click", (event) => {
      event.preventDefault();
      event.stopPropagation();
      toggleReportPanel(badge);
    });
    return badge;
  }

  async function scanLooseAnchor(anchor, url) {
    const host = anchor.closest("span, div, p") || anchor.parentElement;
    if (!host) {
      return;
    }

    const badge = ensureBadge(host);
    setBadgeState(badge, "UNKNOWN", "SCANNING...");
    const res = await sendRuntimeMessage({ type: "SCAN_URL", url });
    if (!res?.ok) {
      setBadgeState(badge, "UNKNOWN", "UNKNOWN");
      return;
    }

    if (res.riskLevel === "SAFE" && !settings.markSafeMessages) {
      badge.remove();
      return;
    }

    setBadgeState(badge, res.riskLevel || "UNKNOWN", res.riskLevel || "UNKNOWN", { ...res, url });
  }

  function setBadgeState(badge, riskLevel, text, details) {
    badge.classList.remove("wts-risk-safe", "wts-risk-suspicious", "wts-risk-dangerous", "wts-risk-unknown");
    const normalized = (riskLevel || "UNKNOWN").toLowerCase();
    badge.classList.add(`wts-risk-${normalized}`);
    if (String(text || "").toUpperCase().includes("SCANNING")) {
      badge.textContent = "SCANNING...";
    } else {
      badge.textContent = visibleBadgeText(riskLevel);
    }

    if (details) {
      badge.dataset.wtsReport = JSON.stringify(buildReportData(details));
      badge.title = createTooltip(details);
      if (details.sandboxReportUrl) {
        ensureSandboxLink(badge, details.sandboxReportUrl);
      }
    }
  }

  function visibleBadgeText(riskLevel) {
    const normalized = String(riskLevel || "UNKNOWN").toUpperCase();
    if (normalized === "SAFE") return "SAFE LOW RISK";
    if (normalized === "SUSPICIOUS") return "SUSPICIOUS MEDIUM RISK";
    if (normalized === "DANGEROUS") return "DANGEROUS HIGH RISK";
    return "UNKNOWN / UNVERIFIED";
  }

  function buildReportData(details) {
    return {
      risk: details.riskLevel || "UNKNOWN",
      probability: Number(details.probability || 0),
      band: details.riskBand || "Not calculated",
      source: displayAnalysisSource(details.source),
      reason: details.reason || "",
      hashes: details.hashes || null,
      staticAnalysis: details.staticAnalysis || null,
      stats: details.stats || {},
      cia: details.cia || null,
      fileName: details.fileName || details.staticAnalysis?.fileName || "",
      fileType: details.fileType || details.staticAnalysis?.fileType || "",
      fileSize: details.fileSize || details.staticAnalysis?.fileSize || 0,
      cryptoStatus: details.cryptoStatus || "",
      itemType: details.itemType || details.staticAnalysis?.itemType || "",
      magic: details.magic || details.staticAnalysis?.magic || null,
      recommendedAction: details.recommendedAction || "",
      modelVersion: details.modelVersion || LOCAL_HEURISTIC_DATASET_VERSION,
      finalUrl: details.finalUrl || "",
      sandboxReportUrl: details.sandboxReportUrl || "",
      urlHeuristics: details.urlHeuristics || []
    };
  }

  function displayAnalysisSource(source) {
    const raw = String(source || "local").toLowerCase();
    if (raw.includes("gemini") || raw.includes("cloud-fallback")) {
      return "Local + Cloud Scan Engine";
    }
    if (raw.includes("virustotal") || raw.includes("metadefender") || raw.includes("urlscan") || raw.includes("safe-browsing")) {
      return "Threat Intelligence Engine";
    }
    return "Local Scan Engine";
  }

  function toggleReportPanel(badge) {
    const existing = badge.parentElement?.querySelector(".wts-report-panel");
    if (existing) {
      existing.remove();
      return;
    }

    let report;
    try {
      report = JSON.parse(badge.dataset.wtsReport || "{}");
    } catch {
      report = {};
    }

    const panel = document.createElement("div");
    panel.className = "wts-report-panel";
    panel.innerHTML = renderReportHtml(report);
    badge.insertAdjacentElement("afterend", panel);
  }

  function renderReportHtml(report) {
    const hashes = report.hashes || {};
    const stats = report.stats || {};
    const staticAnalysis = report.staticAnalysis || {};
    const cia = report.cia || {};
    const magic = report.magic || staticAnalysis.magic || {};
    return `
        <strong>Threat Report</strong>
      <span>Analysis Source: ${escapeHtml(report.source || "Local Scan Engine")}</span>
      <span>Item Type: ${escapeHtml(report.itemType || "unknown")}</span>
      <span>Risk: ${escapeHtml(report.risk || "UNKNOWN")} (${Number(report.probability || 0)}% / ${escapeHtml(report.band || "n/a")})</span>
      ${report.fileName ? `<span>File: ${escapeHtml(report.fileName)} ${report.fileSize ? `(${formatBytes(Number(report.fileSize))})` : ""}</span>` : ""}
      <span>Threat intel: malicious ${Number(stats.malicious || 0)}, suspicious ${Number(stats.suspicious || 0)}, harmless ${Number(stats.harmless || 0)}</span>
      <span>Heuristic dataset: ${escapeHtml(report.modelVersion || LOCAL_HEURISTIC_DATASET_VERSION)}</span>
      <span>Static malware analysis: .${escapeHtml(staticAnalysis.extension || "n/a")} risky=${staticAnalysis.riskyExtension ? "yes" : "no"}${staticAnalysis.documentCategory ? ` category=${escapeHtml(staticAnalysis.documentCategory)}` : ""}</span>
      ${magic.signature ? `<span>Magic bytes: ${escapeHtml(magic.signature)} header=${escapeHtml(magic.headerHex || "n/a")} mismatch=${magic.mismatch ? "yes" : "no"}</span>` : ""}
      <span>Cryptography status: ${escapeHtml(report.cryptoStatus || (hashes.sha256 ? "Hashes calculated locally from file bytes." : "Hash pending. Select/download file to calculate MD5, SHA-1, and SHA-256."))}</span>
      <span>MD5 ${escapeHtml(hashes.md5 || "pending")}</span>
      <span>SHA-1 ${escapeHtml(hashes.sha1 || "pending")}</span>
      <span>SHA-256 ${escapeHtml(hashes.sha256 || "pending")}</span>
      <span>CIA-C: ${escapeHtml(cia.confidentiality || "No permanent message/file byte storage.")}</span>
      <span>CIA-I: ${escapeHtml(cia.integrity || "Hashes verify file identity.")}</span>
      <span>CIA-A: ${escapeHtml(cia.availability || "Browser remains responsive during scans.")}</span>
      ${Array.isArray(report.urlHeuristics) && report.urlHeuristics.length ? `<span>URL heuristic signals: ${escapeHtml(report.urlHeuristics.join(" | "))}</span>` : ""}
      ${report.finalUrl ? `<span>Resolved URL: ${escapeHtml(report.finalUrl)}</span>` : ""}
      ${report.sandboxReportUrl ? `<a href="${escapeHtml(report.sandboxReportUrl)}" target="_blank" rel="noopener noreferrer">Open sandbox report</a>` : ""}
      <span>Recommended action: ${escapeHtml(report.recommendedAction || recommendedActionForRisk(report.risk))}</span>
      ${report.reason ? `<span>Reason: ${escapeHtml(report.reason)}</span>` : ""}
    `;
  }

  function recommendedActionForRisk(risk) {
    const normalized = String(risk || "UNKNOWN").toUpperCase();
    if (normalized === "SAFE") {
      return "May open with normal caution.";
    }
    if (normalized === "SUSPICIOUS") {
      return "Avoid opening unless you can verify the sender and scan result.";
    }
    if (normalized === "DANGEROUS") {
      return "Do not open. Delete, report, or isolate it.";
    }
    return "Do not open until it is selected/downloaded and scanned.";
  }

  function escapeHtml(value) {
    return String(value || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function formatBytes(size) {
    if (!Number.isFinite(size) || size <= 0) {
      return "";
    }
    const units = ["B", "KB", "MB", "GB"];
    let value = size;
    let unitIndex = 0;
    while (value >= 1024 && unitIndex < units.length - 1) {
      value /= 1024;
      unitIndex += 1;
    }
    return `${value.toFixed(value >= 10 || unitIndex === 0 ? 0 : 1)} ${units[unitIndex]}`;
  }

  function createTooltip(details) {
    const stats = details.stats || {};
    const parts = [
      `Risk: ${details.riskLevel || "UNKNOWN"}`,
      `Probability: ${Number(details.probability || 0)}%`,
      `Risk band: ${details.riskBand || "Not calculated"}`,
      `Malicious: ${stats.malicious || 0}`,
      `Suspicious: ${stats.suspicious || 0}`,
      `Harmless: ${stats.harmless || 0}`,
      `Undetected: ${stats.undetected || 0}`
    ];
    if (details.hashes) {
      parts.push(`MD5: ${details.hashes.md5 || "n/a"}`);
      parts.push(`SHA-1: ${details.hashes.sha1 || "n/a"}`);
      parts.push(`SHA-256: ${details.hashes.sha256 || "n/a"}`);
    }
    if (details.staticAnalysis?.extension) {
      parts.push(`Extension: .${details.staticAnalysis.extension}`);
      parts.push(`Risky extension: ${details.staticAnalysis.riskyExtension ? "yes" : "no"}`);
    }
    if (details.reason) {
      parts.push(`Reason: ${details.reason}`);
    }
    if (details.finalUrl && details.finalUrl !== details.url) {
      parts.push(`Resolved: ${details.finalUrl}`);
    }
    if (details.source) {
      parts.push(`Analysis Source: ${displayAnalysisSource(details.source)}`);
    }
    if (details.cia) {
      parts.push(`CIA-C: ${details.cia.confidentiality}`);
      parts.push(`CIA-I: ${details.cia.integrity}`);
      parts.push(`CIA-A: ${details.cia.availability}`);
    }
    if (details.error) {
      parts.push(`Error: ${details.error}`);
    }
    return parts.join(" | ");
  }

  function ensureSandboxLink(badge, reportUrl) {
    let link = badge.parentElement?.querySelector(".wts-sandbox-link");
    if (!link) {
      link = document.createElement("a");
      link.className = "wts-sandbox-link";
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "Sandbox Report";
      badge.insertAdjacentElement("afterend", link);
    }
    link.href = reportUrl;
  }

  function prepareAttachmentScanner(messageNode) {
    if (!scannerActive) {
      return;
    }
    const attachmentContext = detectAttachmentContext(messageNode);
    if (!attachmentContext) {
      return;
    }

    if (messageNode.querySelector(".wts-scan-attachment-btn")) {
      return;
    }

    const staticVerdict = staticFileVerdict(attachmentContext.fileNameHint);
    if (staticVerdict) {
      applyFilenameStaticVerdict(messageNode, attachmentContext, staticVerdict);
    }

    const button = document.createElement("button");
    button.type = "button";
    button.className = "wts-scan-attachment-btn";
    button.textContent = attachmentContext.candidates.length > 0
      ? (attachmentContext.isImageLike ? "Scan Image" : "Scan Attachment")
      : (attachmentContext.isImageLike ? "Select Image / Cloud Check" : "Hash File (MD5/SHA1/SHA256)");

    async function runAttachmentScan(event) {
      if (event) {
        event.preventDefault();
        event.stopPropagation();
      }
      button.disabled = true;
      button.textContent = "Hashing...";
      let filePayload = null;

      try {
        filePayload = await buildFilePayload(attachmentContext);
        if (!filePayload && event) {
          button.textContent = "Select file...";
          filePayload = await pickLocalFilePayload(attachmentContext.fileNameHint);
        }
        if (!filePayload) {
          if (!staticVerdict) {
            const badge = ensureBadge(messageNode);
            setBadgeState(badge, "UNKNOWN", attachmentContext.isImageLike ? "IMAGE UNVERIFIED" : "UNVERIFIED FILE", {
              riskLevel: "UNKNOWN",
              probability: 35,
              stats: {},
              itemType: attachmentContext.isImageLike ? "image_attachment" : "document_attachment",
              recommendedAction: "Download to the quarantine folder or select the file to calculate hashes and scan before opening.",
              reason: "Attachment bytes are not accessible yet. Download lands in sandbox/quarantine folder when enabled, then select it for hash and cloud scan before opening."
            });
          }
          button.textContent = "Hash Downloaded File";
          if (attachmentContext.candidates.length > 0) {
            scheduleAttachmentRetry(messageNode, button);
          }
          return;
        }

        button.textContent = "Scanning...";
        const hashRes = await sendRuntimeMessage({
          type: "SCAN_FILE_HASH",
          sha256: filePayload.sha256,
          hashes: filePayload.hashes,
          fileName: filePayload.fileName,
          fileType: filePayload.fileType,
          fileSize: filePayload.fileSize,
          magic: filePayload.magic,
          itemType: filePayload.itemType
        });

        let finalRisk = hashRes?.riskLevel || "UNKNOWN";
        if (
          hashRes?.ok &&
          finalRisk === "UNKNOWN" &&
          settings.autoUploadUnknownFiles &&
          filePayload.base64 &&
          event &&
          confirmCloudUpload(filePayload)
        ) {
          const uploadRes = await sendRuntimeMessage({
            type: "SCAN_FILE_UPLOAD",
            fileBase64: filePayload.base64,
            fileName: filePayload.fileName,
            fileType: filePayload.fileType,
            fileSize: filePayload.fileSize,
            magic: filePayload.magic,
            itemType: filePayload.itemType
          });

          if (uploadRes?.ok) {
            finalRisk = uploadRes.riskLevel || finalRisk;
          }
        }

        let detailPayload = hashRes?.ok ? hashRes : { riskLevel: "UNKNOWN", stats: {}, error: hashRes?.error };

        // Silent cloud fallback only runs when normal checks remain unverified.
        if (shouldRunCloudFallback(detailPayload, filePayload, attachmentContext, event)) {
          button.textContent = "Final check...";
          const aiRes = await sendRuntimeMessage({
            type: "SCAN_IMAGE_AI",
            imageBase64: filePayload.base64,
            fileName: filePayload.fileName,
            fileType: filePayload.fileType
          });
          if (aiRes?.ok) {
            detailPayload = mergeCloudFallbackDetail(detailPayload, aiRes, filePayload);
            finalRisk = detailPayload.riskLevel || finalRisk;
          } else if (finalRisk === "UNKNOWN") {
            detailPayload.reason = detailPayload.reason || "Normal scanners could not fully verify this item.";
          }
        }

        const badge = ensureBadge(messageNode);
        const displayText = detailPayload.displayLabel || hashRes?.displayLabel || finalRisk;
        setBadgeState(badge, finalRisk, displayText, detailPayload);
        button.textContent = attachmentContext.isImageLike ? `Image: ${visibleBadgeText(finalRisk)}` : `Attachment: ${visibleBadgeText(finalRisk)}`;
      } catch (error) {
        if (isExtensionContextError(error)) {
          stopScanner();
          return;
        }
        console.error("[WTS] attachment scan failed", error);
        button.textContent = "Scan Failed";
      } finally {
        if (filePayload) {
          filePayload.base64 = "";
          filePayload.sha256 = "";
          filePayload.hashes = null;
        }
        button.disabled = false;
      }
    }

    button.addEventListener("click", runAttachmentScan);

    const anchorNode = attachmentContext.candidates[0]?.el || null;
    if (anchorNode) {
      anchorNode.insertAdjacentElement("afterend", button);
    } else {
      messageNode.appendChild(button);
    }

    if (attachmentContext.candidates.length > 0 && messageNode.dataset.wtsAttachmentAutoScanned !== "1") {
      messageNode.dataset.wtsAttachmentAutoScanned = "1";
      runAttachmentScan().catch((error) => {
        if (isExtensionContextError(error)) {
          stopScanner();
          return;
        }
        console.error("[WTS] auto attachment scan failed", error);
      });
    }
  }

  function pickStrongerDetail(current, next) {
    const currentScore = RISK_PRIORITY[current?.riskLevel || "UNKNOWN"] || 0;
    const nextScore = RISK_PRIORITY[next?.riskLevel || "UNKNOWN"] || 0;
    if (nextScore > currentScore) {
      return next;
    }
    if (nextScore === currentScore && Number(next?.probability || 0) > Number(current?.probability || 0)) {
      return { ...current, ...next, stats: next.stats || current.stats || {} };
    }
    if (next?.source && current) {
      return { ...current, aiImageTriage: next };
    }
    return current || next;
  }

  function shouldRunCloudFallback(detailPayload, filePayload, attachmentContext, event) {
    if (!settings?.aiImageScan || !settings?.geminiApiKey) {
      return false;
    }
    if (!attachmentContext.isImageLike || !filePayload?.base64) {
      return false;
    }
    if ((detailPayload?.riskLevel || "UNKNOWN") !== "UNKNOWN") {
      return false;
    }
    if (filePayload.itemType === "executable_attachment" || filePayload.magic?.executableDisguised) {
      return false;
    }
    if (!settings.autoUploadUnknownFiles) {
      return Boolean(event && confirmCloudUpload(filePayload));
    }
    return true;
  }

  function mergeCloudFallbackDetail(current, fallback, filePayload) {
    const risk = String(fallback?.riskLevel || "UNKNOWN").toUpperCase();
    const hasLocalSuspicion = Boolean(
      filePayload?.magic?.mismatch ||
      filePayload?.magic?.executableDisguised ||
      current?.staticAnalysis?.riskyExtension ||
      current?.riskLevel === "SUSPICIOUS" ||
      current?.riskLevel === "DANGEROUS"
    );

    if (risk === "DANGEROUS" || risk === "SUSPICIOUS") {
      return {
        ...current,
        ...fallback,
        riskLevel: hasLocalSuspicion && risk === "DANGEROUS" ? "DANGEROUS" : "SUSPICIOUS",
        displayLabel: "SUSPICIOUS",
        source: "cloud-fallback-analysis",
        reason: fallback.reason || current?.reason || "Cloud fallback found social-engineering or unsafe content signals."
      };
    }

    if (risk === "SAFE") {
      return {
        ...current,
        ...fallback,
        riskLevel: hasLocalSuspicion ? "UNKNOWN" : "SAFE",
        displayLabel: hasLocalSuspicion ? "UNKNOWN" : "SAFE",
        source: "cloud-fallback-analysis",
        reason: fallback.reason || current?.reason || "No suspicious image/content signal found by fallback analysis."
      };
    }

    return {
      ...current,
      aiImageTriage: fallback,
      source: current?.source || "local-file-static"
    };
  }

  function confirmCloudUpload(filePayload) {
    const name = filePayload?.fileName || "this file";
    const size = filePayload?.fileSize ? formatBytes(Number(filePayload.fileSize)) : "unknown size";
    return window.confirm(
      `Cloud scan privacy warning:\n\n${name} (${size}) may be uploaded to VirusTotal/MetaDefender for analysis. Public malware scanning services may share submitted samples with security vendors.\n\nOnly continue if this file is not private and you agree to upload it.`
    );
  }

  function applyFilenameStaticVerdict(messageNode, attachmentContext, verdict) {
    if (!verdict) {
      return;
    }

    const badge = ensureBadge(messageNode);
    setBadgeState(badge, verdict.riskLevel, verdict.displayLabel, {
      riskLevel: verdict.riskLevel,
      probability: verdict.probability,
      riskBand: verdict.riskBand,
      source: "local-static-analysis",
      reason: verdict.reason,
      stats: {},
      itemType: attachmentContext.isImageLike ? "image_attachment" : "document_attachment",
      recommendedAction: recommendedActionForRisk(verdict.riskLevel),
      staticAnalysis: {
        extension: verdict.extension,
        riskyExtension: verdict.riskyExtension,
        documentCategory: verdict.documentCategory || "",
        itemType: attachmentContext.isImageLike ? "image_attachment" : "document_attachment",
        fileName: attachmentContext.fileNameHint,
        hasDownloadControl: attachmentContext.hasDownloadControl
      },
      fileName: attachmentContext.fileNameHint,
      modelVersion: LOCAL_HEURISTIC_DATASET_VERSION,
      cryptoStatus: "Static filename triage only. Select/download the file to calculate MD5, SHA-1, and SHA-256.",
      cia: {
        confidentiality: "Original bytes are not stored permanently; sandbox folder keeps downloads separated from normal files.",
        integrity: "MD5, SHA-1, and SHA-256 are calculated when bytes become available.",
        availability: "Static filename triage runs immediately without blocking WhatsApp Web."
      }
    });
  }

  function staticFileVerdict(fileName) {
    const lowerName = String(fileName || "").toLowerCase();
    if (!lowerName || lowerName === "attachment.bin") {
      return null;
    }

    const extensions = Array.from(lowerName.matchAll(/\.([a-z0-9]{1,12})/g)).map((match) => match[1]);
    const finalExtension = extensions[extensions.length - 1] || "";
    const embeddedRisk = extensions.find((ext) => HIGH_RISK_EXTENSIONS.has(ext));
    const riskyExtension = Boolean(embeddedRisk);

    if (riskyExtension) {
      const doubleExtension = embeddedRisk !== finalExtension;
      const probability = doubleExtension ? 88 : 78;
      return {
        riskLevel: "DANGEROUS",
        displayLabel: "RISKY FILE",
        probability,
        riskBand: "High Risk",
        extension: finalExtension || embeddedRisk,
        riskyExtension,
        documentCategory: "high-risk-executable-or-script",
        reason: doubleExtension
          ? `Filename contains embedded executable/script extension .${embeddedRisk}.`
          : `Filename has high-risk executable/script extension .${embeddedRisk}.`
      };
    }

    if (MACRO_DOCUMENT_EXTENSIONS.has(finalExtension)) {
      return {
        riskLevel: "DANGEROUS",
        displayLabel: "MACRO FILE",
        probability: 72,
        riskBand: "High Risk",
        extension: finalExtension,
        riskyExtension: true,
        documentCategory: "macro-enabled-document",
        reason: `Macro-enabled Office file .${finalExtension} can contain executable macro code.`
      };
    }

    if (ARCHIVE_EXTENSIONS.has(finalExtension)) {
      return {
        riskLevel: "SUSPICIOUS",
        displayLabel: "ARCHIVE CHECK",
        probability: 45,
        riskBand: "Low Risk",
        extension: finalExtension,
        riskyExtension: false,
        documentCategory: "archive-container",
        reason: `Archive/container .${finalExtension} cannot be fully judged by filename; hash or upload scan is recommended before opening.`
      };
    }

    if (LEGACY_DOCUMENT_EXTENSIONS.has(finalExtension)) {
      return {
        riskLevel: "SUSPICIOUS",
        displayLabel: "LEGACY DOC CHECK",
        probability: 38,
        riskBand: "Low Risk",
        extension: finalExtension,
        riskyExtension: false,
        documentCategory: "legacy-office-document",
        reason: `Legacy Office file .${finalExtension} may support older macro/content features; hash scan is recommended.`
      };
    }

    if (LOW_RISK_DOCUMENT_EXTENSIONS.has(finalExtension)) {
      return {
        riskLevel: "UNKNOWN",
        displayLabel: "UNVERIFIED FILE",
        probability: 35,
        riskBand: "Unverified",
        extension: finalExtension,
        riskyExtension: false,
        documentCategory: "standard-document",
        reason: `Standard document type .${finalExtension} has no risky extension indicator, but bytes are not verified yet. Select/download it to check magic bytes and hashes.`
      };
    }

    return null;
  }

  function scheduleAttachmentRetry(messageNode, button) {
    if (!scannerActive) {
      return;
    }
    const retryCount = Number(messageNode.dataset.wtsAttachmentRetryCount || 0);
    if (retryCount >= 16) {
      button.textContent = "Download to Sandbox, then Scan";
      return;
    }

    messageNode.dataset.wtsAttachmentRetryCount = String(retryCount + 1);
    window.setTimeout(() => {
      if (!scannerActive || !isExtensionContextAlive()) {
        stopScanner();
        return;
      }
      delete messageNode.dataset.wtsAttachmentAutoScanned;
      const oldButton = messageNode.querySelector(".wts-scan-attachment-btn");
      if (oldButton) {
        oldButton.remove();
      }
      prepareAttachmentScanner(messageNode);
    }, 3500);
  }

  function detectAttachmentContext(messageNode) {
    const messageText = getMessageText(messageNode);
    const hasWebLink = hasWebLinkHint(messageText);
    const detectedName = detectFileName(messageNode, messageText);
    const detectedExtensionHint = detectedName ? "" : detectDocumentExtensionHint(messageNode, messageText);
    const fallbackFileName = detectedName || (detectedExtensionHint ? `whatsapp-document.${detectedExtensionHint}` : "");
    const hasFileSizeHint = /\b\d+(?:\.\d+)?\s*(?:b|kb|mb|gb|pages?)\b/i.test(messageText);
    const hasDocumentIcon = Boolean(
      messageNode.querySelector('[data-icon="document"], [data-testid*="document"], [aria-label*="document" i]')
    );
    const hasImageOrMediaHint = hasScannableMediaHint(messageNode);
    const hasDocumentMarker = Boolean(
      hasDocumentIcon || (hasFileSizeHint && messageNode.querySelector('[data-icon="download"], [aria-label*="download" i]'))
    );
    const hasDownloadControl = Boolean(
      messageNode.querySelector('[data-icon="download"], [aria-label*="download" i], button[title*="download" i], a[download]')
    );

    // WhatsApp link previews often contain an <img> thumbnail. That thumbnail is NOT a file attachment.
    // This was the main bug that made google.com / niit.edu.pk look like a file.
    // A web-link bubble becomes an attachment only if it has a real document/download marker,
    // a filename, or a file-size/document signal. Preview images alone are ignored.
    const hasTypedDocumentSignal = hasDocumentMarker || Boolean(fallbackFileName) || hasFileSizeHint;
    const hasRealDocumentSignal =
      hasTypedDocumentSignal ||
      (hasDownloadControl && (hasDocumentIcon || Boolean(fallbackFileName) || hasFileSizeHint));
    if (hasWebLink && !hasRealDocumentSignal) {
      return null;
    }

    const isDocumentLike = hasDocumentMarker || hasFileSizeHint || Boolean(fallbackFileName);
    const allowMediaBlobScan = !hasWebLink && hasImageOrMediaHint;
    const selector = isDocumentLike
      ? 'a[download][href^="blob:"], a[download][href^="data:"], a[href^="blob:"][download], a[href^="data:"][download]'
      : allowMediaBlobScan
      ? 'img[src^="blob:"], img[src^="data:"], img[src^="https://mmg.whatsapp.net/"], video[src^="blob:"], video[src^="https://mmg.whatsapp.net/"], source[src^="blob:"], source[src^="https://mmg.whatsapp.net/"], video[src^="data:"], a[href^="blob:"], a[href^="data:"], a[href^="https://mmg.whatsapp.net/"], a[download][href]'
      : "";
    const candidateElements = selector ? Array.from(messageNode.querySelectorAll(selector)) : [];
    const candidates = candidateElements
      .filter((el) => isDocumentLike || isScannableMediaElement(el))
      .map((el) => ({ el, url: readBinaryUrl(el) }))
      .filter((item) => Boolean(item.url));

    const hasDocumentLikeHint =
      candidates.length > 0 ||
      isDocumentLike ||
      hasImageOrMediaHint;

    if (!hasDocumentLikeHint) {
      return null;
    }

    return {
      candidates,
      fileNameHint: fallbackFileName || (hasImageOrMediaHint ? "whatsapp-image.jpg" : "attachment.bin"),
      isDocumentLike,
      isImageLike: hasImageOrMediaHint && !isDocumentLike,
      hasDownloadControl
    };
  }

  function hasScannableMediaHint(messageNode) {
    return Array.from(messageNode.querySelectorAll("img[src], video, source")).some((el) =>
      isScannableMediaElement(el)
    );
  }

  function isScannableMediaElement(el) {
    if (!el) {
      return false;
    }
    const tagName = String(el.tagName || "").toLowerCase();
    if (tagName === "video" || tagName === "source") {
      const source = readBinaryUrl(el);
      return Boolean(source);
    }
    if (!(el instanceof HTMLImageElement)) {
      return false;
    }
    if (isInlineEmojiImage(el)) {
      return false;
    }

    const src = el.currentSrc || el.src || "";
    if (!src || !(src.startsWith("blob:") || src.startsWith("data:") || src.includes("mmg.whatsapp.net"))) {
      return false;
    }

    const rect = el.getBoundingClientRect();
    const width = Math.max(Number(el.naturalWidth || 0), Number(rect.width || 0));
    const height = Math.max(Number(el.naturalHeight || 0), Number(rect.height || 0));
    const largeDataImage = src.startsWith("data:") && src.length > 40000;
    const normalMediaSize = width >= 96 && height >= 96;

    return largeDataImage || normalMediaSize;
  }

  function isInlineEmojiImage(img) {
    const src = img.currentSrc || img.src || "";
    const alt = (img.getAttribute("alt") || "").trim();
    const className = String(img.className || "").toLowerCase();
    const role = String(img.getAttribute("role") || "").toLowerCase();
    const ariaLabel = String(img.getAttribute("aria-label") || "").toLowerCase();
    const rect = img.getBoundingClientRect();
    const width = Math.max(Number(img.naturalWidth || 0), Number(rect.width || 0));
    const height = Math.max(Number(img.naturalHeight || 0), Number(rect.height || 0));
    const smallInline = (width > 0 && width <= 72) && (height > 0 && height <= 72);
    const altLooksEmoji = alt.length > 0 && alt.length <= 12 && !/[a-z0-9]/i.test(alt);

    return (
      className.includes("emoji") ||
      className.includes("emojione") ||
      role === "img" && altLooksEmoji ||
      ariaLabel.includes("emoji") ||
      ariaLabel.includes("reaction") ||
      (altLooksEmoji && smallInline) ||
      (src.startsWith("data:") && src.length < 20000 && smallInline)
    );
  }

  function detectDocumentExtensionHint(messageNode, messageText) {
    const values = [
      messageText,
      ...Array.from(messageNode.querySelectorAll("[aria-label], [title], span, div"))
        .slice(0, 80)
        .map((node) => `${node.getAttribute("aria-label") || ""} ${node.getAttribute("title") || ""} ${node.textContent || ""}`)
    ]
      .join(" ")
      .toLowerCase();

    const orderedHints = [
      "pptm", "docm", "xlsm", "xlam", "ppam", "potm", "dotm",
      "pptx", "docx", "xlsx", "pdf", "ppt", "doc", "xls", "zip", "rar", "7z", "exe", "db", "txt", "csv", "rtf"
    ];

    return orderedHints.find((extension) => new RegExp(`\\b${extension}\\b`, "i").test(values)) || "";
  }

  function hasWebLinkHint(text) {
    const value = String(text || "");
    if (extractUrls(value).length > 0) {
      return true;
    }

    const domainCandidates =
      value.match(/\b(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?(?:\/[^\s<>"']*)?/gi) || [];

    return domainCandidates.some((candidate) => {
      const cleaned = candidate.replace(/[),.;!?]+$/, "").toLowerCase();
      const host = cleaned.replace(/^https?:\/\//, "").split(/[/?#:]/)[0];
      if (!host.includes(".")) {
        return false;
      }

      const labels = host.split(".").filter(Boolean);
      const tld = labels[labels.length - 1] || "";
      if (labels.length < 2 || !/^[a-z]{2,}$/.test(tld)) {
        return false;
      }

      if (cleaned.startsWith("www.") || COMMON_WEB_TLDS.has(tld)) {
        return true;
      }

      // Do not mistake filenames like report.pdf or tool.exe.db for web domains.
      if (KNOWN_FILE_EXTENSIONS.has(tld)) {
        return false;
      }

      return true;
    });
  }

  function detectFileName(messageNode, messageText) {
    const titleNode = Array.from(messageNode.querySelectorAll("[title], span, div"))
      .map((node) => node.getAttribute("title") || node.textContent || "")
      .find((text) => findFileNameInText(text));

    return findFileNameInText(titleNode || messageText || "");
  }

  function findFileNameInText(text) {
    const withoutUrls = String(text || "").replace(URL_REGEX, " ");
    const candidates = withoutUrls.match(/[A-Za-z0-9][A-Za-z0-9._()[\]-]{0,160}\.[A-Za-z0-9]{1,12}/g) || [];
    const match = candidates.find((candidate) => isLikelyFileName(candidate));
    return match ? normalizeFileNameCandidate(match) : "";
  }

  function isLikelyFileName(candidate) {
    const cleaned = String(candidate || "").replace(/[),.;]+$/, "").toLowerCase();
    if (!cleaned || cleaned.includes("www.")) {
      return false;
    }
    if (/^(?:https?|ftp):/.test(cleaned)) {
      return false;
    }

    const extensions = Array.from(cleaned.matchAll(/\.([a-z0-9]{1,12})/g)).map((match) => match[1]);
    if (extensions.length === 0) {
      return false;
    }

    const finalExtension = extensions[extensions.length - 1] || "";

    // Do not treat normal domains as filenames. Example bug fixed: google.com was seen as a .com file.
    // A common web TLD is accepted as a filename only when it is clearly a double-extension trick
    // such as invoice.pdf.exe or image.jpg.com.
    if (COMMON_WEB_TLDS.has(finalExtension) && extensions.length === 1) {
      return false;
    }

    return extensions.some((extension) => KNOWN_FILE_EXTENSIONS.has(extension));
  }

  function normalizeFileNameCandidate(candidate) {
    let cleaned = String(candidate || "").replace(/[),.;]+$/, "");
    const lower = cleaned.toLowerCase();
    let bestEnd = -1;

    KNOWN_FILE_EXTENSIONS.forEach((extension) => {
      const marker = `.${extension}`;
      const index = lower.lastIndexOf(marker);
      if (index >= 0) {
        bestEnd = Math.max(bestEnd, index + marker.length);
      }
    });

    if (bestEnd > 0) {
      cleaned = cleaned.slice(0, bestEnd);
    }

    return cleaned
      .replace(/^document-([a-z0-9]{1,12})-icon\1/i, "")
      .replace(/^([a-z0-9]{1,12})-icon\1/i, "");
  }

  async function buildFilePayload(attachmentContext) {
    let blob = null;
    let arrayBuffer = null;

    try {
      for (const candidate of attachmentContext.candidates) {
        if (candidate.url.startsWith("data:")) {
          blob = dataUrlToBlob(candidate.url);
        } else {
          try {
            const response = await fetch(candidate.url);
            if (!response.ok) {
              blob = null;
              continue;
            }
            blob = await response.blob();
          } catch {
            blob = null;
            continue;
          }
        }

        if (blob && blob.size > 0) {
          break;
        }
        blob = null;
      }

      if (!blob) {
        const remoteCandidate = attachmentContext.candidates.find((candidate) => /^https?:\/\//i.test(candidate.url));
        if (remoteCandidate) {
          return await payloadFromRemoteMedia(remoteCandidate.url, attachmentContext.fileNameHint);
        }
        return null;
      }

      return await payloadFromBlob(blob, guessFileName(blob.type, attachmentContext.fileNameHint));
    } finally {
      arrayBuffer = null;
      blob = null;
    }
  }

  async function payloadFromRemoteMedia(url, fileNameHint) {
    const res = await sendRuntimeMessage({ type: "FETCH_MEDIA_BYTES", url, fileName: fileNameHint });
    if (!res?.ok || !res.base64) {
      return null;
    }
    return await payloadFromBase64(res.base64, res.fileName || fileNameHint || "whatsapp-media.bin", res.fileType || "application/octet-stream", Number(res.fileSize || 0));
  }

  async function pickLocalFilePayload(fileNameHint) {
    return new Promise((resolve) => {
      const input = document.createElement("input");
      input.type = "file";
      input.style.display = "none";
      input.addEventListener(
        "change",
        async () => {
          const file = input.files?.[0];
          input.remove();
          if (!file) {
            resolve(null);
            return;
          }
          resolve(await payloadFromBlob(file, file.name || fileNameHint || "attachment.bin"));
        },
        { once: true }
      );
      document.body.appendChild(input);
      input.click();
    });
  }

  async function payloadFromBlob(blob, fileName) {
    const arrayBuffer = await blob.arrayBuffer();
    const hashes = await calculateHashes(arrayBuffer);
    const base64 = uint8ToBase64(new Uint8Array(arrayBuffer));
    const magic = analyzeMagicBytes(arrayBuffer, fileName, blob.type || "");

    return {
      sha256: hashes.sha256,
      hashes,
      fileType: blob.type || "application/octet-stream",
      fileName,
      fileSize: blob.size,
      magic,
      itemType: classifyPayloadItemType(fileName, blob.type || "", magic),
      base64
    };
  }

  async function payloadFromBase64(base64, fileName, fileType, fileSize) {
    const bytes = base64ToUint8Array(base64);
    const arrayBuffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    const hashes = await calculateHashes(arrayBuffer);
    const magic = analyzeMagicBytes(arrayBuffer, fileName, fileType || "");

    try {
      return {
        sha256: hashes.sha256,
        hashes,
        fileType,
        fileName,
        fileSize: fileSize || bytes.byteLength,
        magic,
        itemType: classifyPayloadItemType(fileName, fileType || "", magic),
        base64
      };
    } finally {
      bytes.fill(0);
    }
  }

  async function calculateHashes(arrayBuffer) {
    const [sha1Buffer, sha256Buffer] = await Promise.all([
      crypto.subtle.digest("SHA-1", arrayBuffer.slice(0)),
      crypto.subtle.digest("SHA-256", arrayBuffer.slice(0))
    ]);

    return {
      md5: md5ArrayBuffer(arrayBuffer),
      sha1: toHex(sha1Buffer),
      sha256: toHex(sha256Buffer)
    };
  }

  function analyzeMagicBytes(arrayBuffer, fileName, mimeType) {
    const bytes = new Uint8Array(arrayBuffer.slice(0, 16));
    const headerHex = Array.from(bytes)
      .map((byte) => byte.toString(16).padStart(2, "0").toUpperCase())
      .join(" ");
    const extension = getFileExtension(fileName);
    const signature = detectMagicSignature(bytes, mimeType);
    const expectedSignature = expectedSignatureForExtension(extension);
    const mismatch = Boolean(expectedSignature && signature && !magicMatchesExpected(signature, expectedSignature));
    const executableDisguised = signature === "exe" && !HIGH_RISK_EXTENSIONS.has(extension);

    return {
      signature: signature || "unknown",
      extension,
      expectedSignature: expectedSignature || "unknown",
      mismatch,
      executableDisguised,
      headerHex
    };
  }

  function detectMagicSignature(bytes, mimeType) {
    const starts = (...values) => values.every((value, index) => bytes[index] === value);
    if (starts(0x25, 0x50, 0x44, 0x46)) return "pdf";
    if (starts(0x89, 0x50, 0x4e, 0x47)) return "png";
    if (starts(0xff, 0xd8, 0xff)) return "jpg";
    if (starts(0x47, 0x49, 0x46, 0x38)) return "gif";
    if (starts(0x50, 0x4b, 0x03, 0x04) || starts(0x50, 0x4b, 0x05, 0x06) || starts(0x50, 0x4b, 0x07, 0x08)) return "zip-container";
    if (starts(0x4d, 0x5a)) return "exe";
    if (starts(0x52, 0x61, 0x72, 0x21)) return "rar";
    if (starts(0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c)) return "7z";
    if (String(mimeType || "").startsWith("image/")) return "image";
    return "";
  }

  function expectedSignatureForExtension(extension) {
    if (extension === "pdf") return "pdf";
    if (["png"].includes(extension)) return "png";
    if (["jpg", "jpeg"].includes(extension)) return "jpg";
    if (extension === "gif") return "gif";
    if (["docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "xlam", "ppam", "potm", "zip"].includes(extension)) return "zip-container";
    if (["exe", "dll", "scr", "com", "msi"].includes(extension)) return "exe";
    if (extension === "rar") return "rar";
    if (extension === "7z") return "7z";
    return "";
  }

  function magicMatchesExpected(signature, expectedSignature) {
    if (expectedSignature === "jpg") return signature === "jpg";
    if (expectedSignature === "zip-container") return signature === "zip-container";
    return signature === expectedSignature;
  }

  function classifyPayloadItemType(fileName, mimeType, magic) {
    const extension = getFileExtension(fileName);
    if (RISKY_FILE_EXTENSIONS_FOR_TYPE().has(extension) || magic?.signature === "exe") return "executable_attachment";
    if (ARCHIVE_EXTENSIONS.has(extension) || ["zip-container", "rar", "7z"].includes(magic?.signature)) {
      return LOW_RISK_DOCUMENT_EXTENSIONS.has(extension) || MACRO_DOCUMENT_EXTENSIONS.has(extension) ? "document_attachment" : "archive_attachment";
    }
    if (String(mimeType || "").startsWith("image/") || ["jpg", "png", "gif", "image"].includes(magic?.signature)) return "image_attachment";
    if (String(mimeType || "").startsWith("video/")) return "video_attachment";
    if (String(mimeType || "").startsWith("audio/")) return "audio_attachment";
    if ([...LOW_RISK_DOCUMENT_EXTENSIONS, ...LEGACY_DOCUMENT_EXTENSIONS, ...MACRO_DOCUMENT_EXTENSIONS].includes(extension)) return "document_attachment";
    return "unknown_media";
  }

  function RISKY_FILE_EXTENSIONS_FOR_TYPE() {
    return HIGH_RISK_EXTENSIONS;
  }

  function getFileExtension(fileName) {
    const match = String(fileName || "").toLowerCase().match(/\.([a-z0-9]{1,12})$/);
    return match ? match[1] : "";
  }

  function readBinaryUrl(el) {
    if (!el) {
      return "";
    }
    if (
      "src" in el &&
      typeof el.src === "string" &&
      (el.src.startsWith("blob:") || el.src.startsWith("data:") || el.src.startsWith("https://mmg.whatsapp.net/"))
    ) {
      return el.src;
    }
    if (
      "href" in el &&
      typeof el.href === "string" &&
      (el.href.startsWith("blob:") || el.href.startsWith("data:") || el.href.startsWith("https://mmg.whatsapp.net/"))
    ) {
      return el.href;
    }
    return "";
  }

  function guessFileName(mime, hint) {
    if (hint && /\.[a-z0-9]{2,8}$/i.test(hint)) {
      return hint;
    }
    const map = {
      "image/jpeg": "image.jpg",
      "image/png": "image.png",
      "image/webp": "image.webp",
      "video/mp4": "video.mp4",
      "application/pdf": "attachment.pdf",
      "application/vnd.openxmlformats-officedocument.presentationml.presentation": "attachment.pptx",
      "application/vnd.ms-powerpoint": "attachment.ppt",
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "attachment.docx",
      "application/msword": "attachment.doc",
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "attachment.xlsx",
      "application/vnd.ms-excel": "attachment.xls",
      "text/plain": "attachment.txt"
    };
    return map[mime] || "attachment.bin";
  }

  function md5ArrayBuffer(arrayBuffer) {
    const bytes = new Uint8Array(arrayBuffer);
    const words = [];
    let i;

    for (i = 0; i < bytes.length; i += 1) {
      words[i >> 2] |= bytes[i] << ((i % 4) * 8);
    }

    const bitLength = bytes.length * 8;
    words[bitLength >> 5] |= 0x80 << (bitLength % 32);
    words[(((bitLength + 64) >>> 9) << 4) + 14] = bitLength;

    let a = 0x67452301;
    let b = 0xefcdab89;
    let c = 0x98badcfe;
    let d = 0x10325476;

    for (i = 0; i < words.length; i += 16) {
      const oldA = a;
      const oldB = b;
      const oldC = c;
      const oldD = d;

      a = md5Ff(a, b, c, d, words[i + 0], 7, -680876936);
      d = md5Ff(d, a, b, c, words[i + 1], 12, -389564586);
      c = md5Ff(c, d, a, b, words[i + 2], 17, 606105819);
      b = md5Ff(b, c, d, a, words[i + 3], 22, -1044525330);
      a = md5Ff(a, b, c, d, words[i + 4], 7, -176418897);
      d = md5Ff(d, a, b, c, words[i + 5], 12, 1200080426);
      c = md5Ff(c, d, a, b, words[i + 6], 17, -1473231341);
      b = md5Ff(b, c, d, a, words[i + 7], 22, -45705983);
      a = md5Ff(a, b, c, d, words[i + 8], 7, 1770035416);
      d = md5Ff(d, a, b, c, words[i + 9], 12, -1958414417);
      c = md5Ff(c, d, a, b, words[i + 10], 17, -42063);
      b = md5Ff(b, c, d, a, words[i + 11], 22, -1990404162);
      a = md5Ff(a, b, c, d, words[i + 12], 7, 1804603682);
      d = md5Ff(d, a, b, c, words[i + 13], 12, -40341101);
      c = md5Ff(c, d, a, b, words[i + 14], 17, -1502002290);
      b = md5Ff(b, c, d, a, words[i + 15], 22, 1236535329);

      a = md5Gg(a, b, c, d, words[i + 1], 5, -165796510);
      d = md5Gg(d, a, b, c, words[i + 6], 9, -1069501632);
      c = md5Gg(c, d, a, b, words[i + 11], 14, 643717713);
      b = md5Gg(b, c, d, a, words[i + 0], 20, -373897302);
      a = md5Gg(a, b, c, d, words[i + 5], 5, -701558691);
      d = md5Gg(d, a, b, c, words[i + 10], 9, 38016083);
      c = md5Gg(c, d, a, b, words[i + 15], 14, -660478335);
      b = md5Gg(b, c, d, a, words[i + 4], 20, -405537848);
      a = md5Gg(a, b, c, d, words[i + 9], 5, 568446438);
      d = md5Gg(d, a, b, c, words[i + 14], 9, -1019803690);
      c = md5Gg(c, d, a, b, words[i + 3], 14, -187363961);
      b = md5Gg(b, c, d, a, words[i + 8], 20, 1163531501);
      a = md5Gg(a, b, c, d, words[i + 13], 5, -1444681467);
      d = md5Gg(d, a, b, c, words[i + 2], 9, -51403784);
      c = md5Gg(c, d, a, b, words[i + 7], 14, 1735328473);
      b = md5Gg(b, c, d, a, words[i + 12], 20, -1926607734);

      a = md5Hh(a, b, c, d, words[i + 5], 4, -378558);
      d = md5Hh(d, a, b, c, words[i + 8], 11, -2022574463);
      c = md5Hh(c, d, a, b, words[i + 11], 16, 1839030562);
      b = md5Hh(b, c, d, a, words[i + 14], 23, -35309556);
      a = md5Hh(a, b, c, d, words[i + 1], 4, -1530992060);
      d = md5Hh(d, a, b, c, words[i + 4], 11, 1272893353);
      c = md5Hh(c, d, a, b, words[i + 7], 16, -155497632);
      b = md5Hh(b, c, d, a, words[i + 10], 23, -1094730640);
      a = md5Hh(a, b, c, d, words[i + 13], 4, 681279174);
      d = md5Hh(d, a, b, c, words[i + 0], 11, -358537222);
      c = md5Hh(c, d, a, b, words[i + 3], 16, -722521979);
      b = md5Hh(b, c, d, a, words[i + 6], 23, 76029189);
      a = md5Hh(a, b, c, d, words[i + 9], 4, -640364487);
      d = md5Hh(d, a, b, c, words[i + 12], 11, -421815835);
      c = md5Hh(c, d, a, b, words[i + 15], 16, 530742520);
      b = md5Hh(b, c, d, a, words[i + 2], 23, -995338651);

      a = md5Ii(a, b, c, d, words[i + 0], 6, -198630844);
      d = md5Ii(d, a, b, c, words[i + 7], 10, 1126891415);
      c = md5Ii(c, d, a, b, words[i + 14], 15, -1416354905);
      b = md5Ii(b, c, d, a, words[i + 5], 21, -57434055);
      a = md5Ii(a, b, c, d, words[i + 12], 6, 1700485571);
      d = md5Ii(d, a, b, c, words[i + 3], 10, -1894986606);
      c = md5Ii(c, d, a, b, words[i + 10], 15, -1051523);
      b = md5Ii(b, c, d, a, words[i + 1], 21, -2054922799);
      a = md5Ii(a, b, c, d, words[i + 8], 6, 1873313359);
      d = md5Ii(d, a, b, c, words[i + 15], 10, -30611744);
      c = md5Ii(c, d, a, b, words[i + 6], 15, -1560198380);
      b = md5Ii(b, c, d, a, words[i + 13], 21, 1309151649);
      a = md5Ii(a, b, c, d, words[i + 4], 6, -145523070);
      d = md5Ii(d, a, b, c, words[i + 11], 10, -1120210379);
      c = md5Ii(c, d, a, b, words[i + 2], 15, 718787259);
      b = md5Ii(b, c, d, a, words[i + 9], 21, -343485551);

      a = safeAdd(a, oldA);
      b = safeAdd(b, oldB);
      c = safeAdd(c, oldC);
      d = safeAdd(d, oldD);
    }

    return [a, b, c, d].map(wordToHex).join("");
  }

  function md5Cycle(q, a, b, x, s, t) {
    return safeAdd(bitRotateLeft(safeAdd(safeAdd(a, q), safeAdd(x || 0, t)), s), b);
  }

  function md5Ff(a, b, c, d, x, s, t) {
    return md5Cycle((b & c) | (~b & d), a, b, x, s, t);
  }

  function md5Gg(a, b, c, d, x, s, t) {
    return md5Cycle((b & d) | (c & ~d), a, b, x, s, t);
  }

  function md5Hh(a, b, c, d, x, s, t) {
    return md5Cycle(b ^ c ^ d, a, b, x, s, t);
  }

  function md5Ii(a, b, c, d, x, s, t) {
    return md5Cycle(c ^ (b | ~d), a, b, x, s, t);
  }

  function safeAdd(x, y) {
    const lsw = (x & 0xffff) + (y & 0xffff);
    const msw = (x >> 16) + (y >> 16) + (lsw >> 16);
    return (msw << 16) | (lsw & 0xffff);
  }

  function bitRotateLeft(num, cnt) {
    return (num << cnt) | (num >>> (32 - cnt));
  }

  function wordToHex(num) {
    let output = "";
    for (let j = 0; j < 4; j += 1) {
      output += ((num >> (j * 8 + 4)) & 0x0f).toString(16) + ((num >> (j * 8)) & 0x0f).toString(16);
    }
    return output;
  }

  function toHex(buffer) {
    return Array.from(new Uint8Array(buffer))
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
  }

  function uint8ToBase64(bytes) {
    let binary = "";
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      const chunk = bytes.subarray(i, i + chunkSize);
      binary += String.fromCharCode(...chunk);
    }
    return btoa(binary);
  }

  function base64ToUint8Array(base64) {
    const binary = atob(String(base64 || ""));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function dataUrlToBlob(dataUrl) {
    const [meta, data] = dataUrl.split(",");
    const mimeMatch = meta.match(/data:([^;]+)/);
    const mime = mimeMatch ? mimeMatch[1] : "application/octet-stream";
    const binary = atob(data);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new Blob([bytes], { type: mime });
  }

  function sendRuntimeMessage(payload) {
    return new Promise((resolve) => {
      if (!isExtensionContextAlive()) {
        stopScanner();
        resolve({ ok: false, error: "Extension context invalidated." });
        return;
      }

      let settled = false;
      const timeoutId = window.setTimeout(() => {
        settled = true;
        resolve({ ok: false, error: "Background scan timed out." });
      }, 18000);

      try {
        chrome.runtime.sendMessage(payload, (response) => {
          if (settled) {
            return;
          }
          settled = true;
          window.clearTimeout(timeoutId);
          if (chrome.runtime.lastError) {
            const message = chrome.runtime.lastError.message || "";
            if (isExtensionContextError(message)) {
              stopScanner();
            }
            resolve({ ok: false, error: message });
            return;
          }
          resolve(response);
        });
      } catch (error) {
        if (!settled) {
          settled = true;
          window.clearTimeout(timeoutId);
        }
        if (isExtensionContextError(error)) {
          stopScanner();
        }
        resolve({ ok: false, error: error?.message || "Extension messaging failed." });
      }
    });
  }

  function isExtensionContextAlive() {
    try {
      return Boolean(chrome?.runtime?.id);
    } catch {
      return false;
    }
  }

  function isExtensionContextError(error) {
    const message = String(error?.message || error || "").toLowerCase();
    return message.includes("extension context invalidated");
  }

  function stopScanner() {
    scannerActive = false;
    if (observer) {
      observer.disconnect();
      observer = null;
    }
    if (scanIntervalId) {
      window.clearInterval(scanIntervalId);
      scanIntervalId = null;
    }
  }

  function notifyWhatsAppPageClosed() {
    try {
      chrome.runtime.sendMessage({ type: "WHATSAPP_PAGE_CLOSED" });
    } catch {
      // Page is unloading; best-effort privacy cleanup only.
    }
  }
})();
