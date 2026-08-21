const RISK_SCORE = {
  UNKNOWN: 0,
  SAFE: 1,
  SUSPICIOUS: 2,
  DANGEROUS: 3
};

const HIGH_RISK_EXTENSIONS = new Set([
  "apk", "bat", "cmd", "com", "dll", "exe", "hta", "iso", "jar", "js", "jse", "lnk",
  "msi", "pif", "reg", "mshta", "xll", "chm", "cpl", "ps1", "scr", "vbs", "wsf"
]);
const LOW_RISK_DOCUMENT_EXTENSIONS = new Set(["pdf", "pptx", "docx", "xlsx", "txt", "csv", "rtf"]);
const LEGACY_DOCUMENT_EXTENSIONS = new Set(["doc", "xls", "ppt"]);
const MACRO_DOCUMENT_EXTENSIONS = new Set(["docm", "dotm", "xlsm", "xlam", "pptm", "ppam", "potm"]);
const ARCHIVE_EXTENSIONS = new Set(["zip", "rar", "7z", "gz", "tar", "iso"]);
const TRUSTED_LOW_RISK_HOSTS = new Set([
  "google.com", "www.google.com", "accounts.google.com", "github.com", "www.github.com",
  "microsoft.com", "www.microsoft.com", "niit.edu.pk", "www.niit.edu.pk"
]);
const SUSPICIOUS_TLDS = new Set([
  "beauty", "buzz", "cam", "click", "country", "download", "fit", "gq", "loan", "lol",
  "mom", "mov", "party", "quest", "rest", "review", "ru", "stream", "support", "tk",
  "top", "wang", "win", "work", "xyz", "zip"
]);
const SHORTENERS = new Set(["bit.ly", "cutt.ly", "igit.me", "rb.gy", "short.gy", "tinyurl.com", "t.ly"]);
const PHISHING_KEYWORDS = [
  "login", "verify", "account", "password", "signin", "security", "wallet", "bank",
  "otp", "unlock", "confirm", "recover", "gift", "claim", "kyc", "invoice", "refund"
];
const URL_FILE_EXTENSIONS = new Set([...HIGH_RISK_EXTENSIONS, ...MACRO_DOCUMENT_EXTENSIONS]);

function classifyFileName(fileName) {
  const lowerName = String(fileName || "").toLowerCase();
  const extensions = Array.from(lowerName.matchAll(/\.([a-z0-9]{1,12})/g)).map((match) => match[1]);
  const finalExtension = extensions[extensions.length - 1] || "";
  const embeddedRisk = extensions.find((ext) => HIGH_RISK_EXTENSIONS.has(ext));

  if (embeddedRisk) {
    return { riskLevel: "DANGEROUS", probability: embeddedRisk !== finalExtension ? 88 : 78 };
  }
  if (MACRO_DOCUMENT_EXTENSIONS.has(finalExtension)) {
    return { riskLevel: "DANGEROUS", probability: 72 };
  }
  if (ARCHIVE_EXTENSIONS.has(finalExtension)) {
    return { riskLevel: "SUSPICIOUS", probability: 45 };
  }
  if (LEGACY_DOCUMENT_EXTENSIONS.has(finalExtension)) {
    return { riskLevel: "SUSPICIOUS", probability: 38 };
  }
  if (LOW_RISK_DOCUMENT_EXTENSIONS.has(finalExtension)) {
    return { riskLevel: "SAFE", probability: 18 };
  }
  return { riskLevel: "UNKNOWN", probability: 35 };
}

function classifyFileMagic(fileName, signature) {
  const extension = String(fileName || "").toLowerCase().match(/\.([a-z0-9]{1,12})$/)?.[1] || "";
  const expected = {
    pdf: "pdf",
    png: "png",
    jpg: "jpg",
    jpeg: "jpg",
    gif: "gif",
    pptx: "zip-container",
    docx: "zip-container",
    xlsx: "zip-container",
    zip: "zip-container",
    exe: "exe"
  }[extension] || "";
  if (signature === "exe" && extension !== "exe") return { riskLevel: "DANGEROUS" };
  if (expected && signature && expected !== signature) return { riskLevel: "SUSPICIOUS" };
  return classifyFileName(fileName);
}


function classifyUrl(rawUrl) {
  const url = new URL(rawUrl);
  const host = url.hostname.replace(/^www\./, "").toLowerCase();
  const labels = host.split(".").filter(Boolean);
  const tld = labels[labels.length - 1] || "";
  const pathAndQuery = `${url.pathname} ${url.search}`.toLowerCase();
  const fullLower = rawUrl.toLowerCase();

  if (url.hostname === "testsafebrowsing.appspot.com") {
    return { riskLevel: "DANGEROUS", probability: 95 };
  }
  if (TRUSTED_LOW_RISK_HOSTS.has(host) && url.protocol === "https:" && !hasCredentialPath(pathAndQuery)) {
    return { riskLevel: "SAFE", probability: 10 };
  }

  let score = 0;
  if (url.protocol !== "https:") score += 20;
  if (url.username || url.password || fullLower.includes("@")) score += 45;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) score += 35;
  if (host.includes("xn--")) score += 40;
  if (SUSPICIOUS_TLDS.has(tld)) score += 18;
  if (labels.length >= 4) score += 15;
  if (host.length > 45) score += 12;
  if (/\d{5,}/.test(host)) score += 10;
  if (SHORTENERS.has(host)) score += 25;
  score += Math.min(30, PHISHING_KEYWORDS.filter((word) => pathAndQuery.includes(word)).length * 8);

  const fileExtension = (url.pathname.toLowerCase().match(/\.([a-z0-9]{1,8})(?:$|[?#/])/) || [])[1] || "";
  if (URL_FILE_EXTENSIONS.has(fileExtension)) score += 55;
  if (detectBrandImpersonation(host, pathAndQuery)) score += 45;

  return {
    riskLevel: score >= 80 ? "DANGEROUS" : score >= 45 ? "SUSPICIOUS" : score > 0 ? "SUSPICIOUS" : "UNKNOWN",
    probability: Math.max(35, Math.min(100, score || 35))
  };
}

function isScannableMediaCandidate(candidate) {
  const src = candidate.src || "";
  const alt = (candidate.alt || "").trim();
  const className = String(candidate.className || "").toLowerCase();
  const role = String(candidate.role || "").toLowerCase();
  const ariaLabel = String(candidate.ariaLabel || "").toLowerCase();
  const width = Number(candidate.width || 0);
  const height = Number(candidate.height || 0);
  const smallInline = width > 0 && width <= 72 && height > 0 && height <= 72;
  const altLooksEmoji = alt.length > 0 && alt.length <= 12 && !/[a-z0-9]/i.test(alt);
  const inlineEmoji =
    className.includes("emoji") ||
    className.includes("emojione") ||
    (role === "img" && altLooksEmoji) ||
    ariaLabel.includes("emoji") ||
    ariaLabel.includes("reaction") ||
    (altLooksEmoji && smallInline) ||
    (src.startsWith("data:") && src.length < 20000 && smallInline);

  if (inlineEmoji) return false;
  if (!(src.startsWith("blob:") || src.startsWith("data:") || src.includes("mmg.whatsapp.net"))) return false;
  return (src.startsWith("data:") && src.length > 40000) || (width >= 96 && height >= 96);
}

function hasCredentialPath(value) {
  return ["login", "signin", "password", "verify", "otp", "account", "security"].some((word) => value.includes(word));
}

function detectBrandImpersonation(host, pathAndQuery) {
  const sensitiveBrands = ["google", "instagram", "facebook", "microsoft", "paypal", "whatsapp", "bank"];
  const officialHosts = {
    google: ["google.com", "googleusercontent.com", "gstatic.com"],
    instagram: ["instagram.com"],
    facebook: ["facebook.com", "fb.com"],
    microsoft: ["microsoft.com", "office.com", "live.com"],
    paypal: ["paypal.com"],
    whatsapp: ["whatsapp.com"],
    bank: []
  };
  const value = `${host} ${pathAndQuery}`;
  return sensitiveBrands.find((brand) => {
    if (!value.includes(brand)) return false;
    return !(officialHosts[brand] || []).some((official) => host === official || host.endsWith(`.${official}`));
  });
}

function generateCases() {
  const cases = [];
  const trustedHosts = ["google.com", "github.com", "microsoft.com", "niit.edu.pk"];
  const lowDocs = ["pdf", "pptx", "docx", "xlsx", "txt", "csv", "rtf"];
  const macroDocs = ["docm", "xlsm", "pptm", "xlam", "ppam", "potm"];
  const legacyDocs = ["doc", "xls", "ppt"];
  const archives = ["zip", "rar", "7z"];
  const executableExts = ["exe", "scr", "js", "vbs", "ps1", "msi"];
  const suspiciousTlds = Array.from(SUSPICIOUS_TLDS);
  const shorteners = Array.from(SHORTENERS);

  for (let i = 0; i < 800; i += 1) {
    cases.push({ type: "url", value: `https://${trustedHosts[i % trustedHosts.length]}/safe/${i}`, minRisk: "SAFE" });
    cases.push({ type: "file", value: `assignment-${i}.${lowDocs[i % lowDocs.length]}`, minRisk: "SAFE" });
    cases.push({ type: "file", value: `invoice-${i}.${legacyDocs[i % legacyDocs.length]}`, minRisk: "SUSPICIOUS" });
    cases.push({ type: "file", value: `macro-${i}.${macroDocs[i % macroDocs.length]}`, minRisk: "DANGEROUS" });
    cases.push({ type: "file", value: `photo-${i}.jpg.${executableExts[i % executableExts.length]}`, minRisk: "DANGEROUS" });
    cases.push({ type: "file", value: `payload-${i}.${archives[i % archives.length]}`, minRisk: "SUSPICIOUS" });
    cases.push({ type: "url", value: `https://${shorteners[i % shorteners.length]}/${i.toString(36)}x${i}`, minRisk: "SUSPICIOUS" });
    cases.push({ type: "url", value: `http://google-security-${i}.example.${suspiciousTlds[i % suspiciousTlds.length]}/login/verify`, minRisk: "DANGEROUS" });
    cases.push({ type: "url", value: `https://download-${i}.example.com/update.${executableExts[i % executableExts.length]}`, minRisk: "SUSPICIOUS" });
  }

  cases.push({ type: "url", value: "https://testsafebrowsing.appspot.com/s/phishing.html", minRisk: "DANGEROUS" });
  cases.push({ type: "url", value: "https://testsafebrowsing.appspot.com/s/malware.html", minRisk: "DANGEROUS" });
  cases.push({ type: "file", value: "Smart_Campus_Network_Presentation_Final_Enhanced.pptx", minRisk: "SAFE" });
  cases.push({ type: "file", value: "DS Lec 12C-Trees(BST intro - Implementation) ADT.pptx.pdf", minRisk: "SAFE" });
  cases.push({ type: "file", value: "officeclicktorun.exe.db", minRisk: "DANGEROUS" });
  cases.push({ type: "magic", value: { fileName: "report.pdf", signature: "exe" }, minRisk: "DANGEROUS" });
  cases.push({ type: "magic", value: { fileName: "slides.pptx", signature: "zip-container" }, minRisk: "SAFE" });
  cases.push({ type: "magic", value: { fileName: "photo.jpg", signature: "png" }, minRisk: "SUSPICIOUS" });
  cases.push({ type: "media", value: { src: "data:image/png;base64,abcd", alt: "🙂", className: "emoji", role: "img", width: 20, height: 20 }, expected: false });
  cases.push({ type: "media", value: { src: "https://mmg.whatsapp.net/v/t62.7118-24/photo.jpg", alt: "", className: "", role: "", width: 640, height: 480 }, expected: true });
  cases.push({ type: "media", value: { src: "blob:https://web.whatsapp.com/123", alt: "", className: "", role: "", width: 480, height: 480 }, expected: true });

  return cases;
}

function run() {
  const cases = generateCases();
  const failures = [];
  const summary = { SAFE: 0, SUSPICIOUS: 0, DANGEROUS: 0, UNKNOWN: 0 };

  for (const item of cases) {
    if (item.type === "media") {
      const actual = isScannableMediaCandidate(item.value);
      if (actual !== item.expected) {
        failures.push({ ...item, actual });
      }
      continue;
    }

    const result = item.type === "url"
      ? classifyUrl(item.value)
      : item.type === "magic"
      ? classifyFileMagic(item.value.fileName, item.value.signature)
      : classifyFileName(item.value);
    summary[result.riskLevel] += 1;
    if (RISK_SCORE[result.riskLevel] < RISK_SCORE[item.minRisk]) {
      failures.push({ ...item, actual: result.riskLevel, probability: result.probability });
    }
  }

  console.log(`Scenario dataset cases: ${cases.length}`);
  console.log(`Verdict distribution: ${JSON.stringify(summary)}`);
  if (failures.length > 0) {
    console.error(`Failures: ${failures.length}`);
    console.error(JSON.stringify(failures.slice(0, 12), null, 2));
    process.exitCode = 1;
    return;
  }
  console.log("All scenario checks passed.");
}

run();
