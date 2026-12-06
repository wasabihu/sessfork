"use strict";

const HOST_NAME = "com.wasabihu.sessfork";
const DEFAULT_EXT_ID = "eipgnmlpcpmadpbignmifidnbjfmlphm";
const EDGE_STORE_EXT_ID = "gfjpmefbcbenccjlmakaalgnmkpbageo";
const OFFICIAL_EXT_IDS = new Set([DEFAULT_EXT_ID, EDGE_STORE_EXT_ID]);
const TTL_STORE_KEY = "sessfork_domain_ttls";
const IDOR_SESSION_KEY = "sessfork_idor_baseline";

// Aligned with src/sessfork/chrome.py & rust/sessfork-mcp/src/native_host.rs so root-domain
// calculation never widens to an entire ccTLD or shared hosting suffix.
const MULTI_LABEL_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk",
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
  "co.kr", "com.br", "com.hk", "com.tw", "com.sg", "gov.sg", "co.in",
  "co.nz", "co.za", "co.id", "co.il", "com.mx", "com.ar",
  "com.my", "com.tr", "com.vn",
  "github.io", "gitlab.io", "vercel.app", "netlify.app",
  "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
  "herokuapp.com", "onrender.com", "fly.dev", "railway.app",
  "appspot.com", "run.app", "azurewebsites.net", "cloudfront.net",
  "amazonaws.com", "s3.amazonaws.com", "googleusercontent.com",
  "myshopify.com", "notion.site", "hf.space", "streamlit.app",
  "supabase.co", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
  "deno.dev", "replit.app", "replit.dev",
  "glitch.me", "surge.sh", "bitbucket.io", "azurestaticapps.net"
]);

const GENERIC_SECOND_LEVEL_CCTLD_RE =
  /^(?:co|com|net|org|gov|edu|ac|go|or|ne|mil|sch|ltd|plc|me)\.[a-z]{2}$/;

const I18N = {
  en: {
    langBtn: "中文",
    tabBridge: "Session Bridge",
    tabIdor: "IDOR Check",
    checking: "Checking…",
    connected: "Connected",
    setupNeeded: "Setup needed",
    activeSite: "Active Site",
    syncedChip: "Synced",
    unsupported: "Open an http/https tab to fork",
    readySub: "Click to sync Cookies & LocalStorage to local sessfork-mcp",
    syncedSub: (c, k) => `${c} cookies · ${k} localStorage keys synced`,
    includeParent: (d) => `Also include parent domain (${d})`,
    ttlLabel: "Auto-expire",
    ttl15m: "15 min",
    ttl1h: "1 hour",
    ttl4h: "4 hours",
    ttlManual: "Manual",
    ttlLeft: (m) => `${m}m left`,
    expiredPruned: (n) => `Auto-expired & cleared ${n} session(s)`,
    forkSite: "Fork This Site",
    resyncSite: "Re-Sync Site",
    permPromptSub: (d) => `Per-site access · Browser will ask once for ${d}`,
    permDenied: (d) => `Permission not granted for ${d}. Click again and choose Allow to sync.`,
    permBatchDenied: "Permission was not granted for one or more selected tabs.",
    setupReadyInfo: "Local native host not registered yet. Follow the one-time step below.",
    setupDocsLink: "Install guide on GitHub →",
    jumpIdorBtn: "Try Pure-Browser IDOR Check (No CLI)",
    syncing: (d) => `Syncing ${d}…`,
    syncedOk: (d, c, k) => `Synced ${c} cookies + ${k} keys for ${d} (hot-reload ready)`,
    clearedSite: (d) => `Cleared saved session for ${d}`,
    setupTitle: "One-Time Host Registration",
    setupHint: "Run once in your terminal to connect Chrome/Edge to local sessfork-mcp:",
    copyCmd: "Copy Command",
    copied: "Copied!",
    retry: "Retry",
    otherTabs: (n) => `Other Open Tabs (${n})`,
    forkSelected: (n) => n > 0 ? `Fork Selected (${n})` : "Select tabs to fork",
    batchDone: (ok, total) => `Batch sync complete: ${ok}/${total} site(s) updated`,
    syncedSessions: "Synced Sessions",
    clearAll: "Clear All",
    confirmClearAll: "Confirm Clear All?",
    clearedAll: "Cleared all saved sessions",
    noSessions: "No sessions synced yet.",
    footerSecurity: "Local only · Zero cloud · Per-click consent",
    totals: (d, c) => `${d} site(s) · ${c} cookies`,
    removeAria: (d) => `Remove ${d}`,
    idorTitle: "Read-Only IDOR Quick-Check",
    idorGuardPill: "GET-Only · RAM 15m",
    idorUnsupported: "Open an http/https tab to inspect",
    idorSub: "Same-origin read-only GET diff · Zero raw PII stored",
    idorCustomLabel: "Add specific GET endpoints (optional)",
    idorCaptureBtn: "1. Capture Identity A",
    idorCapturing: "Capturing same-origin GET endpoints…",
    idorCapturedOk: (n) => `Captured ${n} same-origin endpoint(s) in RAM (salted hashes only).`,
    idorNoEndpoints: "No same-origin GET endpoints found; reload page or add paths manually.",
    idorSnapTitle: "Identity A Snapshot",
    idorSnapMeta: (origin, n) => `${origin} · ${n} endpoint(s)`,
    idorSwitchHint: "Switch to another workspace/account (or keep another tab signed in as Identity B) before clicking Replay Identity B.",
    idorReplayAnonBtn: "2a. Test Anonymous",
    idorReplayBBtn: "2b. Replay Identity B",
    idorReplaying: (m) => m === "anonymous" ? "Replaying anonymously (no cookies)…" : "Replaying as current Identity B…",
    idorReplayDone: (issues) => issues > 0 ? `Found ${issues} issue(s) — export HTML report for details.` : "No anonymous/IDOR leaks detected on tested GET endpoints.",
    idorOriginMismatch: (bOrigin, curOrigin) => `Switch back to ${bOrigin} before replaying (current tab is ${curOrigin}).`,
    idorExpired: "RAM snapshot expired (15m TTL) and was wiped. Capture Identity A again.",
    idorWipeBtn: "Wipe RAM Snapshot",
    idorWiped: "RAM snapshot wiped cleanly.",
    idorResultsTitle: "Replay Diff Results",
    idorDownloadBtn: "Download HTML Report",
    idorAuditLink: "Need POST/webhook/RLS white-box audit? 48h Async Audit →",
    idorAdvisory: (n) => `Detected ${n} cross-origin Supabase REST call(s) (not replayed). Verify non-admin RLS rules with two accounts.`,
  },
  zh: {
    langBtn: "EN",
    tabBridge: "会话桥接",
    tabIdor: "越权快检",
    checking: "检测中…",
    connected: "已连接",
    setupNeeded: "需注册桥接",
    activeSite: "当前站点",
    syncedChip: "已同步",
    unsupported: "请切换到 http/https 网页标签页",
    readySub: "点击后由浏览器安全导出 Cookie 与 LocalStorage 到本机",
    syncedSub: (c, k) => `已缓存 ${c} 条 Cookie · ${k} 条 LocalStorage`,
    includeParent: (d) => `同时包含父域名 Cookie（${d}）`,
    ttlLabel: "会话自动过期",
    ttl15m: "15 分钟",
    ttl1h: "1 小时",
    ttl4h: "4 小时",
    ttlManual: "长期保留",
    ttlLeft: (m) => `剩余 ${m}m`,
    expiredPruned: (n) => `已自动清理 ${n} 个到期会话`,
    forkSite: "同步当前站点",
    resyncSite: "重新同步",
    permPromptSub: (d) => `按站点最小授权 · 首次同步将由浏览器弹窗确认 ${d}`,
    permDenied: (d) => `未授予 ${d} 的站点访问权限，请再次点击并在浏览器弹窗中点「允许」。`,
    permBatchDenied: "部分已选标签页未获得站点访问权限，已取消同步。",
    setupReadyInfo: "尚未注册本机桥接程序，请先完成下方一次性终端注册。",
    setupDocsLink: "查看 GitHub 安装说明 →",
    jumpIdorBtn: "免终端体验：纯浏览器越权快检",
    syncing: (d) => `正在同步 ${d}…`,
    syncedOk: (d, c, k) => `已同步 ${d}：${c} 条 Cookie + ${k} 条 LocalStorage（热重载就绪）`,
    clearedSite: (d) => `已移除 ${d} 的本地登录态`,
    setupTitle: "一次性注册本地桥接",
    setupHint: "在终端执行一次以下命令，即可把浏览器连到本机 sessfork-mcp：",
    copyCmd: "复制命令",
    copied: "已复制",
    retry: "重连",
    otherTabs: (n) => `批量同步其他打开的标签页（${n}）`,
    forkSelected: (n) => n > 0 ? `一键同步已选（${n}）` : "请勾选要同步的站点",
    batchDone: (ok, total) => `批量同步完成：成功 ${ok}/${total} 个站点`,
    syncedSessions: "已同步站点",
    clearAll: "清空全部",
    confirmClearAll: "确认清空全部？",
    clearedAll: "已清空全部已同步登录态",
    noSessions: "尚未同步任何站点。",
    footerSecurity: "纯本地 · 零云端 · 逐次手动授权",
    totals: (d, c) => `${d} 站 · ${c} Cookie`,
    removeAria: (d) => `移除 ${d}`,
    idorTitle: "只读越权快检",
    idorGuardPill: "仅 GET · 内存 15m",
    idorUnsupported: "请切换到 http/https 标签页开始检测",
    idorSub: "同源只读 GET 差异对比 · 零原始 PII 落盘",
    idorCustomLabel: "补充特定只读 GET 路径（可选）",
    idorCaptureBtn: "1. 抓取身份 A 基线",
    idorCapturing: "正在只读抓取同源 GET 接口…",
    idorCapturedOk: (n) => `已在内存提取 ${n} 个同源接口加盐指纹（零原始凭证）。`,
    idorNoEndpoints: "未发现可测同源 GET 接口；请刷新页面后重试或手动填写路径。",
    idorSnapTitle: "身份 A 内存基线",
    idorSnapMeta: (origin, n) => `${origin} · ${n} 个接口`,
    idorSwitchHint: "点击「重放身份 B」前，请先切换当前站点账号或切到身份 B 的同域标签页。",
    idorReplayAnonBtn: "2a. 匿名未登录重放",
    idorReplayBBtn: "2b. 切换身份 B 重放",
    idorReplaying: (m) => m === "anonymous" ? "正在执行匿名无凭证重放…" : "正在以当前身份 B 执行重放…",
    idorReplayDone: (issues) => issues > 0 ? `发现 ${issues} 处疑似越权/泄露，可导出 HTML 报告查看明细。` : "所测同源 GET 接口未发现匿名或跨租户泄露。",
    idorOriginMismatch: (bOrigin, curOrigin) => `请先切回 ${bOrigin} 标签页再重放（当前为 ${curOrigin}）。`,
    idorExpired: "内存基线已超过 15 分钟自动销毁，请重新抓取身份 A。",
    idorWipeBtn: "清空内存快照",
    idorWiped: "已彻底销毁内存中的身份基线。",
    idorResultsTitle: "越权对比结果",
    idorDownloadBtn: "导出自包含 HTML 报告",
    idorAuditLink: "需要覆盖 POST 写接口 / Webhook / RLS 源码？预约 48h 白盒审计 →",
    idorAdvisory: (n) => `检测到 ${n} 个第三方 *.supabase.co REST 请求（默认不跨源重放），建议用两个非管理员账号核验 RLS 策略。`,
  },
};

function detectInitialLang() {
  try {
    const saved = window.localStorage.getItem("sessfork_ui_lang");
    if (saved === "zh" || saved === "en") return saved;
  } catch (err) {
    console.warn("sessfork lang preference read skipped:", err);
  }
  return (navigator.language || "").toLowerCase().startsWith("zh") ? "zh" : "en";
}

function isUnsafePublicSuffix(host) {
  return MULTI_LABEL_SUFFIXES.has(host) || GENERIC_SECOND_LEVEL_CCTLD_RE.test(host);
}

function computeRegistrableDomain(hostname) {
  const host = (hostname || "").toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!host || host === "localhost" || /^[0-9.]+$/.test(host)) return host;
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join(".");
  if (isUnsafePublicSuffix(lastTwo)) {
    return parts.length >= 3 ? parts.slice(-3).join(".") : host;
  }
  return lastTwo;
}

function hostMatchesDomain(host, domain) {
  const h = (host || "").toLowerCase().replace(/^\.+|\.+$/g, "");
  const d = (domain || "").toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!h || !d) return false;
  if (d === "localhost" || /^[0-9.]+$/.test(d)) return h === d;
  return h === d || h.endsWith(`.${d}`);
}

function buildOriginPatterns(tabUrl, domain, includeParent) {
  if (!tabUrl || typeof tabUrl !== "string") return [];
  let parsed;
  try {
    parsed = new URL(tabUrl);
  } catch (err) {
    console.warn("sessfork ignored invalid tab URL:", err);
    return [];
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return [];
  }
  const host = (parsed.hostname || "").toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!host) return [];
  const d = (domain || "").toLowerCase().replace(/^\.+|\.+$/g, "");
  const isIp = /^[0-9.]+$/.test(d) || d.includes(":");
  if (includeParent && d && d !== "localhost" && !isIp && !isUnsafePublicSuffix(d)) {
    return [`https://*.${d}/*`, `http://*.${d}/*`];
  }
  return [`${parsed.protocol}//${host}/*`];
}

function mapChromeCookie(c, ttlExpiresEpochSec = 0) {
  let sameSite;
  if (c.sameSite === "strict") sameSite = "Strict";
  else if (c.sameSite === "lax") sameSite = "Lax";
  else if (c.sameSite === "no_restriction") sameSite = "None";

  const out = {
    name: c.name,
    value: c.value,
    domain: c.domain,
    path: c.path || "/",
    httpOnly: Boolean(c.httpOnly),
    secure: Boolean(c.secure),
  };
  if (typeof c.expirationDate === "number" && Number.isFinite(c.expirationDate)) {
    out.expires = c.expirationDate;
  }
  if (typeof ttlExpiresEpochSec === "number" && Number.isFinite(ttlExpiresEpochSec) && ttlExpiresEpochSec > 0) {
    out.expires = typeof out.expires === "number"
      ? Math.min(out.expires, ttlExpiresEpochSec)
      : ttlExpiresEpochSec;
  }
  if (sameSite) out.sameSite = sameSite;
  return out;
}

function loadDomainTtls() {
  try {
    const raw = window.localStorage.getItem(TTL_STORE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function saveDomainTtls(map) {
  try {
    window.localStorage.setItem(TTL_STORE_KEY, JSON.stringify(map || {}));
  } catch (err) {
    console.warn("sessfork ttl save skipped:", err);
  }
}

function sendNative(payload) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendNativeMessage(HOST_NAME, payload, (resp) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve(resp);
    });
  });
}

async function readTabLocalStorage(tabId, expectedOrigin) {
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId },
      func: () => {
        const items = [];
        let origin = "";
        let inaccessible = false;
        try {
          origin = window.location.origin || "";
          for (let i = 0; i < window.localStorage.length; i += 1) {
            const key = window.localStorage.key(i);
            if (key !== null) {
              items.push({ name: key, value: window.localStorage.getItem(key) ?? "" });
            }
          }
        } catch (storageErr) {
          inaccessible = Boolean(storageErr);
        }
        return { origin, items, inaccessible };
      },
    });
    const res = results?.[0]?.result;
    if (!res || typeof res.origin !== "string" || !Array.isArray(res.items)) {
      return null;
    }
    if (res.origin.toLowerCase() !== expectedOrigin.toLowerCase()) {
      throw new Error("Tab navigated to a different origin; reopen popup and retry.");
    }
    return res;
  } catch (err) {
    if (err && String(err.message || "").includes("different origin")) {
      throw err;
    }
    return null;
  }
}

async function syncOneTab(tab, domain, includeParent, ttlSecs = 0) {
  const cookieQuery = includeParent ? { domain } : { url: tab.url };
  if (tab.cookieStoreId) {
    cookieQuery.storeId = tab.cookieStoreId;
  }
  const rawCookies = await chrome.cookies.getAll(cookieQuery);
  const ttlExpiresEpochSec = ttlSecs > 0 ? Math.floor(Date.now() / 1000) + ttlSecs : 0;
  const cookies = rawCookies.map((c) => mapChromeCookie(c, ttlExpiresEpochSec));
  const parsed = new URL(tab.url);
  const lsRes = await readTabLocalStorage(tab.id, parsed.origin);
  const origins = lsRes && lsRes.origin
    ? [{ origin: lsRes.origin, localStorage: lsRes.items }]
    : [];
  const payload = { action: "sync", domain, cookies, origins };
  if (ttlSecs > 0) payload.ttlSecs = ttlSecs;
  const resp = await sendNative(payload);
  if (!resp?.ok) {
    throw new Error(resp?.error || "Sync failed");
  }
  return resp;
}

async function discoverEndpointsInTab(tabId) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    func: () => {
      const origin = window.location.origin || "";
      const pageUrl = window.location.href || "";
      const urls = [];
      try {
        const entries = performance.getEntriesByType("resource") || [];
        for (const entry of entries) {
          if (entry && (entry.initiatorType === "fetch" || entry.initiatorType === "xmlhttprequest")) {
            if (typeof entry.name === "string" && entry.name) {
              urls.push(entry.name);
            }
          }
        }
      } catch (perfErr) {
        console.warn("sessfork resource timing read skipped:", perfErr);
      }
      return { origin, pageUrl, urls };
    },
  });
  return results?.[0]?.result || { origin: "", pageUrl: "", urls: [] };
}

async function executeReadOnlyProbeInTab(tabId, expectedOrigin, urls, mode) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    args: [expectedOrigin, urls, mode],
    func: async (expOrigin, targetUrls, probeMode) => {
      if ((window.location.origin || "").toLowerCase() !== String(expOrigin || "").toLowerCase()) {
        return { originMismatch: true, currentOrigin: window.location.origin || "", responses: [] };
      }

      const MAX_BODY_CHARS = 512 * 1024;
      const detectLocalJwt = () => {
        try {
          for (let i = 0; i < window.localStorage.length; i += 1) {
            const k = window.localStorage.key(i) || "";
            const raw = window.localStorage.getItem(k) || "";
            if (/^sb-.*-auth-token$/i.test(k)) {
              try {
                const parsed = JSON.parse(raw);
                if (parsed && typeof parsed.access_token === "string" && parsed.access_token.split(".").length === 3) {
                  return parsed.access_token;
                }
              } catch (parseErr) {
                console.warn("sessfork skipped malformed auth JSON:", parseErr?.message || parseErr);
              }
            }
            if (/token|jwt|auth/i.test(k) && /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(raw.trim())) {
              return raw.trim();
            }
          }
        } catch {
          return "";
        }
        return "";
      };

      const localJwt = probeMode === "anonymous" ? "" : detectLocalJwt();
      const responses = [];

      for (const reqUrl of Array.isArray(targetUrls) ? targetUrls : []) {
        let authMode = probeMode === "anonymous" ? "anonymous" : "cookie";
        const credentials = probeMode === "anonymous" ? "omit" : "include";
        try {
          let resp = await fetch(reqUrl, {
            method: "GET",
            credentials,
            cache: "no-store",
            redirect: "follow",
          });
          if (probeMode !== "anonymous" && resp.status === 401 && localJwt) {
            resp = await fetch(reqUrl, {
              method: "GET",
              credentials: "include",
              cache: "no-store",
              redirect: "follow",
              headers: { Authorization: `Bearer ${localJwt}` },
            });
            authMode = "bearer";
          }
          const contentType = resp.headers.get("content-type") || "";
          let bodyText = "";
          try {
            bodyText = (await resp.text()).slice(0, MAX_BODY_CHARS);
          } catch {
            bodyText = "";
          }
          responses.push({
            url: reqUrl,
            status: resp.status,
            redirected: Boolean(resp.redirected),
            finalUrl: resp.url || reqUrl,
            contentType,
            bodyText,
            authMode,
            error: null,
          });
        } catch (fetchErr) {
          responses.push({
            url: reqUrl,
            status: 0,
            redirected: false,
            finalUrl: reqUrl,
            contentType: "",
            bodyText: "",
            authMode,
            error: String(fetchErr?.message || fetchErr || "Fetch failed"),
          });
        }
      }
      return { originMismatch: false, currentOrigin: window.location.origin || "", responses };
    },
  });
  return results?.[0]?.result || { originMismatch: false, currentOrigin: "", responses: [] };
}

document.addEventListener("DOMContentLoaded", async () => {
  let lang = detectInitialLang();
  const t = () => I18N[lang];
  const idorEngine = window;

  const el = {
    verTag: document.getElementById("verTag"),
    langBtn: document.getElementById("langBtn"),
    hostBadge: document.getElementById("hostBadge"),
    hostBadgeText: document.getElementById("hostBadgeText"),
    tabBridgeBtn: document.getElementById("tabBridgeBtn"),
    tabIdorBtn: document.getElementById("tabIdorBtn"),
    panelBridge: document.getElementById("panelBridge"),
    panelIdor: document.getElementById("panelIdor"),
    lblActiveSite: document.getElementById("lblActiveSite"),
    siteSyncedChip: document.getElementById("siteSyncedChip"),
    domainText: document.getElementById("domainText"),
    siteSubText: document.getElementById("siteSubText"),
    subToggleRow: document.getElementById("subToggleRow"),
    rootDomainToggle: document.getElementById("rootDomainToggle"),
    rootDomainLabel: document.getElementById("rootDomainLabel"),
    lblTtl: document.getElementById("lblTtl"),
    ttlSelect: document.getElementById("ttlSelect"),
    syncBtn: document.getElementById("syncBtn"),
    syncIcon: document.getElementById("syncIcon"),
    syncBtnText: document.getElementById("syncBtnText"),
    clearBtn: document.getElementById("clearBtn"),
    statusMsg: document.getElementById("statusMsg"),
    setupCard: document.getElementById("setupCard"),
    lblSetup: document.getElementById("lblSetup"),
    setupHint: document.getElementById("setupHint"),
    registerCmd: document.getElementById("registerCmd"),
    copyCmdBtn: document.getElementById("copyCmdBtn"),
    retryBtn: document.getElementById("retryBtn"),
    jumpIdorBtn: document.getElementById("jumpIdorBtn"),
    setupDocsLink: document.getElementById("setupDocsLink"),
    otherTabsCard: document.getElementById("otherTabsCard"),
    otherTabsToggle: document.getElementById("otherTabsToggle"),
    otherTabsTitle: document.getElementById("otherTabsTitle"),
    otherTabsBody: document.getElementById("otherTabsBody"),
    otherTabsList: document.getElementById("otherTabsList"),
    batchSyncBtn: document.getElementById("batchSyncBtn"),
    sessionsCard: document.getElementById("sessionsCard"),
    lblSynced: document.getElementById("lblSynced"),
    clearAllBtn: document.getElementById("clearAllBtn"),
    sessionsList: document.getElementById("sessionsList"),
    lblIdorSite: document.getElementById("lblIdorSite"),
    idorGuardPill: document.getElementById("idorGuardPill"),
    idorDomainText: document.getElementById("idorDomainText"),
    idorSubText: document.getElementById("idorSubText"),
    idorCustomToggle: document.getElementById("idorCustomToggle"),
    idorCustomLabel: document.getElementById("idorCustomLabel"),
    idorCustomBody: document.getElementById("idorCustomBody"),
    idorCustomPaths: document.getElementById("idorCustomPaths"),
    idorCaptureBtn: document.getElementById("idorCaptureBtn"),
    idorStatusMsg: document.getElementById("idorStatusMsg"),
    idorSnapshotCard: document.getElementById("idorSnapshotCard"),
    lblIdorSnap: document.getElementById("lblIdorSnap"),
    idorTtlPill: document.getElementById("idorTtlPill"),
    idorSnapMeta: document.getElementById("idorSnapMeta"),
    idorSwitchHint: document.getElementById("idorSwitchHint"),
    idorReplayAnonBtn: document.getElementById("idorReplayAnonBtn"),
    idorReplayBBtn: document.getElementById("idorReplayBBtn"),
    idorWipeBtn: document.getElementById("idorWipeBtn"),
    idorResultsCard: document.getElementById("idorResultsCard"),
    lblIdorResults: document.getElementById("lblIdorResults"),
    idorSevBar: document.getElementById("idorSevBar"),
    idorResultsList: document.getElementById("idorResultsList"),
    idorAdvisoryBox: document.getElementById("idorAdvisoryBox"),
    idorDownloadBtn: document.getElementById("idorDownloadBtn"),
    idorAuditLink: document.getElementById("idorAuditLink"),
    footerSecurity: document.getElementById("footerSecurity"),
    footerTotals: document.getElementById("footerTotals"),
  };

  const manifestVer = chrome.runtime.getManifest?.().version || "0.5.0";
  el.verTag.textContent = `v${manifestVer}`;

  const regCommand = OFFICIAL_EXT_IDS.has(chrome.runtime.id)
    ? "sessfork-mcp register-host"
    : `sessfork-mcp register-host --extension-id ${chrome.runtime.id}`;
  el.registerCmd.textContent = regCommand;

  let activeTab = null;
  let exactHost = "";
  let rootDomain = "";
  let activeOrigin = "";
  let otherTabs = [];
  let hostReady = false;
  let sitePermissionGranted = false;
  let idorOriginGranted = false;
  let domainStats = [];
  let totalCookies = 0;
  let clearAllTimer = null;
  let domainTtls = loadDomainTtls();
  let idorBaseline = null;
  let lastIdorRun = null;

  const targetDomain = () => (el.rootDomainToggle.checked && rootDomain ? rootDomain : exactHost);
  const selectedTtlSecs = () => {
    const val = Number(el.ttlSelect.value);
    return Number.isFinite(val) && val > 0 ? val : 0;
  };

  function showFeedback(kind, text) {
    if (!text) {
      el.statusMsg.className = "feedback hidden";
      el.statusMsg.textContent = "";
      return;
    }
    el.statusMsg.className = `feedback ${kind}`;
    el.statusMsg.textContent = text;
  }

  function showIdorFeedback(kind, text) {
    if (!text) {
      el.idorStatusMsg.className = "feedback hidden";
      el.idorStatusMsg.textContent = "";
      return;
    }
    el.idorStatusMsg.className = `feedback ${kind}`;
    el.idorStatusMsg.textContent = text;
  }

  function setActiveWorkspaceTab(tabName) {
    const isIdor = tabName === "idor";
    el.tabBridgeBtn.setAttribute("aria-selected", String(!isIdor));
    el.tabIdorBtn.setAttribute("aria-selected", String(isIdor));
    el.panelBridge.classList.toggle("hidden", isIdor);
    el.panelIdor.classList.toggle("hidden", !isIdor);
    try {
      window.localStorage.setItem("sessfork_ui_tab", isIdor ? "idor" : "bridge");
    } catch (err) {
      console.warn("sessfork active tab save skipped:", err);
    }
    if (isIdor) {
      renderIdorPanel();
    }
  }

  async function refreshSitePermission() {
    const origins = buildOriginPatterns(
      activeTab?.url,
      targetDomain(),
      Boolean(el.rootDomainToggle.checked && rootDomain)
    );
    const exactOrigins = buildOriginPatterns(activeTab?.url, exactHost, false);
    if (!chrome.permissions?.contains) {
      sitePermissionGranted = false;
      idorOriginGranted = false;
      return;
    }
    try {
      sitePermissionGranted = origins.length > 0
        ? Boolean(await chrome.permissions.contains({ origins }))
        : false;
      idorOriginGranted = exactOrigins.length > 0
        ? Boolean(await chrome.permissions.contains({ origins: exactOrigins }))
        : false;
    } catch (permErr) {
      console.warn("sessfork permission check skipped:", permErr);
      sitePermissionGranted = false;
      idorOriginGranted = false;
    }
  }

  function findStatsFor(domain) {
    if (!domain) return null;
    let cookies = 0;
    let keys = 0;
    let matched = false;
    for (const s of domainStats) {
      if (hostMatchesDomain(s.domain, domain)) {
        matched = true;
        cookies += s.cookies || 0;
        keys += s.localStorageKeys || 0;
      }
    }
    return matched ? { cookies, keys } : null;
  }

  function recordDomainTtl(domain, ttlSecs) {
    if (!domain) return;
    if (ttlSecs > 0) {
      domainTtls[domain] = Date.now() + ttlSecs * 1000;
    } else {
      delete domainTtls[domain];
    }
    saveDomainTtls(domainTtls);
  }

  async function pruneExpiredDomains() {
    if (!hostReady) return 0;
    const now = Date.now();
    const expired = Object.entries(domainTtls)
      .filter(([, expMs]) => typeof expMs === "number" && expMs > 0 && expMs <= now)
      .map(([dom]) => dom);
    if (expired.length === 0) return 0;

    let pruned = 0;
    for (const dom of expired) {
      if (domainStats.some((s) => hostMatchesDomain(s.domain, dom))) {
        try {
          const resp = await sendNative({ action: "clear", domain: dom });
          if (resp?.ok) pruned += 1;
        } catch (err) {
          console.warn(`sessfork auto-expire failed for ${dom}:`, err);
          continue;
        }
      }
      delete domainTtls[dom];
    }
    saveDomainTtls(domainTtls);
    if (pruned > 0) {
      showFeedback("info", t().expiredPruned(pruned));
    }
    return pruned;
  }

  async function loadIdorBaselineFromSession() {
    if (!chrome.storage?.session) return null;
    try {
      const got = await chrome.storage.session.get(IDOR_SESSION_KEY);
      const snap = got?.[IDOR_SESSION_KEY] || null;
      if (snap && snap.expiresAt && snap.expiresAt <= Date.now()) {
        await chrome.storage.session.remove(IDOR_SESSION_KEY);
        idorBaseline = null;
        return null;
      }
      idorBaseline = snap;
      return snap;
    } catch (err) {
      console.warn("sessfork session storage read skipped:", err);
      return null;
    }
  }

  async function saveIdorBaselineToSession(snap) {
    idorBaseline = snap;
    if (!chrome.storage?.session) return;
    try {
      if (snap) {
        await chrome.storage.session.set({ [IDOR_SESSION_KEY]: snap });
      } else {
        await chrome.storage.session.remove(IDOR_SESSION_KEY);
      }
    } catch (err) {
      console.warn("sessfork session storage write skipped:", err);
    }
  }

  function renderActiveSite() {
    const dom = targetDomain();
    el.lblActiveSite.textContent = t().activeSite;
    el.domainText.textContent = dom || t().unsupported;
    if (rootDomain && rootDomain !== exactHost) {
      el.subToggleRow.classList.remove("hidden");
      el.rootDomainLabel.textContent = t().includeParent(rootDomain);
    } else {
      el.subToggleRow.classList.add("hidden");
    }

    const st = findStatsFor(dom);
    if (dom && st) {
      el.siteSyncedChip.textContent = t().syncedChip;
      el.siteSyncedChip.classList.remove("hidden");
      el.siteSubText.textContent = t().syncedSub(st.cookies, st.keys);
      el.syncBtnText.textContent = t().resyncSite;
      el.clearBtn.classList.remove("hidden");
    } else {
      el.siteSyncedChip.classList.add("hidden");
      if (dom) {
        el.siteSubText.textContent =
          hostReady && !sitePermissionGranted ? t().permPromptSub(dom) : t().readySub;
      } else {
        el.siteSubText.textContent = "";
      }
      el.syncBtnText.textContent = t().forkSite;
      el.clearBtn.classList.add("hidden");
    }

    const canAct = hostReady && Boolean(activeTab && dom);
    el.syncBtn.disabled = !canAct;
    el.clearBtn.disabled = !canAct;
  }

  function renderOtherTabs() {
    if (!hostReady || otherTabs.length === 0) {
      el.otherTabsCard.classList.add("hidden");
      return;
    }
    el.otherTabsCard.classList.remove("hidden");
    el.otherTabsTitle.textContent = t().otherTabs(otherTabs.length);
    el.otherTabsList.textContent = "";

    for (const item of otherTabs) {
      const row = document.createElement("label");
      row.className = "tab-item";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = String(item.tab.id);
      cb.dataset.host = item.host;
      cb.addEventListener("change", updateBatchBtn);

      const domSpan = document.createElement("span");
      domSpan.className = "tab-domain";
      domSpan.textContent = item.host;
      domSpan.title = item.tab.title || item.host;

      row.appendChild(cb);
      row.appendChild(domSpan);

      if (findStatsFor(item.host)) {
        const badge = document.createElement("span");
        badge.className = "tab-synced";
        badge.textContent = t().syncedChip;
        row.appendChild(badge);
      }
      el.otherTabsList.appendChild(row);
    }
    updateBatchBtn();
  }

  function updateBatchBtn() {
    const checked = el.otherTabsList.querySelectorAll("input[type=checkbox]:checked").length;
    el.batchSyncBtn.textContent = t().forkSelected(checked);
    el.batchSyncBtn.disabled = !hostReady || checked === 0;
  }

  function renderSessionsList() {
    if (!hostReady) {
      el.sessionsCard.classList.add("hidden");
      return;
    }
    el.sessionsCard.classList.remove("hidden");
    el.lblSynced.textContent = t().syncedSessions;
    el.sessionsList.textContent = "";

    if (domainStats.length === 0) {
      el.clearAllBtn.classList.add("hidden");
      const empty = document.createElement("div");
      empty.className = "empty-hint";
      empty.textContent = t().noSessions;
      el.sessionsList.appendChild(empty);
      return;
    }

    el.clearAllBtn.classList.remove("hidden");
    if (!clearAllTimer) {
      el.clearAllBtn.textContent = t().clearAll;
      el.clearAllBtn.classList.remove("confirming");
    }

    const now = Date.now();
    for (const s of domainStats) {
      const row = document.createElement("div");
      row.className = "session-item";

      const info = document.createElement("div");
      info.className = "session-info";
      const domEl = document.createElement("div");
      domEl.className = "session-dom";
      domEl.textContent = s.domain;
      const expMs = domainTtls[s.domain];
      if (typeof expMs === "number" && expMs > now) {
        const minsLeft = Math.max(1, Math.ceil((expMs - now) / 60000));
        const ttlBadge = document.createElement("span");
        ttlBadge.className = "ttl-pill";
        ttlBadge.textContent = t().ttlLeft(minsLeft);
        domEl.appendChild(ttlBadge);
      }

      const cntEl = document.createElement("div");
      cntEl.className = "session-counts";
      cntEl.textContent = `${s.cookies} cookies · ${s.localStorageKeys} keys`;
      info.appendChild(domEl);
      info.appendChild(cntEl);

      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "icon-btn";
      rmBtn.setAttribute("aria-label", t().removeAria(s.domain));
      rmBtn.innerHTML =
        '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';
      rmBtn.addEventListener("click", async () => {
        rmBtn.disabled = true;
        try {
          const resp = await sendNative({ action: "clear", domain: s.domain });
          if (!resp?.ok) throw new Error(resp?.error || "Clear failed");
          delete domainTtls[s.domain];
          saveDomainTtls(domainTtls);
          showFeedback("ok", t().clearedSite(s.domain));
          await refreshHostStatus();
        } catch (err) {
          showFeedback("err", err.message);
          rmBtn.disabled = false;
        }
      });

      row.appendChild(info);
      row.appendChild(rmBtn);
      el.sessionsList.appendChild(row);
    }
  }

  function renderIdorPanel() {
    el.lblIdorSite.textContent = t().idorTitle;
    el.idorGuardPill.textContent = t().idorGuardPill;
    el.idorDomainText.textContent = exactHost || t().idorUnsupported;
    el.idorSubText.textContent = t().idorSub;
    el.idorCustomLabel.textContent = t().idorCustomLabel;
    el.idorCaptureBtn.textContent = t().idorCaptureBtn;
    el.idorCaptureBtn.disabled = !Boolean(activeTab && activeOrigin);
    el.lblIdorSnap.textContent = t().idorSnapTitle;
    el.idorSwitchHint.textContent = t().idorSwitchHint;
    el.idorReplayAnonBtn.textContent = t().idorReplayAnonBtn;
    el.idorReplayBBtn.textContent = t().idorReplayBBtn;
    el.idorWipeBtn.textContent = t().idorWipeBtn;
    el.lblIdorResults.textContent = t().idorResultsTitle;
    el.idorDownloadBtn.textContent = t().idorDownloadBtn;
    el.idorAuditLink.textContent = t().idorAuditLink;

    if (idorBaseline && idorBaseline.expiresAt > Date.now()) {
      const minsLeft = Math.max(1, Math.ceil((idorBaseline.expiresAt - Date.now()) / 60000));
      el.idorSnapshotCard.classList.remove("hidden");
      el.idorTtlPill.textContent = t().ttlLeft(minsLeft);
      el.idorSnapMeta.textContent = t().idorSnapMeta(
        idorBaseline.origin,
        Array.isArray(idorBaseline.endpoints) ? idorBaseline.endpoints.length : 0
      );
      const canReplay = Boolean(activeTab && activeOrigin);
      el.idorReplayAnonBtn.disabled = !canReplay;
      el.idorReplayBBtn.disabled = !canReplay;
    } else {
      el.idorSnapshotCard.classList.add("hidden");
    }

    if (lastIdorRun && Array.isArray(lastIdorRun.findings)) {
      el.idorResultsCard.classList.remove("hidden");
      const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, PASS: 0, INFO: 0 };
      for (const f of lastIdorRun.findings) {
        if (Object.prototype.hasOwnProperty.call(counts, f.severity)) counts[f.severity] += 1;
      }
      el.idorSevBar.textContent = "";
      for (const sev of ["CRITICAL", "HIGH", "MEDIUM", "PASS", "INFO"]) {
        if (counts[sev] === 0 && sev !== "PASS") continue;
        const chip = document.createElement("span");
        chip.className = `sev-chip sev-${sev.toLowerCase()}`;
        chip.textContent = `${sev} ${counts[sev]}`;
        el.idorSevBar.appendChild(chip);
      }

      el.idorResultsList.textContent = "";
      for (const f of lastIdorRun.findings) {
        const row = document.createElement("div");
        row.className = "idor-row";
        const top = document.createElement("div");
        top.className = "idor-row-top";

        const pathEl = document.createElement("span");
        pathEl.className = "idor-path";
        const safeUrl = idorEngine.scrubSensitiveText(f.url || "");
        try {
          const u = new URL(safeUrl);
          pathEl.textContent = `${u.pathname}${u.search}`;
          pathEl.title = safeUrl;
        } catch {
          pathEl.textContent = safeUrl;
        }

        const pill = document.createElement("span");
        pill.className = `sev-chip sev-${String(f.severity || "INFO").toLowerCase()}`;
        pill.textContent = f.severity;
        top.appendChild(pathEl);
        top.appendChild(pill);

        const meta = document.createElement("div");
        meta.className = "idor-meta";
        const verdictLbl = lang === "zh" ? (f.labelZh || f.labelEn) : f.labelEn;
        meta.textContent = `${f.baselineStatus}→${f.replayStatus} · ${verdictLbl}`;

        row.appendChild(top);
        row.appendChild(meta);
        el.idorResultsList.appendChild(row);
      }

      const adv = Array.isArray(lastIdorRun.supabaseAdvisories) ? lastIdorRun.supabaseAdvisories : [];
      if (adv.length > 0) {
        el.idorAdvisoryBox.classList.remove("hidden");
        el.idorAdvisoryBox.textContent = t().idorAdvisory(adv.length);
      } else {
        el.idorAdvisoryBox.classList.add("hidden");
      }
    } else {
      el.idorResultsCard.classList.add("hidden");
    }
  }

  function renderAllText() {
    el.langBtn.textContent = t().langBtn;
    el.tabBridgeBtn.textContent = t().tabBridge;
    el.tabIdorBtn.textContent = t().tabIdor;
    el.lblTtl.textContent = t().ttlLabel;
    const opts = el.ttlSelect.options;
    if (opts.length >= 4) {
      opts[0].textContent = t().ttl15m;
      opts[1].textContent = t().ttl1h;
      opts[2].textContent = t().ttl4h;
      opts[3].textContent = t().ttlManual;
    }
    el.lblSetup.textContent = t().setupTitle;
    el.setupHint.textContent = t().setupHint;
    el.copyCmdBtn.textContent = t().copyCmd;
    el.retryBtn.textContent = t().retry;
    if (el.jumpIdorBtn) el.jumpIdorBtn.textContent = t().jumpIdorBtn;
    if (el.setupDocsLink) el.setupDocsLink.textContent = t().setupDocsLink;
    el.footerSecurity.textContent = t().footerSecurity;
    el.hostBadgeText.textContent = hostReady ? t().connected : t().setupNeeded;
    el.footerTotals.textContent = hostReady ? t().totals(domainStats.length, totalCookies) : "";
    renderActiveSite();
    renderOtherTabs();
    renderSessionsList();
    renderIdorPanel();
  }

  async function loadTabs() {
    try {
      const tabs = await chrome.tabs.query({ currentWindow: true });
      const current = tabs.find((tb) => tb.active);
      if (current?.url && /^https?:\/\//i.test(current.url)) {
        const parsed = new URL(current.url);
        activeTab = current;
        activeOrigin = parsed.origin;
        exactHost = parsed.hostname.toLowerCase();
        const candRoot = computeRegistrableDomain(exactHost);
        rootDomain = isUnsafePublicSuffix(candRoot) ? "" : candRoot;
      }

      const seenHosts = new Set(exactHost ? [exactHost] : []);
      otherTabs = [];
      for (const tb of tabs) {
        if (!tb.url || tb.active || !/^https?:\/\//i.test(tb.url)) continue;
        try {
          const host = new URL(tb.url).hostname.toLowerCase();
          if (host && !seenHosts.has(host)) {
            seenHosts.add(host);
            otherTabs.push({ tab: tb, host });
          }
        } catch (urlErr) {
          console.warn("sessfork skipped malformed tab URL:", urlErr);
        }
      }
    } catch (tabErr) {
      showFeedback("err", `Could not inspect tabs: ${tabErr?.message || tabErr}`);
    }
    await refreshSitePermission();
  }

  async function refreshHostStatus() {
    try {
      const resp = await sendNative({ action: "status" });
      if (!resp?.ok) throw new Error(resp?.error || "Host returned error");
      hostReady = true;
      el.hostBadge.className = "status-pill ok";
      el.setupCard.classList.add("hidden");
      totalCookies = resp.cookieCount ?? 0;
      if (Array.isArray(resp.domainStats)) {
        domainStats = resp.domainStats;
      } else if (Array.isArray(resp.domains)) {
        domainStats = resp.domains.map((d) => ({ domain: d, cookies: 0, localStorageKeys: 0 }));
      } else {
        domainStats = [];
      }
      if (resp.domainTtls && typeof resp.domainTtls === "object" && !Array.isArray(resp.domainTtls)) {
        const mergedTtls = {};
        for (const [dom, expSec] of Object.entries(resp.domainTtls)) {
          if (typeof expSec === "number" && expSec > 0) {
            mergedTtls[dom] = expSec * 1000;
          }
        }
        for (const [dom, expMs] of Object.entries(domainTtls)) {
          if (!Object.prototype.hasOwnProperty.call(mergedTtls, dom) && typeof expMs === "number" && expMs > Date.now()) {
            mergedTtls[dom] = expMs;
          }
        }
        domainTtls = mergedTtls;
        saveDomainTtls(domainTtls);
      }
      const pruned = await pruneExpiredDomains();
      if (pruned > 0) {
        const refreshed = await sendNative({ action: "status" });
        if (refreshed?.ok) {
          totalCookies = refreshed.cookieCount ?? 0;
          domainStats = Array.isArray(refreshed.domainStats) ? refreshed.domainStats : [];
        }
      }
    } catch (err) {
      hostReady = false;
      domainStats = [];
      totalCookies = 0;
      el.hostBadge.className = "status-pill err";
      el.setupCard.classList.remove("hidden");
      const msg = String(err?.message || err || "");
      if (/native messaging host|not found|not installed/i.test(msg)) {
        showFeedback("info", t().setupReadyInfo);
      } else {
        showFeedback("err", msg);
      }
    }
    renderAllText();
  }

  el.tabBridgeBtn.addEventListener("click", () => setActiveWorkspaceTab("bridge"));
  el.tabIdorBtn.addEventListener("click", () => setActiveWorkspaceTab("idor"));
  if (el.jumpIdorBtn) {
    el.jumpIdorBtn.addEventListener("click", () => setActiveWorkspaceTab("idor"));
  }

  el.langBtn.addEventListener("click", () => {
    lang = lang === "zh" ? "en" : "zh";
    try {
      window.localStorage.setItem("sessfork_ui_lang", lang);
    } catch (err) {
      console.warn("sessfork lang preference save skipped:", err);
    }
    renderAllText();
  });

  el.rootDomainToggle.addEventListener("change", async () => {
    await refreshSitePermission();
    renderActiveSite();
  });

  el.copyCmdBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(regCommand);
      el.copyCmdBtn.textContent = t().copied;
      setTimeout(() => { el.copyCmdBtn.textContent = t().copyCmd; }, 1500);
    } catch (err) {
      showFeedback("err", `Clipboard unavailable: ${err?.message || err}`);
    }
  });

  el.retryBtn.addEventListener("click", async () => {
    showFeedback("", "");
    await refreshHostStatus();
  });

  el.otherTabsToggle.addEventListener("click", () => {
    const expanded = el.otherTabsToggle.getAttribute("aria-expanded") === "true";
    el.otherTabsToggle.setAttribute("aria-expanded", String(!expanded));
    el.otherTabsBody.classList.toggle("hidden", expanded);
  });

  el.idorCustomToggle.addEventListener("click", () => {
    const expanded = el.idorCustomToggle.getAttribute("aria-expanded") === "true";
    el.idorCustomToggle.setAttribute("aria-expanded", String(!expanded));
    el.idorCustomBody.classList.toggle("hidden", expanded);
  });

  el.syncBtn.addEventListener("click", async () => {
    const domain = targetDomain();
    const includeParent = Boolean(el.rootDomainToggle.checked && rootDomain);
    const ttlSecs = selectedTtlSecs();
    if (!domain || !activeTab) return;
    const origins = buildOriginPatterns(activeTab.url, domain, includeParent);
    el.syncBtn.disabled = true;
    el.syncIcon.classList.add("spin");
    try {
      // Request optional host access as the very first await so Chrome preserves the user gesture.
      if (!sitePermissionGranted && chrome.permissions?.request && origins.length > 0) {
        const granted = await chrome.permissions.request({ origins });
        if (!granted) {
          showFeedback("info", t().permDenied(domain));
          return;
        }
        sitePermissionGranted = true;
        if (!includeParent) idorOriginGranted = true;
      }
      showFeedback("info", t().syncing(domain));
      const resp = await syncOneTab(activeTab, domain, includeParent, ttlSecs);
      recordDomainTtl(resp.domain || domain, ttlSecs);
      showFeedback(
        "ok",
        t().syncedOk(
          resp.domain || domain,
          resp.cookiesSynced ?? 0,
          resp.localStorageKeysSynced ?? 0
        )
      );
      await refreshHostStatus();
    } catch (err) {
      const msg = String(err?.message || err || "Sync failed");
      if (/permission|host access|not allowed/i.test(msg)) {
        sitePermissionGranted = false;
        renderActiveSite();
      }
      showFeedback("err", msg);
    } finally {
      el.syncIcon.classList.remove("spin");
      el.syncBtn.disabled = !hostReady;
    }
  });

  el.clearBtn.addEventListener("click", async () => {
    const domain = targetDomain();
    if (!domain) return;
    el.clearBtn.disabled = true;
    try {
      const resp = await sendNative({ action: "clear", domain });
      if (!resp?.ok) throw new Error(resp?.error || "Clear failed");
      delete domainTtls[domain];
      saveDomainTtls(domainTtls);
      showFeedback("ok", t().clearedSite(domain));
      await refreshHostStatus();
    } catch (err) {
      showFeedback("err", err.message);
    } finally {
      el.clearBtn.disabled = !hostReady;
    }
  });

  el.batchSyncBtn.addEventListener("click", async () => {
    const boxes = Array.from(el.otherTabsList.querySelectorAll("input[type=checkbox]:checked"));
    if (boxes.length === 0) return;
    const ttlSecs = selectedTtlSecs();
    const selectedItems = [];
    const seenOrigins = new Set();
    const allOrigins = [];
    for (const cb of boxes) {
      const tabId = Number(cb.value);
      const item = otherTabs.find((x) => x.tab.id === tabId);
      if (!item) continue;
      selectedItems.push(item);
      for (const pat of buildOriginPatterns(item.tab.url, item.host, false)) {
        if (!seenOrigins.has(pat)) {
          seenOrigins.add(pat);
          allOrigins.push(pat);
        }
      }
    }
    if (selectedItems.length === 0) return;

    el.batchSyncBtn.disabled = true;
    try {
      // Request batch origins as the very first await so Chrome preserves the user gesture.
      if (chrome.permissions?.request && allOrigins.length > 0) {
        const granted = await chrome.permissions.request({ origins: allOrigins });
        if (!granted) {
          showFeedback("info", t().permBatchDenied);
          return;
        }
      }
      let okCount = 0;
      let lastErr = "";
      for (const item of selectedItems) {
        try {
          const resp = await syncOneTab(item.tab, item.host, false, ttlSecs);
          recordDomainTtl(resp.domain || item.host, ttlSecs);
          okCount += 1;
        } catch (err) {
          lastErr = `${item.host}: ${err.message}`;
        }
      }
      if (okCount === selectedItems.length) {
        showFeedback("ok", t().batchDone(okCount, selectedItems.length));
      } else {
        showFeedback("err", `${t().batchDone(okCount, selectedItems.length)} (${lastErr})`);
      }
      await refreshHostStatus();
    } finally {
      updateBatchBtn();
    }
  });

  el.clearAllBtn.addEventListener("click", async () => {
    if (!clearAllTimer) {
      el.clearAllBtn.textContent = t().confirmClearAll;
      el.clearAllBtn.classList.add("confirming");
      clearAllTimer = setTimeout(() => {
        clearAllTimer = null;
        el.clearAllBtn.textContent = t().clearAll;
        el.clearAllBtn.classList.remove("confirming");
      }, 4000);
      return;
    }
    clearTimeout(clearAllTimer);
    clearAllTimer = null;
    try {
      const resp = await sendNative({ action: "clear", all: true });
      if (!resp?.ok) throw new Error(resp?.error || "Clear failed");
      domainTtls = {};
      saveDomainTtls(domainTtls);
      showFeedback("ok", t().clearedAll);
      await refreshHostStatus();
    } catch (err) {
      showFeedback("err", err.message);
    }
  });

  // Layer 1 Pure-Browser Dual-Identity Read-Only IDOR Quick-Check handlers
  el.idorCaptureBtn.addEventListener("click", async () => {
    if (!activeTab || !activeOrigin || !exactHost) return;
    const origins = buildOriginPatterns(activeTab.url, exactHost, false);
    const customPaths = (el.idorCustomPaths?.value || "")
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);

    el.idorCaptureBtn.disabled = true;
    try {
      // Request optional host access as the VERY FIRST await so Chrome keeps the user gesture.
      if (!idorOriginGranted && chrome.permissions?.request && origins.length > 0) {
        const granted = await chrome.permissions.request({ origins });
        if (!granted) {
          showIdorFeedback("info", t().permDenied(exactHost));
          return;
        }
        idorOriginGranted = true;
        if (!el.rootDomainToggle.checked) sitePermissionGranted = true;
      }

      showIdorFeedback("info", t().idorCapturing);
      const disc = await discoverEndpointsInTab(activeTab.id);
      const curOrigin = disc.origin || activeOrigin;
      const { endpoints, supabaseAdvisories } = idorEngine.selectCandidateEndpoints(
        disc.urls,
        disc.pageUrl || activeTab.url,
        curOrigin,
        customPaths
      );
      if (endpoints.length === 0) {
        showIdorFeedback("info", t().idorNoEndpoints);
        return;
      }

      const probeRes = await executeReadOnlyProbeInTab(activeTab.id, curOrigin, endpoints, "identity_a");
      if (probeRes.originMismatch) {
        showIdorFeedback("err", t().idorOriginMismatch(curOrigin, probeRes.currentOrigin));
        return;
      }

      const salt = idorEngine.generateSnapshotSalt();
      const snapshots = [];
      for (const item of probeRes.responses) {
        snapshots.push(await idorEngine.summarizeResponseForSnapshot(item, salt));
      }

      const newSnap = {
        origin: curOrigin,
        host: exactHost,
        salt,
        capturedAt: new Date().toISOString(),
        expiresAt: Date.now() + idorEngine.SNAPSHOT_TTL_MS,
        endpoints,
        snapshots,
        supabaseAdvisories,
        anonPublicUrls: [],
      };
      await saveIdorBaselineToSession(newSnap);
      lastIdorRun = null;
      showIdorFeedback("ok", t().idorCapturedOk(snapshots.length));
      renderIdorPanel();
    } catch (err) {
      const msg = String(err?.message || err || "Capture failed");
      if (/permission|host access|not allowed/i.test(msg)) idorOriginGranted = false;
      showIdorFeedback("err", msg);
    } finally {
      el.idorCaptureBtn.disabled = !Boolean(activeTab && activeOrigin);
    }
  });

  async function handleIdorReplay(mode) {
    if (!activeTab || !activeOrigin || !exactHost) return;
    const origins = buildOriginPatterns(activeTab.url, exactHost, false);
    el.idorReplayAnonBtn.disabled = true;
    el.idorReplayBBtn.disabled = true;
    try {
      // Request optional host access as the VERY FIRST await when needed.
      if (!idorOriginGranted && chrome.permissions?.request && origins.length > 0) {
        const granted = await chrome.permissions.request({ origins });
        if (!granted) {
          showIdorFeedback("info", t().permDenied(exactHost));
          return;
        }
        idorOriginGranted = true;
      }

      const snap = await loadIdorBaselineFromSession();
      if (!snap) {
        showIdorFeedback("info", t().idorExpired);
        renderIdorPanel();
        return;
      }
      if (snap.origin.toLowerCase() !== activeOrigin.toLowerCase()) {
        showIdorFeedback("err", t().idorOriginMismatch(snap.origin, activeOrigin));
        return;
      }

      showIdorFeedback("info", t().idorReplaying(mode));
      const probeRes = await executeReadOnlyProbeInTab(activeTab.id, snap.origin, snap.endpoints, mode);
      if (probeRes.originMismatch) {
        showIdorFeedback("err", t().idorOriginMismatch(snap.origin, probeRes.currentOrigin));
        return;
      }

      const anonPublicSet = new Set(Array.isArray(snap.anonPublicUrls) ? snap.anonPublicUrls : []);
      const byUrl = new Map();
      for (const s of snap.snapshots || []) {
        byUrl.set(s.url, s);
      }

      const findings = [];
      let issueCount = 0;
      for (const rawItem of probeRes.responses) {
        const replaySnap = await idorEngine.summarizeResponseForSnapshot(rawItem, snap.salt);
        const baseSnap = byUrl.get(replaySnap.url);
        const diff = idorEngine.classifyEndpointDiff(
          baseSnap,
          replaySnap,
          mode,
          anonPublicSet.has(replaySnap.url)
        );
        if (mode === "anonymous" && diff.code === "PUBLIC_ENDPOINT") {
          anonPublicSet.add(replaySnap.url);
        }
        if (diff.severity === "CRITICAL" || diff.severity === "HIGH" || diff.severity === "MEDIUM") {
          issueCount += 1;
        }
        findings.push(diff);
      }

      if (mode === "anonymous") {
        snap.anonPublicUrls = Array.from(anonPublicSet);
        await saveIdorBaselineToSession(snap);
      }

      lastIdorRun = {
        origin: snap.origin,
        host: snap.host,
        mode,
        generatedAt: new Date().toISOString(),
        findings,
        supabaseAdvisories: snap.supabaseAdvisories || [],
      };
      showIdorFeedback(issueCount > 0 ? "err" : "ok", t().idorReplayDone(issueCount));
      renderIdorPanel();
    } catch (err) {
      showIdorFeedback("err", String(err?.message || err || "Replay failed"));
    } finally {
      const canReplay = Boolean(activeTab && activeOrigin && idorBaseline);
      el.idorReplayAnonBtn.disabled = !canReplay;
      el.idorReplayBBtn.disabled = !canReplay;
    }
  }

  el.idorReplayAnonBtn.addEventListener("click", () => handleIdorReplay("anonymous"));
  el.idorReplayBBtn.addEventListener("click", () => handleIdorReplay("identity_b"));

  el.idorWipeBtn.addEventListener("click", async () => {
    await saveIdorBaselineToSession(null);
    lastIdorRun = null;
    showIdorFeedback("ok", t().idorWiped);
    renderIdorPanel();
  });

  el.idorDownloadBtn.addEventListener("click", () => {
    if (!lastIdorRun) return;
    const htmlStr = idorEngine.buildIdorHtmlReport(lastIdorRun, lang);
    const blob = new Blob([htmlStr], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const dateTag = new Date().toISOString().slice(0, 10).replace(/-/g, "");
    const safeHost = (lastIdorRun.host || "site").replace(/[^a-zA-Z0-9.-]/g, "_");
    const a = document.createElement("a");
    a.href = url;
    a.download = `sessfork-idor-check-${safeHost}-${dateTag}.html`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  });

  setInterval(() => {
    if (hostReady) {
      pruneExpiredDomains().then((pruned) => {
        if (pruned > 0) refreshHostStatus();
        else renderSessionsList();
      });
    }
    if (idorBaseline && idorBaseline.expiresAt <= Date.now()) {
      saveIdorBaselineToSession(null).then(() => {
        showIdorFeedback("info", t().idorExpired);
        renderIdorPanel();
      });
    }
  }, 15000);

  await loadTabs();
  await loadIdorBaselineFromSession();
  await refreshHostStatus();

  try {
    const savedTab = window.localStorage.getItem("sessfork_ui_tab");
    if (savedTab === "idor") setActiveWorkspaceTab("idor");
  } catch (err) {
    console.warn("sessfork active tab restore skipped:", err);
  }
});
