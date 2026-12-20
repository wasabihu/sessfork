/* ============================================================================
 * FROZEN MODULE — RFC-001 §4 (Freeze & Isolate)
 * Maintenance boundary: Feature-frozen pending extraction out of the official
 * Session Bridge extension in v0.9.x/v1.0. P0/P1 security fixes and
 * `tests/test_idor_engine.py` regression maintenance ONLY — no new IDOR rules.
 * ============================================================================ */
"use strict";

const MAX_IDOR_ENDPOINTS = 15;
const SNAPSHOT_TTL_MS = 15 * 60 * 1000;
const MAX_JSON_BYTES_TO_PARSE = 512 * 1024;
const MAX_JSON_KEYS = 60;
const MAX_JSON_DEPTH = 3;
const MAX_RAW_IDENTIFIERS = 200;
const MAX_FINGERPRINTS = 150;

const DISALLOWED_GET_PATH_RE =
  /\/(?:logout|log-out|signout|sign-out|delete|remove|revoke|unsubscribe|verify-email|confirm-email|confirm|oauth\/callback|auth\/callback)(?:\/|$|\?)/i;
const STATIC_EXT_RE =
  /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|wav)$/i;
const STATIC_PATH_RE =
  /\/(?:_next\/static|_nuxt|static\/chunks|assets|__vite|sockjs-node|hot-update|favicon)/i;
const SENSITIVE_PATH_RE =
  /\/(?:invoice|invoices|billing|order|orders|export|download|org|orgs|organization|workspace|tenant|team|member|members|user|users|account|profile|admin|settings|project|projects|secret|secrets|token|key|keys|customer|customers|report|reports|document|documents)\b/i;
const RESOURCE_ID_RE =
  /(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\/(?:[a-z]{2,5}_[a-zA-Z0-9]{4,}|[0-9]{2,}|[a-zA-Z0-9_-]{12,})(?:\/|$|\?)|[?&](?:id|org_?id|tenant_?id|workspace_?id|user_?id|account_?id|invoice_?id|project_?id)=[^&]+)/i;
const SENSITIVE_KEY_RE =
  /email|phone|address|ssn|billing|invoice|stripe|token|secret|password|api_?key|role|org_?id|tenant_?id|owner_?id|workspace_?id/i;
const ID_KEY_RE =
  /^(?:id|uuid|email|slug|org_?id|tenant_?id|workspace_?id|user_?id|account_?id|owner_?id|customer_?id|invoice_?id|project_?id)$/i;

const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const LOGIN_PATH_RE = /\/(?:login|signin|sign-in|auth|sso|oauth)(?:\/|$|\?)/i;

function isCandidateEndpointUrl(rawUrl, pageOrigin) {
  if (!rawUrl || typeof rawUrl !== "string") return null;
  let parsed;
  try {
    parsed = new URL(rawUrl.trim(), pageOrigin);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  if (parsed.origin !== pageOrigin) return null;
  const pathAndSearch = `${parsed.pathname}${parsed.search}`;
  if (DISALLOWED_GET_PATH_RE.test(pathAndSearch)) return null;
  if (STATIC_EXT_RE.test(parsed.pathname)) return null;
  if (STATIC_PATH_RE.test(parsed.pathname)) return null;
  parsed.hash = "";
  return parsed.toString();
}

function isSupabaseRestUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  try {
    const parsed = new URL(rawUrl.trim());
    return (
      (parsed.protocol === "https:" || parsed.protocol === "http:") &&
      parsed.hostname.toLowerCase().endsWith(".supabase.co") &&
      parsed.pathname.includes("/rest/v1/")
    );
  } catch {
    return false;
  }
}

function redactSupabaseRestUrl(rawUrl) {
  const parsed = new URL(rawUrl.trim());
  return `${parsed.origin}${parsed.pathname}`;
}

function hasSensitivePathOrId(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    const target = `${parsed.pathname}${parsed.search}`;
    return SENSITIVE_PATH_RE.test(target) || RESOURCE_ID_RE.test(target);
  } catch {
    return SENSITIVE_PATH_RE.test(rawUrl) || RESOURCE_ID_RE.test(rawUrl);
  }
}

function selectCandidateEndpoints(rawUrls, pageUrl, pageOrigin, customPaths = []) {
  const customList = [];
  const seen = new Set();
  const supabaseSeen = new Set();
  const supabaseAdvisories = [];

  for (const entry of Array.isArray(customPaths) ? customPaths : []) {
    const trimmed = String(entry || "").trim();
    if (!trimmed) continue;
    const norm = isCandidateEndpointUrl(trimmed, pageOrigin);
    if (norm && !seen.has(norm)) {
      seen.add(norm);
      customList.push(norm);
    }
  }

  const prioritized = [];
  const secondary = [];
  const allRaw = Array.isArray(rawUrls) ? rawUrls : [];
  for (const raw of allRaw) {
    if (isSupabaseRestUrl(raw)) {
      const redacted = redactSupabaseRestUrl(raw);
      if (!supabaseSeen.has(redacted)) {
        supabaseSeen.add(redacted);
        supabaseAdvisories.push(redacted);
      }
      continue;
    }
    const norm = isCandidateEndpointUrl(raw, pageOrigin);
    if (!norm || seen.has(norm)) continue;
    seen.add(norm);
    if (hasSensitivePathOrId(norm)) {
      prioritized.push(norm);
    } else {
      secondary.push(norm);
    }
  }

  const normPage = isCandidateEndpointUrl(pageUrl, pageOrigin);
  if (normPage && !seen.has(normPage)) {
    seen.add(normPage);
    if (hasSensitivePathOrId(normPage)) {
      prioritized.push(normPage);
    } else {
      secondary.push(normPage);
    }
  }

  const endpoints = [...customList, ...prioritized, ...secondary].slice(0, MAX_IDOR_ENDPOINTS);
  return { endpoints, supabaseAdvisories };
}

function generateSnapshotSalt() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text || ""));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

const SENSITIVE_QUERY_PARAM_RE =
  /([?&])(token|access_token|refresh_token|id_token|auth|auth_token|api_key|apikey|key|secret|client_secret|password|passwd|pwd|code|session|session_id|sid|jwt|sig|signature|private_token|x-amz-security-token|x-amz-signature|x-api-key)=([^&#\s"'<>]+)/gi;

function scrubSensitiveText(text) {
  return String(text || "")
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, "[REDACTED_JWT]")
    .replace(/\b(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9_]{8,})\b/g, "[REDACTED_KEY]")
    .replace(/\b(?:sk-(?:proj-|ant-)[A-Za-z0-9_-]{16,}|(?:sk_live|sk_test|pk_live|rk_live|whsec|creem|sbp|ntn|glpat)[_-][A-Za-z0-9_-]{8,})\b/g, "[REDACTED_KEY]")
    .replace(/\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|hf_[A-Za-z0-9]{16,})\b/g, "[REDACTED_KEY]")
    .replace(/\b(?:AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b/g, "[REDACTED_KEY]")
    .replace(/\bBearer\s+[A-Za-z0-9._-]{12,}/gi, "Bearer [REDACTED_TOKEN]")
    .replace(/(https?:\/\/)([^/\s@]+)@/gi, "$1[REDACTED_CRED]@")
    .replace(SENSITIVE_QUERY_PARAM_RE, "$1$2=[REDACTED_PARAM]")
    .replace(EMAIL_RE, "[REDACTED_EMAIL]");
}

function redactUrlForDisplay(rawUrl) {
  return scrubSensitiveText(String(rawUrl || ""));
}

function extractJsonMetadata(bodyText) {
  const out = {
    isJson: false,
    keyPaths: [],
    hasSensitiveKeys: false,
    rawIdentifiers: [],
  };
  if (!bodyText || typeof bodyText !== "string") return out;
  const trimmed = bodyText.trim();
  const idSet = new Set();

  const pushIdentifier = (val) => {
    if (idSet.size >= MAX_RAW_IDENTIFIERS) return;
    const s = String(val ?? "").trim();
    if (!s || s.length > 200) return;
    idSet.add(s);
  };

  if (trimmed.length <= MAX_JSON_BYTES_TO_PARSE && (trimmed.startsWith("{") || trimmed.startsWith("["))) {
    try {
      const parsed = JSON.parse(trimmed);
      out.isJson = true;
      const keySet = new Set();

      const walk = (node, prefix, depth) => {
        if (!node || depth > MAX_JSON_DEPTH) return;
        if (Array.isArray(node)) {
          const nextPrefix = prefix ? `${prefix}[]` : "[]";
          if (keySet.size < MAX_JSON_KEYS) keySet.add(nextPrefix);
          const limit = Math.min(node.length, 25);
          for (let i = 0; i < limit; i += 1) {
            walk(node[i], nextPrefix, depth + 1);
          }
          return;
        }
        if (typeof node === "object") {
          for (const [k, v] of Object.entries(node)) {
            const path = prefix ? `${prefix}.${k}` : k;
            if (keySet.size < MAX_JSON_KEYS) keySet.add(path);
            if (SENSITIVE_KEY_RE.test(k)) out.hasSensitiveKeys = true;
            if (ID_KEY_RE.test(k) && (typeof v === "string" || typeof v === "number")) {
              const vs = String(v).trim();
              if (vs && vs !== "0" && vs !== "true" && vs !== "false") {
                pushIdentifier(vs);
              }
            }
            walk(v, path, depth + 1);
          }
        }
      };

      walk(parsed, "", 0);
      out.keyPaths = Array.from(keySet);
    } catch {
      out.isJson = false;
    }
  }

  for (const m of trimmed.matchAll(UUID_RE)) {
    pushIdentifier(m[0]);
    if (idSet.size >= MAX_RAW_IDENTIFIERS) break;
  }
  for (const m of trimmed.matchAll(EMAIL_RE)) {
    pushIdentifier(m[0]);
    if (idSet.size >= MAX_RAW_IDENTIFIERS) break;
  }

  out.rawIdentifiers = Array.from(idSet);
  return out;
}

function detectLoginOrShellHtml(meta, bodyText, finalUrl) {
  let finalUrlPath = "";
  let pathLogin = false;
  if (finalUrl) {
    try {
      const parsed = new URL(finalUrl);
      finalUrlPath = parsed.pathname;
      pathLogin = LOGIN_PATH_RE.test(`${parsed.pathname}${parsed.search}`);
    } catch {
      finalUrlPath = "";
    }
  }
  const text = String(bodyText || "");
  if (meta && meta.isJson) {
    return { isLoginGate: pathLogin, isSpaShell: false, finalUrlPath };
  }
  const hasPasswordForm = /<input[^>]+type=["']?password["']?/i.test(text) || /<form[^>]+(?:login|signin|sign-in)/i.test(text);
  const stripped = text
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  const hasSpaMount = /<div[^>]+id=["'](?:root|__next|app|__nuxt)["'][^>]*>/i.test(text);
  const isSpaShell = Boolean(hasSpaMount && stripped.length < 400);
  const isLoginGate = Boolean(pathLogin || hasPasswordForm);
  return { isLoginGate, isSpaShell, finalUrlPath };
}

function normalizeBodyForHash(bodyText, contentType) {
  const text = String(bodyText || "").trim();
  if (!text) return "";
  if (text.length <= MAX_JSON_BYTES_TO_PARSE && (String(contentType || "").includes("json") || text.startsWith("{") || text.startsWith("["))) {
    try {
      return JSON.stringify(JSON.parse(text));
    } catch {
      return text;
    }
  }
  return text;
}

async function summarizeResponseForSnapshot(rawResp, salt) {
  const r = rawResp || {};
  const bodyText = typeof r.bodyText === "string" ? r.bodyText : "";
  const contentType = String(r.contentType || "");
  const meta = extractJsonMetadata(bodyText);
  const htmlFlags = detectLoginOrShellHtml(meta, bodyText, r.finalUrl || r.url || "");
  const normalized = normalizeBodyForHash(bodyText, contentType);
  const bodySha256 = normalized ? await sha256Hex(normalized) : "";

  const fpSet = new Set();
  const s = String(salt || "");
  for (const ident of meta.rawIdentifiers) {
    if (fpSet.size >= MAX_FINGERPRINTS) break;
    const h = await sha256Hex(`${s}:${ident.toLowerCase()}`);
    fpSet.add(h.slice(0, 16));
  }

  return {
    url: redactUrlForDisplay(r.url || ""),
    method: "GET",
    authMode: String(r.authMode || "cookie"),
    status: Number.isFinite(Number(r.status)) ? Number(r.status) : 0,
    redirected: Boolean(r.redirected),
    finalUrlPath: htmlFlags.finalUrlPath,
    contentType,
    bodyLength: bodyText.length,
    bodySha256,
    isJson: meta.isJson,
    keyPaths: meta.keyPaths,
    hasSensitiveKeys: meta.hasSensitiveKeys,
    isLoginGate: htmlFlags.isLoginGate,
    isSpaShell: htmlFlags.isSpaShell,
    fingerprints: Array.from(fpSet).sort(),
    error: r.error ? scrubSensitiveText(String(r.error)) : null,
  };
}

function classifyEndpointDiff(baselineA, replayB, mode, anonWasPublic = false) {
  const a = baselineA || {};
  const b = replayB || {};
  const url = a.url || b.url || "";

  const setA = new Set(Array.isArray(a.fingerprints) ? a.fingerprints : []);
  const setB = Array.isArray(b.fingerprints) ? b.fingerprints : [];
  let sharedCount = 0;
  for (const fp of setB) {
    if (setA.has(fp)) sharedCount += 1;
  }
  const overlapRatio = setA.size > 0 ? sharedCount / setA.size : 0;
  const sameHash = Boolean(a.bodySha256 && b.bodySha256 && a.bodySha256 === b.bodySha256);

  const make = (severity, code, labelEn, labelZh, detailEn, detailZh) => ({
    url,
    severity,
    code,
    baselineStatus: a.status || 0,
    replayStatus: b.status || 0,
    baselineLen: a.bodyLength || 0,
    replayLen: b.bodyLength || 0,
    sharedCount,
    overlapRatio,
    labelEn,
    labelZh,
    detailEn,
    detailZh,
  });

  if (a.error || a.status < 200 || a.status >= 300) {
    return make(
      "INFO",
      "BASELINE_NON_2XX",
      "Baseline not 2xx",
      "基线非 2xx",
      `Identity A returned HTTP ${a.status || "ERR"}; cannot compare.`,
      `身份 A 返回 HTTP ${a.status || "ERR"}，跳过差异对比。`
    );
  }
  if (a.isLoginGate || a.isSpaShell) {
    return make(
      "INFO",
      "SPA_SHELL_ONLY",
      "App shell / login HTML",
      "前端外壳 / 登录页",
      "Response is an HTML shell or login page rather than protected data.",
      "响应为前端 SPA 外壳或登录页 HTML，不构成越权数据。"
    );
  }
  if (b.error || b.status >= 500 || b.status === 0) {
    return make(
      "INFO",
      "REPLAY_ERROR",
      "Replay error",
      "重放异常",
      `Replay returned ${b.error || `HTTP ${b.status}`}.`,
      `重放返回异常：${b.error || `HTTP ${b.status}`}。`
    );
  }
  if (b.status === 401 || b.status === 403 || b.status === 404 || b.isLoginGate) {
    return make(
      "PASS",
      "ACCESS_BLOCKED",
      "Blocked properly",
      "权限拦截正常",
      `Replay denied with HTTP ${b.status}${b.isLoginGate ? " (login gate)" : ""}.`,
      `重放被拒绝（HTTP ${b.status}${b.isLoginGate ? " / 登录拦截" : ""}）。`
    );
  }

  const isSensitive = Boolean(hasSensitivePathOrId(url) || a.hasSensitiveKeys);
  if (b.status >= 200 && b.status < 300) {
    if (mode === "anonymous") {
      if ((sameHash && (a.bodyLength || 0) > 20) || (sharedCount > 0 && overlapRatio >= 0.5)) {
        if (isSensitive) {
          return make(
            "CRITICAL",
            "UNAUTH_DATA_LEAK",
            "Unauthenticated data leak",
            "未登录直接泄露",
            `Anonymous GET returned HTTP ${b.status} matching Identity A's sensitive payload (${sharedCount} shared fingerprints).`,
            `匿名 GET 返回 HTTP ${b.status}，且与身份 A 的敏感响应高度一致（重合指纹 ${sharedCount} 个）。`
          );
        }
        return make(
          "INFO",
          "PUBLIC_ENDPOINT",
          "Public endpoint",
          "公开只读接口",
          `Anonymous GET matched non-sensitive HTTP ${b.status} response; suppressed from Identity B IDOR alerts.`,
          `匿名请求与登录态返回相同非敏感内容，已自动排除误报。`
        );
      }
      return make(
        "PASS",
        "UNAUTH_SCOPED",
        "Anonymous scoped",
        "匿名未见越权",
        "Anonymous GET did not return Identity A's protected content.",
        "匿名 GET 未返回身份 A 的受保护数据。"
      );
    }

    if (anonWasPublic) {
      return make(
        "INFO",
        "PUBLIC_ENDPOINT",
        "Public endpoint",
        "公开只读接口",
        "Marked public during anonymous check; verify manually if access should be restricted.",
        "已在匿名核验阶段识别为公开接口；若预期不应公开请人工复核。"
      );
    }
    if (sameHash && (a.bodyLength || 0) > 20) {
      if (isSensitive || (Array.isArray(a.fingerprints) && a.fingerprints.length > 0)) {
        return make(
          "HIGH",
          "IDOR_EXACT_MATCH",
          "Suspected cross-tenant IDOR",
          "疑似跨租户越权",
          `Identity B GET returned HTTP ${b.status} with an identical payload hash to Identity A (${b.bodyLength} bytes).`,
          `身份 B 请求返回 HTTP ${b.status}，响应体哈希与身份 A 完全一致（${b.bodyLength} 字节）。`
        );
      }
      return make(
        "MEDIUM",
        "SHARED_STATIC_200",
        "Identical 200 response",
        "相同 200 响应",
        "Identity B received identical 200 payload with no sensitive key markers; confirm whether shared config is intentional.",
        "身份 B 收到相同的 200 响应且未发现敏感字段，请确认是否为公共配置。"
      );
    }
    if (sharedCount > 0) {
      if (overlapRatio >= 0.3 || isSensitive) {
        return make(
          "HIGH",
          "IDOR_RECORD_OVERLAP",
          "Shared record fingerprints",
          "疑似数据指纹重合",
          `Identity B response shared ${sharedCount} hashed record ID(s) (${Math.round(overlapRatio * 100)}%) with Identity A.`,
          `身份 B 响应包含 ${sharedCount} 个与身份 A 一致的脱敏记录指纹（重合度 ${Math.round(overlapRatio * 100)}%）。`
        );
      }
      return make(
        "MEDIUM",
        "PARTIAL_OVERLAP",
        "Partial fingerprint overlap",
        "部分指纹重合",
        `Identity B shared ${sharedCount} hashed token(s) (${Math.round(overlapRatio * 100)}%) with Identity A.`,
        `身份 B 存在 ${sharedCount} 个脱敏指纹重合（${Math.round(overlapRatio * 100)}%），建议确认是否属于共享实体。`
      );
    }
    return make(
      "PASS",
      "TENANT_SCOPED",
      "Tenant scoped",
      "租户隔离正常",
      "Identity B received distinct data with 0 overlapping fingerprints.",
      "身份 B 返回了自身独立数据，记录指纹重合数为 0。"
    );
  }

  return make(
    "INFO",
    "OTHER_STATUS",
    `HTTP ${b.status}`,
    `状态 HTTP ${b.status}`,
    `Replay returned non-2xx HTTP ${b.status}.`,
    `重放返回非 2xx 状态 HTTP ${b.status}。`
  );
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function buildIdorHtmlReport(report, lang = "en") {
  const r = report || {};
  const isZh = lang === "zh";
  const findings = Array.isArray(r.findings) ? r.findings : [];
  const advisories = Array.isArray(r.supabaseAdvisories) ? r.supabaseAdvisories : [];
  const originSafe = escapeHtml(scrubSensitiveText(r.origin || ""));
  const modeLabel =
    r.mode === "anonymous"
      ? (isZh ? "匿名对比（credentials: omit）" : "Anonymous Replay (credentials: omit)")
      : (isZh ? "双身份对比（身份 A vs 身份 B）" : "Dual-Identity Replay (Identity A vs Identity B)");
  const ts = escapeHtml(r.generatedAt || new Date().toISOString());

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, PASS: 0, INFO: 0 };
  for (const f of findings) {
    if (Object.prototype.hasOwnProperty.call(counts, f.severity)) {
      counts[f.severity] += 1;
    }
  }

  const rowsHtml = findings
    .map((f) => {
      const sev = escapeHtml(f.severity || "INFO");
      const urlClean = escapeHtml(scrubSensitiveText(f.url || ""));
      const label = escapeHtml(isZh ? f.labelZh || f.labelEn : f.labelEn);
      const detail = escapeHtml(scrubSensitiveText(isZh ? f.detailZh || f.detailEn : f.detailEn));
      const statusPair = `${escapeHtml(f.baselineStatus)} &rarr; ${escapeHtml(f.replayStatus)}`;
      return `<tr>
        <td><span class="sev sev-${sev.toLowerCase()}">${sev}</span></td>
        <td class="mono url-cell">${urlClean}</td>
        <td class="mono num">${statusPair}</td>
        <td class="mono num">${escapeHtml(f.sharedCount || 0)}</td>
        <td><strong>${label}</strong><div class="sub">${detail}</div></td>
      </tr>`;
    })
    .join("\n");

  const advHtml = advisories.length
    ? `<section class="panel">
        <h2>${isZh ? "跨源 Supabase REST 提示（未执行重放）" : "Cross-Origin Supabase REST Endpoints Detected (Not Replayed)"}</h2>
        <p class="sub">${isZh
          ? "检测到前端直接请求第三方 *.supabase.co REST 接口。纯浏览器只读快检默认严禁跨源重放；请核查非管理员双账号的 PostgreSQL RLS 策略，或预约深度白盒审计。"
          : "Detected direct *.supabase.co/rest/v1/* calls. Cross-origin endpoints are never replayed automatically; verify authenticated RLS policies with two non-admin workspaces."}</p>
        <ul>${advisories.map((u) => `<li class="mono">${escapeHtml(scrubSensitiveText(u))}</li>`).join("")}</ul>
      </section>`
    : "";

  const scopeRows = isZh
    ? [
        ["已检测", `同源只读 GET 端点数：${findings.length} 个；匿名或身份 B 返回状态与脱敏指纹重合度对比`],
        ["未覆盖（需人工白盒）", "POST/PUT/PATCH/DELETE 写操作、Next.js Server Actions、Stripe/Creem Webhook 签名与竞态、PostgreSQL RLS 源码、密钥泄露扫描"],
      ]
    : [
        ["Tested", `${findings.length} same-origin GET endpoint(s); HTTP status & salted SHA-256 record fingerprint overlap`],
        ["Not Tested (Requires White-Box Audit)", "Mutating POST/PUT/DELETE routes, Server Actions, Stripe/Creem webhooks, SQL/RLS rules, secret bundle leaks"],
      ];

  const titleText = isZh
    ? `sessfork 只读越权快检报告 · ${originSafe}`
    : `sessfork Read-Only IDOR Quick-Check Report · ${originSafe}`;

  return `<!doctype html>
<html lang="${isZh ? "zh-CN" : "en"}" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="x-dns-prefetch-control" content="off">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
  <title>${titleText}</title>
  <style>
    :root {
      color-scheme: dark light;
      --bg: #0b1120;
      --surface: #131c31;
      --border: #23304a;
      --fg: #f4f3fa;
      --muted: rgba(244, 243, 250, 0.72);
      --accent: #10b981;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #f59e0b;
      --pass: #22c55e;
      --info: #38bdf8;
    }
    html[data-theme="light"] {
      --bg: #f8fafc;
      --surface: #ffffff;
      --border: #cbd5e1;
      --fg: #181c2e;
      --muted: rgba(24, 28, 46, 0.68);
      --accent: #0f766e;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 28px 20px 56px;
      background: var(--bg);
      color: var(--fg);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei UI", system-ui, sans-serif;
      font-size: 14px;
      line-height: 1.55;
    }
    .wrap { max-width: 1020px; margin: 0 auto; }
    .hdr { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 20px; padding-bottom: 16px; border-bottom: 1px solid var(--border); }
    h1 { margin: 0 0 4px; font-size: 22px; }
    h2 { margin: 0 0 10px; font-size: 16px; }
    .meta { color: var(--muted); font-size: 13px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
    .num { font-variant-numeric: tabular-nums; white-space: nowrap; }
    .theme-btn {
      background: var(--surface); color: var(--fg); border: 1px solid var(--border);
      border-radius: 8px; padding: 7px 12px; font-size: 13px; font-weight: 600; cursor: pointer;
    }
    .theme-btn:focus-visible, a:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; margin-bottom: 18px; }
    .stat { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
    .stat-k { font-size: 11.5px; color: var(--muted); font-weight: 600; }
    .stat-v { font-size: 24px; font-weight: 700; margin-top: 2px; font-variant-numeric: tabular-nums; }
    .panel { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin-bottom: 16px; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { font-size: 12px; color: var(--muted); font-weight: 600; white-space: nowrap; }
    .url-cell { max-width: 320px; word-break: break-all; }
    .sub { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
    .sev { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
    .sev-critical { background: rgba(239,68,68,.16); color: var(--critical); }
    .sev-high { background: rgba(249,115,22,.16); color: var(--high); }
    .sev-medium { background: rgba(245,158,11,.16); color: var(--medium); }
    .sev-pass { background: rgba(34,197,94,.16); color: var(--pass); }
    .sev-info { background: rgba(56,189,248,.16); color: var(--info); }
    .cta-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px; }
    .cta { display: inline-block; padding: 9px 14px; border-radius: 8px; background: var(--accent); color: #ffffff; text-decoration: none; font-weight: 600; font-size: 13px; }
    .cta-sec { background: transparent; color: var(--fg); border: 1px solid var(--border); }
  </style>
</head>
<body>
  <main class="wrap">
    <header class="hdr">
      <div>
        <h1>${titleText}</h1>
        <div class="meta">${escapeHtml(modeLabel)} · ${ts} · ${isZh ? "零原始 PII / 零云端上传" : "Zero Raw PII · 100% Local"}</div>
      </div>
      <button id="themeToggle" class="theme-btn" type="button">${isZh ? "切换浅色/深色" : "Toggle Light / Dark"}</button>
    </header>

    <section class="stats" aria-label="Summary counts">
      <div class="stat"><div class="stat-k">CRITICAL</div><div class="stat-v" style="color:var(--critical)">${counts.CRITICAL}</div></div>
      <div class="stat"><div class="stat-k">HIGH</div><div class="stat-v" style="color:var(--high)">${counts.HIGH}</div></div>
      <div class="stat"><div class="stat-k">MEDIUM</div><div class="stat-v" style="color:var(--medium)">${counts.MEDIUM}</div></div>
      <div class="stat"><div class="stat-k">PASS</div><div class="stat-v" style="color:var(--pass)">${counts.PASS}</div></div>
      <div class="stat"><div class="stat-k">INFO</div><div class="stat-v" style="color:var(--info)">${counts.INFO}</div></div>
    </section>

    <section class="panel">
      <h2>${isZh ? "接口越权对比明细（仅同源只读 GET）" : "Endpoint Diff Results (Same-Origin GET Only)"}</h2>
      <table>
        <thead>
          <tr>
            <th>${isZh ? "级别" : "Severity"}</th>
            <th>${isZh ? "同源接口" : "Endpoint"}</th>
            <th>A &rarr; B</th>
            <th>${isZh ? "指纹重合" : "Overlap"}</th>
            <th>${isZh ? "结论说明" : "Verdict"}</th>
          </tr>
        </thead>
        <tbody>${rowsHtml || `<tr><td colspan="5" class="sub">${isZh ? "无候选接口结果。" : "No candidate endpoints captured."}</td></tr>`}</tbody>
      </table>
    </section>

    ${advHtml}

    <section class="panel">
      <h2>${isZh ? "已检边界 vs. 未检盲区（不夸大覆盖度）" : "Tested vs. Not Tested Scope Matrix"}</h2>
      <table>
        <tbody>
          ${scopeRows.map(([k, v]) => `<tr><th style="width:210px">${escapeHtml(k)}</th><td>${escapeHtml(v)}</td></tr>`).join("")}
        </tbody>
      </table>
      <div class="cta-row">
        <a class="cta" href="https://wasabihu.github.io/blog/audit/" target="_blank" rel="noopener noreferrer">${isZh ? "预约 48h 异步白盒安全快检 ($199 / ¥1,299 起)" : "Start 48h Async White-Box Security Check ($199)"}</a>
        <a class="cta cta-sec" href="https://zeroink.tidyuse.com/sanitize/" target="_blank" rel="noopener noreferrer">${isZh ? "ZeroInk 浏览器本地日志/HAR 脱敏器" : "Scrub HAR / Logs Locally with ZeroInk"}</a>
      </div>
    </section>
  </main>
  <script>
    document.getElementById("themeToggle").addEventListener("click", function () {
      var cur = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", cur);
    });
  </script>
</body>
</html>`;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    MAX_IDOR_ENDPOINTS,
    SNAPSHOT_TTL_MS,
    isCandidateEndpointUrl,
    isSupabaseRestUrl,
    redactSupabaseRestUrl,
    hasSensitivePathOrId,
    selectCandidateEndpoints,
    generateSnapshotSalt,
    sha256Hex,
    scrubSensitiveText,
    redactUrlForDisplay,
    extractJsonMetadata,
    detectLoginOrShellHtml,
    summarizeResponseForSnapshot,
    classifyEndpointDiff,
    escapeHtml,
    buildIdorHtmlReport,
  };
}
