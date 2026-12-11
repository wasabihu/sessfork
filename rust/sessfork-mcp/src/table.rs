use serde_json::Value;
use std::collections::HashMap;

pub fn build_extract_table_expression(
    selector: Option<&str>,
    table_index: usize,
    filter_text: Option<&str>,
    max_rows: usize,
) -> Result<String, String> {
    let sel_json = match selector.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            serde_json::to_string(s).map_err(|e| format!("Invalid selector encoding: {}", e))?
        }
        None => "null".to_string(),
    };
    let filter_json = match filter_text.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => serde_json::to_string(&s.to_lowercase())
            .map_err(|e| format!("Invalid filterText encoding: {}", e))?,
        None => "null".to_string(),
    };

    Ok(format!(
        r##"(() => {{
  const scopeSel = {sel_json};
  const tableIdx = {table_index};
  const filterLow = {filter_json};
  const maxRows = {max_rows};

  function clean(s) {{
    return String(s || "").replace(/[\uE000-\uF8FF]/g, " ").replace(/\s+/g, " ").trim();
  }}
  function isHiddenEl(el) {{
    if (!el || el.hidden) return true;
    const ah = el.getAttribute && el.getAttribute("aria-hidden");
    if (ah === "true") return true;
    const st = el.style;
    if (st && (st.display === "none" || st.visibility === "hidden")) return true;
    return false;
  }}
  function cssEscape(val) {{
    if (typeof CSS !== "undefined" && typeof CSS.escape === "function") return CSS.escape(val);
    return String(val).replace(/[^a-zA-Z0-9_-]/g, (c) => "\\" + c);
  }}
  function isUnique(sel) {{
    try {{ return document.querySelectorAll(sel).length === 1; }} catch (_) {{ return false; }}
  }}
  function buildUniqueSelector(el) {{
    if (!el || el.nodeType !== 1) return "";
    if (el.id) {{
      const s = "#" + cssEscape(el.id);
      if (isUnique(s)) return s;
    }}
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && cur !== document.documentElement) {{
      let seg = String(cur.tagName || "").toLowerCase();
      if (cur.id) {{
        const anc = "#" + cssEscape(cur.id) + (parts.length ? (" > " + parts.join(" > ")) : "");
        if (isUnique(anc)) return anc;
      }}
      if (cur.parentElement) {{
        let idx = 1;
        let sib = cur.previousElementSibling;
        while (sib) {{
          if (sib.tagName === cur.tagName) idx++;
          sib = sib.previousElementSibling;
        }}
        seg += ":nth-of-type(" + idx + ")";
      }}
      parts.unshift(seg);
      const cand = parts.join(" > ");
      if (isUnique(cand)) return cand;
      cur = cur.parentElement;
    }}
    return parts.join(" > ");
  }}

  const root = scopeSel ? document.querySelector(scopeSel) : (document.body || document.documentElement);
  if (!root) {{
    return {{ ok: false, error: scopeSel ? ("No element matched CSS selector: " + scopeSel) : "Document has no body" }};
  }}

  let tables = [];
  if (root.matches && root.matches('table, [role="table"], [role="grid"]')) {{
    tables = [root];
  }} else {{
    tables = Array.from(root.querySelectorAll('table, [role="table"], [role="grid"]')).filter((t) => !isHiddenEl(t));
  }}

  if (!tables.length) {{
    return {{ ok: false, error: "No visible table or grid found on page" }};
  }}
  if (tableIdx >= tables.length) {{
    return {{ ok: false, error: "tableIndex " + tableIdx + " out of range (" + tables.length + " table(s) found)" }};
  }}

  const tbl = tables[tableIdx];
  const isNative = String(tbl.tagName || "").toUpperCase() === "TABLE";
  let headers = [];
  const rawRows = [];

  if (isNative) {{
    const headRow = tbl.querySelector("thead tr");
    if (headRow) {{
      headers = Array.from(headRow.children)
        .filter((c) => !isHiddenEl(c) && (c.tagName === "TH" || c.tagName === "TD"))
        .map((c) => clean(c.innerText || c.textContent).slice(0, 60));
    }}
    const trs = Array.from(tbl.querySelectorAll("tr")).filter((tr) => !isHiddenEl(tr) && tr.closest("table") === tbl);
    trs.forEach((tr, idx) => {{
      if (headRow && tr === headRow) return;
      const cells = Array.from(tr.children).filter((c) => !isHiddenEl(c) && (c.tagName === "TH" || c.tagName === "TD"));
      if (!cells.length) return;
      if (idx === 0 && !headers.length && cells.every((c) => c.tagName === "TH")) {{
        headers = cells.map((c) => clean(c.innerText || c.textContent).slice(0, 60));
        return;
      }}
      rawRows.push(cells);
    }});
  }} else {{
    const allRows = Array.from(tbl.querySelectorAll('[role="row"]')).filter((r) => !isHiddenEl(r));
    allRows.forEach((r, idx) => {{
      const colHdrs = Array.from(r.querySelectorAll('[role="columnheader"]')).filter((c) => !isHiddenEl(c));
      if (idx === 0 && colHdrs.length) {{
        headers = colHdrs.map((c) => clean(c.innerText || c.textContent).slice(0, 60));
        return;
      }}
      const cells = Array.from(r.querySelectorAll('[role="cell"], [role="gridcell"], [role="rowheader"]')).filter((c) => !isHiddenEl(c));
      if (cells.length) rawRows.push(cells);
    }});
  }}

  function extractCell(cell) {{
    const actions = [];
    const ctrls = Array.from(cell.querySelectorAll('a[href], button, [role="button"], [role="link"], input[type="checkbox"]')).filter((c) => !isHiddenEl(c));
    for (const c of ctrls.slice(0, 4)) {{
      const sel = buildUniqueSelector(c);
      if (!sel) continue;
      const lbl = clean(
        c.innerText || c.textContent
        || (c.getAttribute && (c.getAttribute("aria-label") || c.getAttribute("title")))
        || (c.type === "checkbox" ? (c.checked ? "checked" : "unchecked") : "action")
      ).slice(0, 40);
      actions.push({{ label: lbl || "action", selector: sel }});
    }}
    let text = clean(cell.innerText || cell.textContent).slice(0, 140);
    return {{ text, actions }};
  }}

  const mappedRows = rawRows.map((cells) => cells.map(extractCell));
  const filteredRows = filterLow
    ? mappedRows.filter((row) => row.some((c) => c.text.toLowerCase().includes(filterLow)))
    : mappedRows;

  const totalRows = mappedRows.length;
  const matchedRows = filteredRows.length;
  const truncated = matchedRows > maxRows;
  const rows = filteredRows.slice(0, maxRows);

  const pagination = [];
  const pagSeen = new Set();
  const pagCtrls = Array.from(document.querySelectorAll('nav[aria-label*="pag" i] a, nav[aria-label*="pag" i] button, .pagination a, .pagination button, button, a[href]'))
    .filter((c) => !isHiddenEl(c));
  for (const c of pagCtrls) {{
    const lbl = clean(c.innerText || c.textContent || (c.getAttribute && c.getAttribute("aria-label")) || "");
    if (!lbl || lbl.length > 30) continue;
    if (!/^(next|prev|previous|下一页|上一页|首页|末页|load more|more|\d+)$/i.test(lbl)) continue;
    if (pagSeen.has(c)) continue;
    pagSeen.add(c);
    const sel = buildUniqueSelector(c);
    if (!sel) continue;
    pagination.push({{ label: lbl, selector: sel, disabled: Boolean(c.disabled || (c.getAttribute && c.getAttribute("aria-disabled") === "true")) }});
    if (pagination.length >= 8) break;
  }}

  const otherTables = [];
  if (tables.length > 1) {{
    const preferredClasses = ["wikitable", "sortable", "datatable", "dataTable"];
    for (let i = 0; i < tables.length; i++) {{
      if (i === tableIdx) continue;
      const ot = tables[i];
      const otNative = String(ot.tagName || "").toUpperCase() === "TABLE";
      let otRows = 0;
      let otHeaders = [];
      if (otNative) {{
        otRows = Array.from(ot.querySelectorAll("tr")).filter((tr) => !isHiddenEl(tr) && tr.closest("table") === ot).length;
        const oHead = ot.querySelector("thead tr");
        const firstTr = oHead || ot.querySelector("tr");
        if (firstTr) {{
          otHeaders = Array.from(firstTr.children)
            .filter((c) => !isHiddenEl(c) && (c.tagName === "TH" || c.tagName === "TD"))
            .map((c) => clean(c.innerText || c.textContent).slice(0, 28))
            .filter((s) => s.length > 0)
            .slice(0, 3);
        }}
      }} else {{
        const aRows = Array.from(ot.querySelectorAll('[role="row"]')).filter((r) => !isHiddenEl(r));
        otRows = aRows.length;
        if (aRows.length > 0) {{
          otHeaders = Array.from(aRows[0].querySelectorAll('[role="columnheader"], [role="cell"], [role="gridcell"]'))
            .filter((c) => !isHiddenEl(c))
            .map((c) => clean(c.innerText || c.textContent).slice(0, 28))
            .filter((s) => s.length > 0)
            .slice(0, 3);
        }}
      }}
      const capEl = otNative ? ot.querySelector("caption") : null;
      const caption = clean(
        (capEl && (capEl.innerText || capEl.textContent))
        || (ot.getAttribute && ot.getAttribute("aria-label"))
        || ""
      ).slice(0, 48);
      let selectorHint = "";
      if (ot.id && /^[a-zA-Z0-9_-]{{1,40}}$/.test(ot.id)) {{
        selectorHint = "#" + ot.id;
      }} else if (otNative && ot.classList && ot.classList.length) {{
        const classes = Array.from(ot.classList).filter((c) => /^[a-zA-Z][a-zA-Z0-9_-]{{1,31}}$/.test(c));
        const pref = classes.find((c) => preferredClasses.includes(c));
        const picked = pref || classes[0] || "";
        if (picked) selectorHint = "table." + picked;
      }}
      otherTables.push({{
        index: i,
        rows: otRows,
        caption,
        selectorHint,
        headers: otHeaders
      }});
    }}
    otherTables.sort((a, b) => (b.rows - a.rows) || (a.index - b.index));
  }}
  const otherTablesTotal = tables.length > 1 ? tables.length - 1 : 0;

  return {{
    ok: true,
    tableCount: tables.length,
    tableIndex: tableIdx,
    totalRows,
    matchedRows,
    truncated,
    headers,
    rows,
    pagination,
    otherTablesTotal,
    otherTables: otherTables.slice(0, 10)
  }};
}})()"##,
        sel_json = sel_json,
        table_index = table_index,
        filter_json = filter_json,
        max_rows = max_rows
    ))
}

fn escape_md_cell(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '|' {
                return "\\|".to_string();
            }
            if c.is_control() {
                " ".to_string()
            } else {
                c.to_string()
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn sanitize_single_line_capped(s: &str, max_chars: usize) -> String {
    let cleaned = escape_md_cell(s);
    if cleaned.chars().count() <= max_chars {
        cleaned
    } else {
        cleaned.chars().take(max_chars).collect()
    }
}

fn append_other_tables_section(out: &mut String, parsed: &Value, max_chars: usize) {
    let Some(others) = parsed.get("otherTables").and_then(|v| v.as_array()) else {
        return;
    };
    if others.is_empty() {
        return;
    }
    let total = parsed
        .get("otherTablesTotal")
        .and_then(|v| v.as_u64())
        .unwrap_or(others.len() as u64);
    let header = format!(
        "\n### Other Tables on Page ({} more; pass tableIndex=N or selector=...)\n",
        total
    );
    if out.len() + header.len() > max_chars {
        return;
    }
    out.push_str(&header);

    let mut section_bytes = header.len();
    let mut shown_count = 0u64;
    for entry in others.iter().take(10) {
        let Some(idx) = entry.get("index").and_then(|v| v.as_u64()) else {
            continue;
        };
        let rows = entry.get("rows").and_then(|v| v.as_u64()).unwrap_or(0);
        let hint = entry
            .get("selectorHint")
            .and_then(|v| v.as_str())
            .map(|s| sanitize_single_line_capped(s, 48))
            .filter(|s| !s.is_empty());
        let caption = entry
            .get("caption")
            .and_then(|v| v.as_str())
            .map(|s| sanitize_single_line_capped(s, 48))
            .filter(|s| !s.is_empty());
        let hdrs: Vec<String> = entry
            .get("headers")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| sanitize_single_line_capped(s, 28))
                    .filter(|s| !s.is_empty())
                    .take(3)
                    .collect()
            })
            .unwrap_or_default();

        let hint_part = hint.map(|h| format!(", {}", h)).unwrap_or_default();
        let desc = if let Some(cap) = caption {
            if hdrs.is_empty() {
                cap
            } else {
                format!("{} [cols: {}]", cap, hdrs.join(" | "))
            }
        } else if !hdrs.is_empty() {
            format!("cols: {}", hdrs.join(" | "))
        } else {
            "(no headers)".to_string()
        };
        let line = format!(
            "- [tableIndex={}] ({} rows{}) {}\n",
            idx, rows, hint_part, desc
        );
        if section_bytes + line.len() > 900 || out.len() + line.len() > max_chars {
            break;
        }
        out.push_str(&line);
        section_bytes += line.len();
        shown_count += 1;
    }

    if total > shown_count {
        let rem_line = format!("- ... (+{} more smaller table(s))\n", total - shown_count);
        if out.len() + rem_line.len() <= max_chars {
            out.push_str(&rem_line);
        }
    }
}

pub fn format_extract_table_response(
    url: &str,
    parsed: &Value,
    max_chars: usize,
    selector_ref_map: &mut HashMap<String, String>,
) -> Result<String, String> {
    if !parsed.is_object() {
        return Err("Failed to parse table extractor output: expected JSON object".to_string());
    }
    if parsed.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let msg = parsed
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown table extraction failure");
        return Err(msg.to_string());
    }

    selector_ref_map.retain(|k, _| !k.starts_with('t'));
    let mut next_ref = 1usize;

    let table_count = parsed
        .get("tableCount")
        .and_then(|v| v.as_u64())
        .unwrap_or(1);
    let table_index = parsed
        .get("tableIndex")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let total_rows = parsed
        .get("totalRows")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let matched_rows = parsed
        .get("matchedRows")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let truncated_rows = parsed
        .get("truncated")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let headers: Vec<String> = parsed
        .get("headers")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|v| escape_md_cell(v.as_str().unwrap_or("")))
                .collect()
        })
        .unwrap_or_default();

    let rows = parsed
        .get("rows")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let cols = headers
        .len()
        .max(
            rows.iter()
                .filter_map(|r| r.as_array().map(Vec::len))
                .max()
                .unwrap_or(0),
        )
        .max(1);

    let mut out = format!(
        "### Table ({} of {} on {})\n- Rows: {} matched / {} total{}\n\n",
        table_index + 1,
        table_count,
        url,
        matched_rows,
        total_rows,
        if truncated_rows {
            " (row cap reached)"
        } else {
            ""
        }
    );

    if rows.is_empty() && headers.is_empty() {
        out.push_str("(empty table)\n");
        append_other_tables_section(&mut out, parsed, max_chars);
        return Ok(out);
    }

    let hdr_cells: Vec<String> = (0..cols)
        .map(|i| {
            headers
                .get(i)
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("Col {}", i + 1))
        })
        .collect();
    let sep_cells: Vec<&str> = vec!["---"; cols];
    out.push_str(&format!("| {} |\n", hdr_cells.join(" | ")));
    out.push_str(&format!("| {} |\n", sep_cells.join(" | ")));

    let mut char_truncated = false;
    for row in rows {
        let cells = row.as_array().map(Vec::as_slice).unwrap_or(&[]);
        let mut rendered_cells = Vec::with_capacity(cols);
        for c_idx in 0..cols {
            let Some(cell) = cells.get(c_idx) else {
                rendered_cells.push(String::new());
                continue;
            };
            let mut text = escape_md_cell(cell.get("text").and_then(|v| v.as_str()).unwrap_or(""));
            if let Some(actions) = cell.get("actions").and_then(|v| v.as_array()) {
                let mut tags = Vec::new();
                for act in actions {
                    let Some(sel) = act.get("selector").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let lbl = escape_md_cell(
                        act.get("label")
                            .and_then(|v| v.as_str())
                            .unwrap_or("action"),
                    );
                    let ref_id = format!("t{}", next_ref);
                    next_ref += 1;
                    selector_ref_map.insert(ref_id.clone(), sel.to_string());
                    tags.push(format!("[{} ref={}]", lbl, ref_id));
                }
                if !tags.is_empty() {
                    if !text.is_empty() {
                        text.push(' ');
                    }
                    text.push_str(&tags.join(" "));
                }
            }
            rendered_cells.push(text);
        }
        let line = format!("| {} |\n", rendered_cells.join(" | "));
        if out.len() + line.len() > max_chars {
            char_truncated = true;
            break;
        }
        out.push_str(&line);
    }

    if char_truncated {
        out.push_str("\n... (table truncated at maxChars)\n");
    }

    if let Some(pag) = parsed.get("pagination").and_then(|v| v.as_array()) {
        if !pag.is_empty() {
            let mut items = Vec::with_capacity(pag.len());
            for p in pag {
                let Some(sel) = p.get("selector").and_then(|v| v.as_str()) else {
                    continue;
                };
                let lbl = p.get("label").and_then(|v| v.as_str()).unwrap_or("Page");
                let disabled = p.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false);
                if disabled {
                    items.push(format!("{} [disabled]", lbl));
                } else {
                    let ref_id = format!("t{}", next_ref);
                    next_ref += 1;
                    selector_ref_map.insert(ref_id.clone(), sel.to_string());
                    items.push(format!("[{} ref={}]", lbl, ref_id));
                }
            }
            if !items.is_empty() {
                out.push_str(&format!("\n### Pagination\n- {}\n", items.join(" ")));
            }
        }
    }

    append_other_tables_section(&mut out, parsed, max_chars);

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn builds_table_expression_and_formats_inline_action_refs() {
        let expr = build_extract_table_expression(Some("main"), 0, Some("Pending"), 25)
            .expect("table expr");
        assert!(expr.contains(r#"const scopeSel = "main";"#));
        assert!(expr.contains(r#"const filterLow = "pending";"#));
        assert!(expr.contains("const maxRows = 25;"));

        let payload = json!({
            "ok": true,
            "tableCount": 2,
            "tableIndex": 0,
            "totalRows": 5,
            "matchedRows": 1,
            "truncated": false,
            "headers": ["ID", "Owner", "Actions"],
            "rows": [[
                {"text": "#1042", "actions": []},
                {"text": "Alice|Bob", "actions": []},
                {"text": "", "actions": [
                    {"label": "View", "selector": "#row-1042 button.view"},
                    {"label": "Export", "selector": "#row-1042 button.export"}
                ]}
            ]],
            "pagination": [
                {"label": "Previous", "selector": "a.prev", "disabled": true},
                {"label": "Next", "selector": "a.next", "disabled": false}
            ]
        });

        let mut map = HashMap::new();
        map.insert("f1".to_string(), "#keep-form-ref".to_string());
        let formatted =
            format_extract_table_response("https://example.com/list", &payload, 10_000, &mut map)
                .expect("format");
        assert!(formatted.contains("| ID | Owner | Actions |"));
        assert!(formatted.contains("Alice\\|Bob"));
        assert!(formatted.contains("[View ref=t1] [Export ref=t2]"));
        assert!(formatted.contains("Previous [disabled] [Next ref=t3]"));
        assert_eq!(
            map.get("t1").map(String::as_str),
            Some("#row-1042 button.view")
        );
        assert_eq!(map.get("t3").map(String::as_str), Some("a.next"));
        assert_eq!(map.get("f1").map(String::as_str), Some("#keep-form-ref"));
    }

    #[test]
    fn surfaces_missing_table_errors() {
        let mut map = HashMap::new();
        let err = format_extract_table_response(
            "https://a.test",
            &json!({"ok": false, "error": "No visible table or grid found on page"}),
            10_000,
            &mut map,
        )
        .expect_err("missing table");
        assert!(err.contains("No visible table"));

        let unicode_expr =
            build_extract_table_expression(None, 0, Some("Настройки"), 10).expect("unicode");
        assert!(unicode_expr.contains(r#"const filterLow = "настройки";"#));
    }

    #[test]
    fn appends_sorted_multi_table_catalog_and_sanitizes_untrusted_text() {
        let payload = json!({
            "ok": true,
            "tableCount": 12,
            "tableIndex": 0,
            "totalRows": 1,
            "matchedRows": 1,
            "truncated": false,
            "headers": [],
            "rows": [],
            "pagination": [],
            "otherTablesTotal": 11,
            "otherTables": [
                {
                    "index": 3,
                    "rows": 206,
                    "caption": "Comparison\nof browsers | list",
                    "selectorHint": "table.wikitable",
                    "headers": ["Browser", "Developer\nOrg", "Engine"]
                },
                {
                    "index": 1,
                    "rows": 4,
                    "caption": "",
                    "selectorHint": "",
                    "headers": ["Nav"]
                }
            ]
        });
        let mut map = HashMap::new();
        let out = format_extract_table_response(
            "https://en.wikipedia.org/wiki/Browsers",
            &payload,
            8_000,
            &mut map,
        )
        .expect("multi table empty");
        assert!(out.contains("(empty table)"));
        assert!(
            out.contains("### Other Tables on Page (11 more; pass tableIndex=N or selector=...)")
        );
        assert!(out.contains(
            "- [tableIndex=3] (206 rows, table.wikitable) Comparison of browsers \\| list [cols: Browser | Developer Org | Engine]"
        ));
        assert!(out.contains("- [tableIndex=1] (4 rows) cols: Nav"));
        assert!(out.contains("- ... (+9 more smaller table(s))"));
        assert!(!out.contains("Comparison\nof"));
    }
}
