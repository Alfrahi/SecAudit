"""HTML report renderer: Markdown-to-HTML conversion, CSS, and CSP wrapper.

Imported by the ``report_render`` compatibility facade.
"""
from __future__ import annotations

import html
import re
from typing import Callable

from . import common as C
from .report_render_common import _CODE_SPAN
from .report_render_md import render_markdown

def _inline_html(text: str) -> str:
    """Escape HTML and apply safe inline bold/code formatting without nesting inside code spans."""
    parts = re.split(r"(`[^`\n]*`)", text)
    rendered: list[str] = []
    for part in parts:
        if len(part) >= 2 and part.startswith("`") and part.endswith("`"):
            rendered.append(f"<code>{html.escape(part[1:-1])}</code>")
        else:
            escaped = html.escape(part)
            escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
            rendered.append(escaped)
    return "".join(rendered)


def _heading_slug(text: str, seen: dict[str, int]) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "section"
    cnt = seen.get(base, 0) + 1
    seen[base] = cnt
    return base if cnt == 1 else f"{base}-{cnt}"


def _markdown_to_html(text: str) -> str:
    lines = text.splitlines()
    out: list[str] = []
    toc: list[tuple[str, str]] = []
    seen_slugs: dict[str, int] = {}
    in_code = False
    open_fence_len = 0
    code_lines: list[str] = []
    in_table = False
    table_header = True
    in_list = False
    para_groups: list[list[str]] = []
    first_h1_idx: int | None = None

    def close_blocks() -> list[str]:
        nonlocal in_table, in_list, table_header
        res: list[str] = []
        if para_groups:
            lines_html = [_inline_html(" ".join(grp)) for grp in para_groups if grp]
            para_groups.clear()
            res.append("<p>" + "<br>\n".join(lines_html) + "</p>")
        if in_table:
            res.append("</table>")
            in_table = False
            table_header = True
        if in_list:
            res.append("</ul>")
            in_list = False
        return res

    _SEV_BADGE_RE = re.compile(r"^\*\*Severity:\*\*\s*(Critical|High|Medium|Low|Informational)\b", re.IGNORECASE)

    for line in lines:
        s = line.strip()
        if s.startswith("```"):
            run_len = len(s) - len(s.lstrip("`"))
            if in_code:
                # A closing fence must be backticks only and at least as long
                # as the opening one: a shorter or content-bearing run inside
                # the block is literal text, not a terminator.
                if run_len >= open_fence_len and s == _CODE_SPAN * run_len:
                    out.append("<pre><code>" + html.escape("\n".join(code_lines)) + "</code></pre>")
                    code_lines = []
                    in_code = False
                    open_fence_len = 0
                else:
                    code_lines.append(line)
            else:
                out.extend(close_blocks())
                in_code = True
                open_fence_len = run_len
            continue
        if in_code:
            code_lines.append(line)
            continue

        if s.startswith("|") and s.endswith("|"):
            if not in_table:
                out.extend(close_blocks())
                out.append("<table>")
                in_table = True
                table_header = True
            cells = [c.strip() for c in s[1:-1].split("|")]
            if all(re.match(r"^:?-+:?$", c) for c in cells):
                table_header = False
                continue
            tag = "th" if table_header else "td"
            row = "".join(f"<{tag}>{_inline_html(c)}</{tag}>" for c in cells)
            out.append(f"<tr>{row}</tr>")
            continue
        elif in_table:
            out.extend(close_blocks())

        if s.startswith("- "):
            if not in_list:
                out.extend(close_blocks())
                out.append("<ul>")
                in_list = True
            body = s[2:]
            m_sev = _SEV_BADGE_RE.match(body)
            if m_sev:
                sev_lbl = m_sev.group(1)
                sev_cls = sev_lbl.lower()
                item = f"<strong>Severity:</strong> <span class=\"badge sev-{sev_cls}\">{html.escape(sev_lbl)}</span>"
            else:
                item = _inline_html(body)
            out.append(f"<li>{item}</li>")
            continue
        elif in_list and line.startswith("  ") and s and out and out[-1].endswith("</li>"):
            out[-1] = out[-1][:-5] + " " + _inline_html(s) + "</li>"
            continue
        elif in_list:
            out.extend(close_blocks())

        if s.startswith("#"):
            out.extend(close_blocks())
            m = re.match(r"^(#+)\s*(.*)$", s)
            if m:
                level = min(6, len(m.group(1)))
                raw_heading = m.group(2)
                slug = _heading_slug(raw_heading, seen_slugs)
                if level == 1 and first_h1_idx is None:
                    # The h1 is about to become element len(out), so that is
                    # the index the TOC must be inserted at to precede it
                    # (the +1 here would land the nav *after* the title).
                    first_h1_idx = len(out)
                elif level == 2:
                    toc.append((slug, raw_heading))
                out.append(f'<h{level} id="{html.escape(slug)}">{_inline_html(raw_heading)}</h{level}>')
                continue

        if s.startswith(">"):
            out.extend(close_blocks())
            out.append(f"<blockquote>{_inline_html(s[1:].strip())}</blockquote>")
            continue

        if not s:
            out.extend(close_blocks())
            continue

        if para_groups and s.startswith("**"):
            para_groups.append([s])
        elif para_groups:
            para_groups[-1].append(s)
        else:
            para_groups.append([s])

    out.extend(close_blocks())
    if toc:
        toc_items = "".join(
            f'<li><a href="#{html.escape(slug)}">{html.escape(label)}</a></li>'
            for slug, label in toc
        )
        toc_html = f'<nav class="toc"><strong>Contents</strong><ul>{toc_items}</ul></nav>'
        insert_at = first_h1_idx if first_h1_idx is not None else 0
        out.insert(insert_at, toc_html)
    return "\n".join(out)


def render_html(
    findings: list[dict],
    context: dict | None = None,
    cfg: C.Config | dict | None = None,
    *,
    markdown_fn: Callable[..., str] | None = None,
) -> str:
    """Render findings into self-contained HTML report format."""
    md_renderer = render_markdown if markdown_fn is None else markdown_fn
    md_text = md_renderer(findings, context=context, cfg=cfg)
    title = C.redact(str((context or {}).get("pkg", "SecAudit Report")))
    body_html = _markdown_to_html(md_text)
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\">\n"
        f"<title>SecAudit Report - {html.escape(str(title))}</title>\n"
        "<style>\n"
        "body { font-family: -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, Helvetica, Arial, sans-serif; line-height: 1.6; color: #24292e; max-width: 960px; margin: 40px auto; padding: 0 20px; }\n"
        "h1, h2, h3, h4 { border-bottom: 1px solid #eaecef; padding-bottom: 0.3em; margin-top: 24px; margin-bottom: 16px; }\n"
        "nav.toc { background: #f6f8fa; border: 1px solid #dfe2e5; border-radius: 6px; padding: 12px 18px; margin: 16px 0; }\n"
        "nav.toc ul { margin: 6px 0 0 0; padding-left: 1.4em; }\n"
        "nav.toc a { color: #0366d6; text-decoration: none; }\n"
        ".badge { display: inline-block; padding: 1px 8px; border-radius: 12px; font-size: 85%; font-weight: 600; color: #fff; }\n"
        ".sev-critical { background-color: #b60205; }\n"
        ".sev-high { background-color: #d93f0b; }\n"
        ".sev-medium { background-color: #dbab09; color: #24292e; }\n"
        ".sev-low { background-color: #0e8a16; }\n"
        ".sev-informational { background-color: #6a737d; }\n"
        "table { border-collapse: collapse; width: 100%; margin: 16px 0; }\n"
        "th, td { border: 1px solid #dfe2e5; padding: 6px 13px; text-align: left; }\n"
        "th { background-color: #f6f8fa; font-weight: 600; }\n"
        "tr:nth-child(2n) { background-color: #f8f8f8; }\n"
        "code { background-color: rgba(27,31,35,0.05); border-radius: 3px; padding: 0.2em 0.4em; font-family: monospace; font-size: 85%; }\n"
        "pre { background-color: #f6f8fa; border-radius: 3px; padding: 16px; overflow: auto; line-height: 1.45; }\n"
        "pre code { background-color: transparent; padding: 0; }\n"
        "blockquote { margin: 0; padding: 0 1em; color: #6a737d; border-left: 0.25em solid #dfe2e5; }\n"
        "ul { padding-left: 2em; }\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        f"{body_html}\n"
        "</body>\n"
        "</html>\n"
    )
