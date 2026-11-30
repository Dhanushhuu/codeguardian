from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as _xml_escape  # nosec B406 - escapes output text; nothing is parsed

from graph.state import Severity, SeverityBreakdown, Verdict

logger = logging.getLogger(__name__)

# GitHub rejects comments over 65,536 characters; stay safely below.
_MAX_COMMENT_CHARS = 60_000
_PR_URL_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)/?$")


# ─── Text safety ──────────────────────────────────────────────────────────────

def _sev_value(sev: Any) -> str:
    return str(getattr(sev, "value", sev)).lower()


def _md_safe(text: Any, limit: int = 600) -> str:
    """
    Text that originates from scanners/LLMs/PR contents is untrusted. Before it is
    placed in a GitHub comment: cap its length, defuse @-mentions (no pinging
    people/teams) and image embeds.
    """
    t = str(text if text is not None else "")
    if len(t) > limit:
        t = t[:limit].rstrip() + "…"
    t = re.sub(r"@(?=[A-Za-z0-9_])", "@\u200b", t)
    return t.replace("![", "!\\[")


def _pdf_safe(text: Any, limit: int = 1500) -> str:
    """ReportLab Paragraph text is parsed as markup: escape everything dynamic."""
    t = str(text if text is not None else "")
    if len(t) > limit:
        t = t[:limit].rstrip() + "..."
    return _xml_escape(t).replace("\n", "<br/>")


# ─── Verdict logic ────────────────────────────────────────────────────────────

# Warning prefixes that mean "a static scanner did not really scan something".
# Those make a clean-looking result untrustworthy. Failures of the optional LLM
# stages are reported too, but do not by themselves make a review incomplete.
_COVERAGE_GAP_PREFIXES = (
    "Bandit", "Semgrep", "Security scan crashed", "Fine-tuned CodeBERT", "CodeBERT inference failed",
)
_COVERAGE_GAP_MARKERS = ("no file content was available", "No supported files were found", "Only the first")


def _is_coverage_gap(warning: str) -> bool:
    return warning.startswith(_COVERAGE_GAP_PREFIXES) or any(m in warning for m in _COVERAGE_GAP_MARKERS)


def _compute_verdict(
    security_issues: list[dict],
    files_scanned: int | None = None,
    warnings: list[str] | None = None,
) -> Verdict:
    """
    request_changes  — a real (non-dismissed) CRITICAL/HIGH finding exists.
    incomplete       — nothing was scanned, or a static scanner failed, and there is
                       no blocking finding: we cannot honestly say "approve".
    comment          — MEDIUM findings only.
    approve          — scanned everything we claim to have scanned and found nothing.

    ``files_scanned`` / ``warnings`` default to None for backwards compatibility
    (the original single-argument call behaves as before).
    """
    real = [i for i in security_issues if not i.get("false_positive")]
    sevs = {_sev_value(i.get("severity")) for i in real}
    if Severity.CRITICAL.value in sevs or Severity.HIGH.value in sevs:
        return Verdict.REQUEST_CHANGES
    if files_scanned == 0 or any(_is_coverage_gap(w) for w in (warnings or [])):
        return Verdict.INCOMPLETE
    if Severity.MEDIUM.value in sevs:
        return Verdict.COMMENT
    return Verdict.APPROVE


def _compute_breakdown(security_issues: list[dict]) -> dict:
    b = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for issue in security_issues:
        if issue.get("false_positive"):
            continue
        sev = _sev_value(issue.get("severity", "info"))
        if sev in b:
            b[sev] += 1
    return b


# ─── GitHub comment ───────────────────────────────────────────────────────────

def _build_github_comment(
    verdict: Verdict,
    summary: str,
    security_issues: list[dict],
    fixes: list[dict],
    tests: list[dict],
    files_reviewed: int,
    review_id: str,
    breakdown: dict,
    warnings: list[str] | None = None,
) -> str:
    verdict_icon = {
        Verdict.APPROVE:         "OK",
        Verdict.COMMENT:         "WARNING",
        Verdict.REQUEST_CHANGES: "BLOCKED",
        Verdict.INCOMPLETE:      "INCOMPLETE",
    }[verdict]

    lines = [
        f"## [{verdict_icon}] CodeGuardian Review -- {verdict.value.replace('_', ' ').title()}",
        "",
        f"> {_md_safe(summary, 1000)}",
        "",
        "### Security Issues",
        "| Severity | Count |",
        "|----------|-------|",
        f"| Critical | {breakdown.get('critical', 0)} |",
        f"| High     | {breakdown.get('high', 0)} |",
        f"| Medium   | {breakdown.get('medium', 0)} |",
        f"| Low      | {breakdown.get('low', 0)} |",
        "",
    ]

    real_issues = [i for i in security_issues if not i.get("false_positive")]
    if real_issues:
        lines.append("### Findings")
        by_file: dict[str, list[dict]] = {}
        for i in real_issues:
            by_file.setdefault(i.get("filename", "unknown"), []).append(i)

        for filename, issues in by_file.items():
            lines.append(f"\n**{_md_safe(filename, 200)}** -- {len(issues)} issue(s)\n")
            for issue in issues:
                sev   = _sev_value(issue.get("severity", "info")).upper()
                cat   = _md_safe(issue.get("category", "Unknown"), 80)
                line  = issue.get("line", 0)
                desc  = _md_safe(issue.get("description", ""), 500).replace("\n", " ")
                lines.append(f"- [{sev}] {cat} (line {line}): {desc}")
                if issue.get("cwe_id"):
                    lines.append(f"  - {_md_safe(issue['cwe_id'], 40)}")
            lines.append("")

    if fixes:
        lines.append(f"\n### Fixes Generated -- {len(fixes)} patch(es)")
        for fix in fixes:
            v = "checked" if fix.get("validated") else "needs careful review"
            lines.append(f"- {_md_safe(fix.get('filename', ''), 200)}: {_md_safe(fix.get('description', ''), 300)} ({v})")

    if tests:
        lines.append(f"\n### Tests Generated -- {len(tests)} file(s)")
        for test in tests:
            covers = ", ".join(test.get("covers", []))
            lines.append(f"- {_md_safe(test.get('filename', ''), 200)} ({test.get('framework', '')}) covers: {_md_safe(covers, 300)}")

    if warnings:
        lines.append("\n### Review coverage notes")
        for w in warnings[:15]:
            lines.append(f"- {_md_safe(w, 300)}")
        if len(warnings) > 15:
            lines.append(f"- ...and {len(warnings) - 15} more")

    lines.append(
        f"\n---\nReviewed {files_reviewed} file(s) -- "
        f"CodeGuardian v1.0 -- Review ID: {review_id}"
    )
    body = "\n".join(lines)
    if len(body) > _MAX_COMMENT_CHARS:
        body = body[:_MAX_COMMENT_CHARS].rstrip() + "\n\n_(comment truncated — see the full report in CodeGuardian)_"
    return body


def _parse_pr_url(pr_url: str) -> tuple[str, int] | None:
    """Returns ("owner/repo", number) for a well-formed github.com PR URL, else None."""
    m = _PR_URL_RE.match((pr_url or "").strip())
    if not m:
        return None
    return f"{m.group(1)}/{m.group(2)}", int(m.group(3))


def _repo_allowed(repo_name: str) -> bool:
    """Optional allow-list: GITHUB_ALLOWED_REPOS=owner/repo,owner2/repo2 (case-insensitive)."""
    raw = os.getenv("GITHUB_ALLOWED_REPOS", "").strip()
    if not raw:
        return True
    allowed = {r.strip().lower() for r in raw.split(",") if r.strip()}
    return repo_name.lower() in allowed


def _post_github_comment(pr_url: str, body: str) -> str | None:
    try:
        from github import Github
        token = os.getenv("GITHUB_TOKEN")
        if not token or not pr_url:
            return None
        parsed = _parse_pr_url(pr_url)
        if parsed is None:
            logger.warning("Refusing to comment: not a github.com pull request URL")
            return None
        repo_name, pr_number = parsed
        if not _repo_allowed(repo_name):
            logger.warning("Refusing to comment on %s: not in GITHUB_ALLOWED_REPOS", repo_name)
            return None
        gh      = Github(token)
        repo    = gh.get_repo(repo_name)
        pr      = repo.get_pull(pr_number)
        comment = pr.create_issue_comment(body)
        return comment.html_url
    except Exception as exc:
        logger.warning("GitHub comment failed: %s", exc)
        return None


# ─── PDF report ───────────────────────────────────────────────────────────────

def _generate_pdf(
    review_id: str,
    verdict: str,
    summary: str,
    breakdown: dict,
    security_issues: list[dict],
    warnings: list[str] | None = None,
) -> str | None:
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles    import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units     import inch
        from reportlab.platypus      import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib            import colors

        output_dir = Path(os.getenv("REPORT_OUTPUT_DIR", "data/reports"))
        output_dir.mkdir(parents=True, exist_ok=True)
        pdf_path = output_dir / f"codeguardian_{review_id[:8]}.pdf"

        doc    = SimpleDocTemplate(str(pdf_path), pagesize=letter)
        styles = getSampleStyleSheet()
        story  = []

        title_style = ParagraphStyle(
            "title", parent=styles["Heading1"], fontSize=18, spaceAfter=12
        )
        story.append(Paragraph("CodeGuardian Security Review", title_style))
        story.append(Paragraph(f"Review ID: {_pdf_safe(review_id, 80)}", styles["Normal"]))
        story.append(Paragraph(f"Verdict: {_pdf_safe(verdict.upper(), 40)}", styles["Normal"]))
        story.append(Spacer(1, 0.2 * inch))

        story.append(Paragraph("Summary", styles["Heading2"]))
        story.append(Paragraph(_pdf_safe(summary), styles["Normal"]))
        story.append(Spacer(1, 0.2 * inch))

        story.append(Paragraph("Severity Breakdown", styles["Heading2"]))
        table_data = [
            ["Severity", "Count"],
            ["Critical", str(breakdown.get("critical", 0))],
            ["High",     str(breakdown.get("high", 0))],
            ["Medium",   str(breakdown.get("medium", 0))],
            ["Low",      str(breakdown.get("low", 0))],
        ]
        t = Table(table_data, colWidths=[2 * inch, 1 * inch])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2C2C2A")),
            ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
            ("GRID",       (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE",   (0, 0), (-1, -1), 10),
        ]))
        story.append(t)
        story.append(Spacer(1, 0.2 * inch))

        real_issues = [i for i in security_issues if not i.get("false_positive")]
        if real_issues:
            story.append(Paragraph("Security Issues", styles["Heading2"]))
            for issue in real_issues[:20]:
                sev  = _sev_value(issue.get("severity", "info")).upper()
                cat  = issue.get("category", "Unknown")
                fn   = issue.get("filename", "")
                ln   = issue.get("line", 0)
                desc = issue.get("description", "")
                story.append(Paragraph(
                    _pdf_safe(f"[{sev}] {cat} -- {fn}:{ln}", 300),
                    styles["Heading3"],
                ))
                story.append(Paragraph(_pdf_safe(desc), styles["Normal"]))
                story.append(Spacer(1, 0.1 * inch))

        if warnings:
            story.append(Paragraph("Review coverage notes", styles["Heading2"]))
            for w in warnings[:25]:
                story.append(Paragraph("&bull; " + _pdf_safe(w, 400), styles["Normal"]))

        doc.build(story)
        logger.info("PDF report saved to %s", pdf_path)
        return str(pdf_path)

    except ImportError:
        logger.warning("reportlab not installed -- skipping PDF generation")
        return None
    except Exception as exc:
        logger.error("PDF generation failed: %s", exc)
        return None


# ─── Main agent ───────────────────────────────────────────────────────────────

def run(state: dict[str, Any]) -> dict[str, Any]:
    """
    LangGraph node function.
    Input:  full state (all keys are plain dicts/lists — no Pydantic objects)
    Output: {"report": dict}
    """
    security_issues = state.get("security_issues", []) or []
    quality_issues  = state.get("quality_issues",  []) or []
    fixes           = state.get("fixes",           []) or []
    tests           = state.get("tests",           []) or []
    parsed_files    = state.get("parsed_files",    []) or []
    review_id       = state.get("review_id",       "unknown")
    pr_url          = state.get("pr_url",          "") or ""
    warnings        = list(dict.fromkeys(state.get("warnings", []) or []))

    # Ensure all items are plain dicts (defensive — should already be)
    def to_dict(item: Any) -> dict:
        if isinstance(item, dict):
            return item
        if hasattr(item, "model_dump"):
            return item.model_dump()
        return dict(item)

    security_issues = [to_dict(i) for i in security_issues]
    quality_issues  = [to_dict(i) for i in quality_issues]
    fixes           = [to_dict(i) for i in fixes]
    tests           = [to_dict(i) for i in tests]

    verdict   = _compute_verdict(security_issues, files_scanned=len(parsed_files), warnings=warnings)
    breakdown = _compute_breakdown(security_issues)

    real_count = sum(1 for i in security_issues if not i.get("false_positive"))
    fp_count   = sum(1 for i in security_issues if i.get("false_positive"))

    summary = (
        f"Found {real_count} security issue(s) and {len(quality_issues)} "
        f"quality issue(s) across {len(parsed_files)} file(s). "
        f"{fp_count} false positive(s) dismissed. "
        f"{len(fixes)} fix(es) and {len(tests)} test file(s) generated."
    )
    if verdict == Verdict.INCOMPLETE:
        summary += (
            " This review is INCOMPLETE: nothing could be scanned, or a scanner failed "
            "(see coverage notes) — an empty result is not a clean bill of health."
        )
    elif warnings:
        summary += f" {len(warnings)} coverage note(s) — see below."

    # Build comment
    comment_body = _build_github_comment(
        verdict         = verdict,
        summary         = summary,
        security_issues = security_issues,
        fixes           = fixes,
        tests           = tests,
        files_reviewed  = len(parsed_files),
        review_id       = review_id,
        breakdown       = breakdown,
        warnings        = warnings,
    )
    comment_url = _post_github_comment(pr_url, comment_body) if pr_url else None

    # Generate PDF
    pdf_path = _generate_pdf(
        review_id       = review_id,
        verdict         = verdict.value,
        summary         = summary,
        breakdown       = breakdown,
        security_issues = security_issues,
        warnings        = warnings,
    )

    files_skipped = [
        w[len("Skipped "):].split(":", 1)[0]
        for w in warnings if w.startswith("Skipped ") and ":" in w
    ]

    # Build final report as a plain dict — NOT a Pydantic object
    report = {
        "review_id":          review_id,
        "verdict":            verdict.value,
        "summary":            summary,
        "security_issues":    security_issues,
        "quality_issues":     quality_issues,
        "fixes":              fixes,
        "tests":              tests,
        "severity_breakdown": breakdown,
        "files_reviewed":     len(parsed_files),
        "github_comment_url": comment_url,
        "pdf_path":           pdf_path,
        "warnings":           warnings,
        "files_skipped":      files_skipped,
    }

    logger.info(
        "reviewer_agent: verdict=%s security=%d quality=%d fixes=%d tests=%d",
        verdict.value, real_count, len(quality_issues), len(fixes), len(tests),
    )

    return {"report": report}