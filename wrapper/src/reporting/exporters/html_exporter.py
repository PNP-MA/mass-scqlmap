"""HTML report exporter with inline CSS for standalone reports."""
from datetime import datetime

from wrapper.src.reporting.exporters.base import BaseExporter
from wrapper.src.core.models.models import Finding, RiskCategory, ScanResult


class HTMLExporter(BaseExporter):
    """Exports scan results to a standalone HTML report."""

    async def export_scan(self, scan: ScanResult) -> bytes:
        """Generate a standalone HTML report for a scan."""
        findings = scan.findings
        summary = self._build_summary(findings)
        finding_rows = "\n".join(self._render_finding(f) for f in findings) if findings else ""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SQLMap Scan Report - {scan.id}</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #e2e8f0; line-height: 1.6; }}
.container {{ max-width: 1200px; margin: 0 auto; padding: 2rem; }}
.header {{ background: linear-gradient(135deg, #1e293b, #334155); border-radius: 12px; padding: 2rem; margin-bottom: 2rem; }}
.header h1 {{ font-size: 1.8rem; margin-bottom: 0.5rem; color: #38bdf8; }}
.header .meta {{ color: #94a3b8; font-size: 0.9rem; }}
.summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
.summary-card {{ background: #1e293b; border-radius: 8px; padding: 1.5rem; text-align: center; }}
.summary-card .number {{ font-size: 2.5rem; font-weight: 700; }}
.summary-card .label {{ color: #94a3b8; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; }}
.critical .number {{ color: #ef4444; }}
.high .number {{ color: #f97316; }}
.medium .number {{ color: #eab308; }}
.low .number {{ color: #22c55e; }}
.total .number {{ color: #38bdf8; }}
.findings-list {{ background: #1e293b; border-radius: 12px; overflow: hidden; }}
.finding-item {{ padding: 1.25rem; border-bottom: 1px solid #334155; }}
.finding-item:last-child {{ border-bottom: none; }}
.finding-header {{ display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.5rem; }}
.badge {{ padding: 0.2rem 0.6rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }}
.badge-critical {{ background: #ef4444; color: #fff; }}
.badge-high {{ background: #f97316; color: #fff; }}
.badge-medium {{ background: #eab308; color: #000; }}
.badge-low {{ background: #22c55e; color: #000; }}
.finding-url {{ font-family: monospace; font-size: 0.9rem; color: #38bdf8; margin-bottom: 0.25rem; }}
.finding-detail {{ color: #94a3b8; font-size: 0.85rem; }}
.finding-detail strong {{ color: #cbd5e1; }}
.detail-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 0.5rem; margin-top: 0.5rem; }}
.empty {{ text-align: center; padding: 3rem; color: #64748b; }}
.status-badge {{ display: inline-block; padding: 0.25rem 0.75rem; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }}
.status-completed {{ background: #166534; color: #86efac; }}
.status-failed {{ background: #7f1d1d; color: #fca5a5; }}
.status-cancelled {{ background: #713f12; color: #fde68a; }}
.status-running {{ background: #1e3a5f; color: #93c5fd; }}
</style>
</head>
<body>
<div class="container">
<div class="header">
<h1>SQLMap Scan Report</h1>
<div class="meta">
Scan ID: {scan.id}<br>
Status: <span class="status-badge status-{scan.status.value}">{scan.status.value}</span><br>
Started: {scan.started_at or 'N/A'} | Completed: {scan.completed_at or 'N/A'}<br>
Targets: {scan.targets_scanned}/{scan.targets_total} | Findings: {len(findings)}
</div>
</div>

<div class="summary-grid">
<div class="summary-card total"><div class="number">{len(findings)}</div><div class="label">Total Findings</div></div>
<div class="summary-card critical"><div class="number">{summary['critical']}</div><div class="label">Critical</div></div>
<div class="summary-card high"><div class="number">{summary['high']}</div><div class="label">High</div></div>
<div class="summary-card medium"><div class="number">{summary['medium']}</div><div class="label">Medium</div></div>
<div class="summary-card low"><div class="number">{summary['low']}</div><div class="label">Low</div></div>
</div>

<h2 style="margin-bottom:1rem;">Findings</h2>
<div class="findings-list">
{finding_rows if findings else '<div class="empty">No findings — no vulnerabilities detected.</div>'}
</div>
</div>
</body>
</html>"""
        return html.encode("utf-8")

    async def export_findings(self, findings: list[Finding]) -> bytes:
        """Export findings as HTML."""
        summary = self._build_summary(findings)
        finding_rows = "\n".join(self._render_finding(f) for f in findings) if findings else ""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Findings Report - {datetime.utcnow().strftime('%Y-%m-%d')}</title>
<style>
body {{ font-family: -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; padding: 2rem; }}
h1 {{ color: #38bdf8; }}
.summary {{ margin: 1rem 0; padding: 1rem; background: #1e293b; border-radius: 8px; }}
.finding {{ background: #1e293b; border-radius: 8px; padding: 1rem; margin: 1rem 0; }}
.badge {{ padding: 0.2rem 0.6rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; }}
.badge-critical {{ background: #ef4444; color: #fff; }}
.badge-high {{ background: #f97316; color: #fff; }}
.badge-medium {{ background: #eab308; color: #000; }}
.badge-low {{ background: #22c55e; color: #000; }}
.url {{ font-family: monospace; color: #38bdf8; }}
.meta {{ color: #94a3b8; font-size: 0.85rem; }}
</style>
</head>
<body>
<h1>Findings Report</h1>
<div class="summary">Total: {len(findings)} | Critical: {summary['critical']} | High: {summary['high']} | Medium: {summary['medium']} | Low: {summary['low']}</div>
{finding_rows if findings else '<p>No findings.</p>'}
</body>
</html>"""
        return html.encode("utf-8")

    def format_name(self) -> str:
        return "html"

    def _build_summary(self, findings: list[Finding]) -> dict:
        return {
            "critical": sum(1 for f in findings if f.risk_category == RiskCategory.CRITICAL),
            "high": sum(1 for f in findings if f.risk_category == RiskCategory.HIGH),
            "medium": sum(1 for f in findings if f.risk_category == RiskCategory.MEDIUM),
            "low": sum(1 for f in findings if f.risk_category == RiskCategory.LOW),
        }

    def _render_finding(self, f: Finding) -> str:
        risk_map = {
            RiskCategory.CRITICAL: "critical",
            RiskCategory.HIGH: "high",
            RiskCategory.MEDIUM: "medium",
            RiskCategory.LOW: "low",
        }
        badge = risk_map.get(f.risk_category, "low")
        return f"""<div class="finding-item">
<div class="finding-header">
<span class="badge badge-{badge}">{f.risk_category.value}</span>
<strong>{f.title}</strong>
</div>
<div class="finding-url">{f.url}</div>
<div class="detail-grid">
<div class="finding-detail"><strong>Parameter:</strong> {f.parameter or 'N/A'}</div>
<div class="finding-detail"><strong>Technique:</strong> {f.technique or 'N/A'}</div>
<div class="finding-detail"><strong>DBMS:</strong> {f.dbms or 'N/A'}</div>
<div class="finding-detail"><strong>OS:</strong> {f.os or 'N/A'}</div>
</div>
{f'<div class="finding-detail" style="margin-top:0.5rem;"><strong>Payload:</strong> <code style="word-break:break-all;">{f.payload[:300]}</code></div>' if f.payload else ''}
</div>"""
