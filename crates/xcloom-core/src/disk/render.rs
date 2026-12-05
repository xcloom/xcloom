use super::types::{format_bytes_human, DiskAuditReport, DiskEntry, DiskPruneReport};

/// Render a clean fixed-width terminal table for [`DiskAuditReport`].
pub fn render_disk_audit_table(report: &DiskAuditReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{:<28} {:>6} {:>11} {:>11} {:>12}  {}",
        "CATEGORY", "ITEMS", "ALLOCATED", "LOGICAL", "RECLAIMABLE", "SAFETY"
    ));
    lines.push("-".repeat(90));

    for cat in &report.categories {
        let safety_summary = if !cat.exists {
            "not present".to_string()
        } else if cat.item_count == 0 {
            "empty".to_string()
        } else {
            let mut parts = Vec::new();
            if cat.safe_count > 0 {
                parts.push(format!("{} safe", cat.safe_count));
            }
            if cat.caution_count > 0 {
                parts.push(format!("{} caution", cat.caution_count));
            }
            if cat.protected_count > 0 {
                parts.push(format!("{} protected", cat.protected_count));
            }
            if cat.manual_review_count > 0 {
                parts.push(format!("{} manual", cat.manual_review_count));
            }
            parts.join(", ")
        };

        lines.push(format!(
            "{:<28} {:>6} {:>11} {:>11} {:>12}  {}",
            cat.display_name,
            cat.item_count,
            cat.human_allocated,
            cat.human_logical,
            cat.human_reclaimable,
            safety_summary
        ));
    }

    lines.push("-".repeat(90));
    lines.push(format!(
        "{:<28} {:>6} {:>11} {:>11} {:>12}",
        "TOTAL",
        report.total_items,
        report.human_total_allocated,
        report.human_total_logical,
        report.human_total_reclaimable
    ));

    if !report.warnings.is_empty() {
        lines.push(String::new());
        lines.push("Warnings:".to_string());
        for w in &report.warnings {
            lines.push(format!("  - {w}"));
        }
    }

    if report.total_reclaimable_allocated_bytes > 0 {
        lines.push(String::new());
        lines.push(format!(
            "Safe reclaimable space: {} (preview: `xcloom disk prune --safe`; apply: `xcloom disk prune --safe --apply`)",
            report.human_total_reclaimable
        ));
    }

    lines.join("\n")
}

/// Render a GitHub-Flavored Markdown audit summary for [`DiskAuditReport`].
pub fn render_disk_audit_markdown(report: &DiskAuditReport) -> String {
    let mut lines = vec![
        "# Developer Disk Audit".to_string(),
        String::new(),
        "| Category | Items | Allocated | Logical | Reclaimable (Safe) | Status |".to_string(),
        "| --- | ---: | ---: | ---: | ---: | --- |".to_string(),
    ];

    for cat in &report.categories {
        let status = if !cat.exists {
            "not present".to_string()
        } else if cat.item_count == 0 {
            "empty".to_string()
        } else {
            let mut parts = Vec::new();
            if cat.safe_count > 0 {
                parts.push(format!("{} safe", cat.safe_count));
            }
            if cat.caution_count > 0 {
                parts.push(format!("{} caution", cat.caution_count));
            }
            if cat.protected_count > 0 {
                parts.push(format!("{} protected", cat.protected_count));
            }
            if cat.manual_review_count > 0 {
                parts.push(format!("{} manual review", cat.manual_review_count));
            }
            parts.join(", ")
        };
        lines.push(format!(
            "| {} (`{}`) | {} | {} | {} | {} | {} |",
            cat.display_name,
            cat.id,
            cat.item_count,
            cat.human_allocated,
            cat.human_logical,
            cat.human_reclaimable,
            status
        ));
    }

    lines.push(format!(
        "| **Total** | **{}** | **{}** | **{}** | **{}** | |",
        report.total_items,
        report.human_total_allocated,
        report.human_total_logical,
        report.human_total_reclaimable
    ));

    let protected_items: Vec<&DiskEntry> = report
        .categories
        .iter()
        .flat_map(|c| c.entries.iter())
        .filter(|e| e.safety.is_protected())
        .collect();
    if !protected_items.is_empty() {
        lines.push(String::new());
        lines.push("## Protected Entries".to_string());
        for ent in protected_items.iter().take(20) {
            let reason = ent.safety.reason().unwrap_or("protected");
            lines.push(format!(
                "- `{}` ({}, {}): {}",
                ent.name,
                ent.category.as_str(),
                ent.human_size,
                reason
            ));
        }
    }

    if !report.warnings.is_empty() {
        lines.push(String::new());
        lines.push("## Warnings".to_string());
        for w in &report.warnings {
            lines.push(format!("- {w}"));
        }
    }

    lines.join("\n")
}

/// Render a concise human summary of a [`DiskPruneReport`].
pub fn render_disk_prune_summary(report: &DiskPruneReport) -> String {
    let mut lines = Vec::new();
    if report.dry_run {
        lines.push(format!(
            "Dry-run prune: {} path(s) eligible, would free {} (pass --apply to delete).",
            report.planned_paths.len(),
            report.human_would_free
        ));
    } else {
        lines.push(format!(
            "Pruned {} path(s), freed {} on disk (logical {}).",
            report.deleted_paths.len(),
            report.human_freed,
            format_bytes_human(report.freed_logical_bytes)
        ));
    }
    if !report.skipped_protected.is_empty() {
        lines.push(format!(
            "Skipped {} protected/review entry(ies):",
            report.skipped_protected.len()
        ));
        for sk in report.skipped_protected.iter().take(10) {
            lines.push(format!(
                "  - [{}] {}: {}",
                sk.category.as_str(),
                sk.path.display(),
                sk.reason
            ));
        }
    }
    if !report.errors.is_empty() {
        lines.push(format!("Errors ({}):", report.errors.len()));
        for err in &report.errors {
            lines.push(format!("  - {}: {}", err.path.display(), err.message));
        }
    }
    lines.join("\n")
}
