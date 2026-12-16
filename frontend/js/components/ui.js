/**
 * UI Components - Reusable rendering functions for SecretSentry
 */

export const Components = {
    escapeHtml(text) {
        if (text === null || text === undefined) return '';
        const div = document.createElement('div');
        div.textContent = String(text);
        return div.innerHTML;
    },

    formatDuration(seconds) {
        if (!seconds || seconds <= 0) return '0s';
        if (seconds < 1) return `${seconds.toFixed(1)}s`;
        if (seconds < 60) return `${Math.round(seconds)}s`;
        const mins = Math.floor(seconds / 60);
        const secs = Math.round(seconds % 60);
        return `${mins}m ${secs}s`;
    },

    formatBytes(bytes) {
        if (bytes === null || bytes === undefined) return '—';
        if (bytes < 1024) return `${bytes} B`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
        return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
    },

    formatRelativeTime(isoDate) {
        if (!isoDate) return 'Just now';
        const diffSec = Math.max(0, Math.floor((Date.now() - new Date(isoDate).getTime()) / 1000));
        if (diffSec < 60) return `${diffSec}s ago`;
        if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
        if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
        return new Date(isoDate).toLocaleDateString();
    },

    getSeverityClass(severity) {
        return (severity || 'informational').toLowerCase();
    },

    getPresenceClass(presence) {
        switch (presence) {
            case 'CURRENT_HEAD': return 'presence-current';
            case 'HISTORICAL_ONLY': return 'presence-historical';
            case 'BOTH_CURRENT_AND_HISTORICAL': return 'presence-both';
            default: return '';
        }
    },

    getPresenceLabel(presence) {
        switch (presence) {
            case 'CURRENT_HEAD': return 'Current HEAD';
            case 'HISTORICAL_ONLY': return 'Historical Only';
            case 'BOTH_CURRENT_AND_HISTORICAL': return 'HEAD & Historical';
            default: return presence || 'Unknown';
        }
    },

    getAssessmentLabel(assessment) {
        switch (assessment) {
            case 'COMPLETE_CREDENTIAL_PAIR': return 'Complete Credential Pair';
            case 'SECRET_COMPONENT_ONLY': return 'Secret Component Only';
            case 'IDENTIFIER_ONLY': return 'Identifier Only';
            case 'PAIRING_UNASSESSED': return 'Pairing Unassessed';
            default: return '';
        }
    },

    renderSeverityDonut(svgEl, labelEl, severityCounts, total) {
        if (!svgEl || !labelEl) return;
        const segments = [
            { key: 'CRITICAL', color: '#dc2626' },
            { key: 'HIGH', color: '#ea580c' },
            { key: 'MEDIUM', color: '#d97706' },
            { key: 'LOW', color: '#16a34a' },
            { key: 'INFORMATIONAL', color: '#2563eb' },
        ];

        // Clear existing segments while keeping track circle
        svgEl.querySelectorAll('.donut-segment').forEach(el => el.remove());

        if (!total || total <= 0) {
            labelEl.textContent = '0';
            return;
        }

        let offset = 0;
        const circumference = 100;
        for (const seg of segments) {
            const count = severityCounts?.[seg.key] || 0;
            if (count <= 0) continue;
            const pct = (count / total) * circumference;
            const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
            circle.setAttribute('class', 'donut-segment');
            circle.setAttribute('cx', '21');
            circle.setAttribute('cy', '21');
            circle.setAttribute('r', '15.915');
            circle.setAttribute('stroke', seg.color);
            circle.setAttribute('stroke-dasharray', `${pct} ${circumference - pct}`);
            circle.setAttribute('stroke-dashoffset', String(-offset));
            svgEl.appendChild(circle);
            offset += pct;
        }

        labelEl.textContent = String(total);
    },

    renderFindingCard(finding, index) {
        const severityClass = this.getSeverityClass(finding.severity);
        const presenceClass = this.getPresenceClass(finding.presence);
        const presenceLabel = this.getPresenceLabel(finding.presence);
        const occurrencesCount = finding.total_occurrences || (finding.occurrences ? finding.occurrences.length : 0);
        const assessmentLabel = this.getAssessmentLabel(finding.credential_assessment);
        const assessmentClass = finding.credential_assessment === 'COMPLETE_CREDENTIAL_PAIR'
            ? 'assessment-pair'
            : 'assessment-neutral';

        return `
            <article class="finding-card" style="--stagger: ${index};" data-index="${index}" data-finding-id="${this.escapeHtml(finding.finding_id || '')}">
                <header class="finding-header" tabindex="0" role="button" aria-expanded="false">
                    <div class="finding-severity ${severityClass}"></div>
                    <div class="finding-main">
                        <div class="finding-title">
                            <span>${this.escapeHtml(finding.rule_name || 'Generic Secret')}</span>
                            <span class="finding-rule">${this.escapeHtml(finding.rule_id || '')}</span>
                        </div>
                        <div class="finding-meta">
                            <span class="finding-badge ${presenceClass}">${presenceLabel}</span>
                            ${assessmentLabel ? `<span class="finding-badge ${assessmentClass}">${this.escapeHtml(assessmentLabel)}</span>` : ''}
                            <span class="finding-category">${this.escapeHtml(finding.severity || 'LOW')}</span>
                            <span class="finding-category">&bull; ${this.escapeHtml(finding.confidence || 'LOW')} conf</span>
                            <span class="finding-category">&bull; ${this.escapeHtml(finding.detector_category || 'SECRET_KEY')}</span>
                            <span class="finding-category">&bull; ${occurrencesCount} ${occurrencesCount === 1 ? 'occurrence' : 'occurrences'}</span>
                        </div>
                    </div>
                    <div class="finding-preview" title="${this.escapeHtml(finding.masked_value || '')}">${this.escapeHtml(finding.masked_value || '••••••••')}</div>
                    <svg class="finding-toggle" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="18" height="18">
                        <polyline points="6 9 12 15 18 9"/>
                    </svg>
                </header>
                <div class="finding-details-wrapper">
                    <div class="finding-details-inner">
                        <div class="finding-details">
                            ${this.renderOccurrences(finding, index)}
                            ${this.renderRemediation(finding, index)}
                        </div>
                    </div>
                </div>
            </article>
        `;
    },

    renderOccurrences(finding, findingIndex) {
        const occurrences = finding.occurrences || [];
        if (!occurrences.length) return '';

        return `
            <div class="occurrence-list">
                ${occurrences.map((occ, occIdx) => {
                    const commitHash = occ.commit_hash ? occ.commit_hash.substring(0, 8) : 'HEAD';
                    const commitDate = occ.commit_date ? new Date(occ.commit_date).toLocaleDateString() : '';
                    const contextText = Array.isArray(occ.context_lines) ? occ.context_lines.join('\n') : (occ.context_lines || '');

                    return `
                        <div class="occurrence-item">
                            <div class="occurrence-header">
                                <div class="occurrence-header-left">
                                    <span class="occurrence-path">${this.escapeHtml(occ.file_path || 'Unknown')}</span>
                                    ${occ.line_number ? `<span>Line ${occ.line_number}</span>` : ''}
                                    <span class="occurrence-commit">${this.escapeHtml(commitHash)}</span>
                                    ${occ.commit_author ? `<span>by ${this.escapeHtml(occ.commit_author)}</span>` : ''}
                                    ${commitDate ? `<span>${this.escapeHtml(commitDate)}</span>` : ''}
                                    <span class="finding-badge ${this.getPresenceClass(occ.presence)}">${this.getPresenceLabel(occ.presence)}</span>
                                </div>
                                <button type="button" class="btn btn-secondary btn-sm btn-inspect-occurrence" data-finding-index="${findingIndex}" data-occ-index="${occIdx}">
                                    Inspect Details
                                </button>
                            </div>
                            ${contextText ? `<pre class="occurrence-context">${this.escapeHtml(contextText)}</pre>` : ''}
                        </div>
                    `;
                }).join('')}
            </div>
        `;
    },

    renderRemediation(finding, findingIndex) {
        const rem = finding.remediation;
        if (!rem) return '';

        return `
            <div class="remediation">
                <div class="remediation-header">
                    <h4>Remediation Guidance (Prioritized)</h4>
                    <button type="button" class="btn btn-secondary btn-sm btn-copy-remediation" data-finding-index="${findingIndex}">
                        Copy Checklist
                    </button>
                </div>
                <ol>
                    <li><strong>Revocation:</strong> ${this.escapeHtml(rem.priority_1_revocation || 'Revoke and rotate credential immediately')}</li>
                    <li><strong>Audit:</strong> ${this.escapeHtml(rem.priority_2_audit || 'Inspect access logs for anomalous activity')}</li>
                    <li><strong>History Remediation:</strong> ${this.escapeHtml(rem.priority_3_history || 'Rewrite git commit history with git-filter-repo')}</li>
                    <li><strong>Prevention:</strong> ${this.escapeHtml(rem.priority_4_prevention || 'Configure pre-commit scanning hooks')}</li>
                </ol>
            </div>
        `;
    },

    renderOccurrenceDrawer(finding, occ) {
        const commitHash = occ.commit_hash || 'HEAD';
        const commitDate = occ.commit_date ? new Date(occ.commit_date).toLocaleString() : 'N/A';
        const contextText = Array.isArray(occ.context_lines) ? occ.context_lines.join('\n') : (occ.context_lines || 'No context lines available');
        const assessmentLabel = this.getAssessmentLabel(finding.credential_assessment) || 'Not Applicable';

        return `
            <div class="spec-list" style="margin-bottom: 18px;">
                <div class="spec-item">
                    <span class="spec-key">Rule</span>
                    <span class="spec-val">${this.escapeHtml(finding.rule_name)} (${this.escapeHtml(finding.rule_id)})</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Severity / Confidence</span>
                    <span class="spec-val">${this.escapeHtml(finding.severity)} / ${this.escapeHtml(finding.confidence)}</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Credential Assessment</span>
                    <span class="spec-val">${this.escapeHtml(assessmentLabel)}</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Masked Value</span>
                    <span class="spec-val">${this.escapeHtml(finding.masked_value)}</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">File Path</span>
                    <span class="spec-val">${this.escapeHtml(occ.file_path)}</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Line Number</span>
                    <span class="spec-val">${occ.line_number || 'N/A'}</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Commit Hash</span>
                    <span class="spec-val">${this.escapeHtml(commitHash)}</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Commit Author</span>
                    <span class="spec-val">${this.escapeHtml(occ.commit_author || 'Unknown')}</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Commit Date</span>
                    <span class="spec-val">${this.escapeHtml(commitDate)}</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Presence</span>
                    <span class="spec-val">${this.escapeHtml(this.getPresenceLabel(occ.presence))}</span>
                </div>
            </div>

            <h4 style="font-size: 13px; margin-bottom: 8px;">Code Context</h4>
            <pre class="occurrence-context" style="border-radius: 6px; margin-bottom: 18px;">${this.escapeHtml(contextText)}</pre>

            ${finding.remediation ? `
                <div class="remediation">
                    <h4 style="margin-bottom: 8px;">Remediation Steps</h4>
                    <ol>
                        <li><strong>Revocation:</strong> ${this.escapeHtml(finding.remediation.priority_1_revocation)}</li>
                        <li><strong>Audit:</strong> ${this.escapeHtml(finding.remediation.priority_2_audit)}</li>
                        <li><strong>History:</strong> ${this.escapeHtml(finding.remediation.priority_3_history)}</li>
                        <li><strong>Prevention:</strong> ${this.escapeHtml(finding.remediation.priority_4_prevention)}</li>
                    </ol>
                </div>
            ` : ''}
        `;
    },

    renderSkippedFilesDrawer(skippedFiles) {
        if (!skippedFiles || !skippedFiles.length) {
            return '<p style="color: var(--text-muted);">No files were skipped during this scan.</p>';
        }

        return `
            <div class="disclaimer-banner" style="margin-top: 0; margin-bottom: 16px;">
                <strong>Skipped Files (${skippedFiles.length}):</strong> Binary assets, oversized blobs, or unreadable encodings excluded to enforce scanner safety limits.
            </div>
            <div class="skipped-file-list">
                ${skippedFiles.map(sf => `
                    <div class="skipped-file-row">
                        <span class="skipped-file-path">${this.escapeHtml(sf.path)}</span>
                        <div style="display: flex; align-items: center; gap: 6px; flex-shrink: 0;">
                            ${sf.size_bytes !== null && sf.size_bytes !== undefined ? `<span class="spec-val">${this.formatBytes(sf.size_bytes)}</span>` : ''}
                            <span class="finding-badge assessment-neutral">${this.escapeHtml(sf.reason)}</span>
                        </div>
                    </div>
                `).join('')}
            </div>
        `;
    },

    renderSettingsDrawer(settingsData) {
        return `
            <div class="disclaimer-banner" style="margin-top: 0; margin-bottom: 16px;">
                <strong>Server-Enforced Governance:</strong> ${this.escapeHtml(settingsData.note || 'These limits are enforced by the FastAPI backend and cannot be bypassed from the browser.')}
            </div>
            <div class="spec-list">
                <div class="spec-item">
                    <span class="spec-key">Max Concurrent Scans</span>
                    <span class="spec-val">${settingsData.max_concurrent_scans}</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Scan Timeout</span>
                    <span class="spec-val">${settingsData.scan_timeout_seconds}s</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Scratch Storage Cap</span>
                    <span class="spec-val">${settingsData.scratch_space_limit_mib} MiB</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Git Clone Depth</span>
                    <span class="spec-val">${settingsData.git_clone_depth} commits</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Max HEAD Files</span>
                    <span class="spec-val">${settingsData.max_head_files}</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Max Blob Size</span>
                    <span class="spec-val">${settingsData.max_blob_size_kib} KiB</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Max Historical Hunks</span>
                    <span class="spec-val">${settingsData.max_historical_hunks}</span>
                </div>
                <div class="spec-item">
                    <span class="spec-key">Report Retention</span>
                    <span class="spec-val">${settingsData.report_retention_minutes} min</span>
                </div>
            </div>
        `;
    },

    renderCoverageWarnings(job) {
        if (!job || !job.summary) return '';
        const s = job.summary;
        const reasons = [];
        if (s.file_count_cap_reached) reasons.push('HEAD file count cap reached');
        if (s.historical_cutoff_reached) reasons.push('commit history depth limit reached');
        if (s.historical_data_cap_reached) reasons.push('historical diff data/hunk cap reached');

        if (job.scan_outcome !== 'PARTIAL_COVERAGE' && reasons.length === 0) {
            return '';
        }

        const detail = reasons.length > 0
            ? `Boundaries triggered: ${reasons.join(', ')}.`
            : 'Repository exceeded one or more scanner governance caps.';

        return `
            <div class="disclaimer-banner" style="margin-top: 0; margin-bottom: 16px;">
                <strong>Partial Coverage Notice:</strong> ${this.escapeHtml(detail)} Some files or commits may not have been scanned.
            </div>
        `;
    },

    renderSummaryBar(summary) {
        if (!summary) return '';

        const severityCounts = summary.severity_counts || {};
        const total = summary.total_unique_findings || 0;
        const skipped = summary.skipped_files_count || 0;

        return `
            <div class="summary-item total clickable" data-severity="all" title="Show all severities">
                <span class="summary-value">${total}</span>
                <span class="summary-label">Unique Findings</span>
            </div>
            <div class="summary-item">
                <span class="summary-value">${summary.total_occurrences || 0}</span>
                <span class="summary-label">Occurrences</span>
            </div>
            <div class="summary-item critical clickable" data-severity="CRITICAL" title="Filter by CRITICAL">
                <span class="summary-value">${severityCounts.CRITICAL || 0}</span>
                <span class="summary-label">Critical</span>
            </div>
            <div class="summary-item high clickable" data-severity="HIGH" title="Filter by HIGH">
                <span class="summary-value">${severityCounts.HIGH || 0}</span>
                <span class="summary-label">High</span>
            </div>
            <div class="summary-item medium clickable" data-severity="MEDIUM" title="Filter by MEDIUM">
                <span class="summary-value">${severityCounts.MEDIUM || 0}</span>
                <span class="summary-label">Medium</span>
            </div>
            <div class="summary-item low clickable" data-severity="LOW" title="Filter by LOW">
                <span class="summary-value">${severityCounts.LOW || 0}</span>
                <span class="summary-label">Low</span>
            </div>
            <div class="summary-item informational clickable" data-severity="INFORMATIONAL" title="Filter by INFORMATIONAL">
                <span class="summary-value">${severityCounts.INFORMATIONAL || 0}</span>
                <span class="summary-label">Info</span>
            </div>
            <div class="summary-item">
                <span class="summary-value">${summary.commits_scanned || 0}</span>
                <span class="summary-label">Commits</span>
            </div>
            <div class="summary-item">
                <span class="summary-value">${summary.files_scanned || 0}</span>
                <span class="summary-label">Files</span>
            </div>
            <div class="summary-item ${skipped > 0 ? 'clickable' : ''}" id="summary-skipped-tile" title="${skipped > 0 ? 'Click to inspect skipped files' : 'No skipped files'}">
                <span class="summary-value">${skipped}</span>
                <span class="summary-label">Skipped</span>
            </div>
        `;
    },

    renderCleanMetrics(summary) {
        return `
            <div class="clean-metric">
                <span class="clean-metric-value">${summary.commits_scanned || 0}</span>
                <span class="clean-metric-label">Commits Scanned</span>
            </div>
            <div class="clean-metric">
                <span class="clean-metric-value">${summary.files_scanned || 0}</span>
                <span class="clean-metric-label">Files Analyzed</span>
            </div>
            <div class="clean-metric">
                <span class="clean-metric-value">${summary.historical_hunks_scanned || 0}</span>
                <span class="clean-metric-label">Diff Hunks</span>
            </div>
            <div class="clean-metric">
                <span class="clean-metric-value">${summary.skipped_files_count || 0}</span>
                <span class="clean-metric-label">Skipped Files</span>
            </div>
            <div class="clean-metric">
                <span class="clean-metric-value">${this.formatDuration(summary.elapsed_seconds || 0)}</span>
                <span class="clean-metric-label">Elapsed Time</span>
            </div>
        `;
    },

    renderPartialWarning() {
        const warning = document.createElement('div');
        warning.className = 'partial-warning disclaimer-banner';
        warning.style.marginBottom = '18px';
        warning.innerHTML = `
            <strong>Partial Coverage Notice:</strong>
            The scan completed but hit resource boundaries (150 MiB threshold or file/commit limits).
            Some files or historical commits may not have been analyzed.
        `;
        return warning;
    },

    renderRecentActivity(historyList) {
        if (!historyList || !historyList.length) {
            return `
                <div class="empty-state-box" style="padding: 24px 12px;">
                    <p>No recent scan activity recorded in memory.</p>
                </div>
            `;
        }

        return historyList.slice(0, 4).map(item => {
            const repo = (item.repository_url || item.job_id).replace('https://github.com/', '');
            const count = item.total_unique_findings ?? 0;
            const badgeStyle = item.scan_outcome === 'CLEAN'
                ? 'background: #f0fdf4; color: #16a34a; border: 1px solid #bbf7d0;'
                : count > 0
                    ? 'background: #fff7ed; color: #ea580c; border: 1px solid #fed7aa;'
                    : 'background: #f4f5f7; color: #64748b; border: 1px solid #e2e6ee;';

            return `
                <div class="activity-item">
                    <div class="activity-main">
                        <div class="activity-repo">${this.escapeHtml(repo)}</div>
                        <div class="activity-meta">${this.formatRelativeTime(item.created_at)} &bull; ${this.formatDuration(item.elapsed_seconds)} &bull; ${this.escapeHtml(item.status)}</div>
                    </div>
                    <span class="finding-badge" style="${badgeStyle}">${count} findings</span>
                    <button type="button" class="btn btn-secondary btn-sm btn-activity-view" data-job-id="${this.escapeHtml(item.job_id)}">Open</button>
                </div>
            `;
        }).join('');
    },

    getStatusBadgeHtml(status) {
        if (status === 'COMPLETED') {
            return `<span class="finding-badge" style="background: #f0fdf4; color: #15803d; border: 1px solid #bbf7d0;">COMPLETED</span>`;
        }
        if (status === 'FAILED') {
            return `<span class="finding-badge" style="background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca;">FAILED</span>`;
        }
        if (status === 'CANCELLED') {
            return `<span class="finding-badge" style="background: #f8fafc; color: #64748b; border: 1px solid #e2e8f0;">CANCELLED</span>`;
        }
        return `<span class="finding-badge" style="background: #eff6ff; color: #1d4ed8; border: 1px solid #bfdbfe;">${this.escapeHtml(status)}</span>`;
    },

    renderHistoryRows(historyList) {
        if (!historyList || !historyList.length) return '';

        return historyList.map(item => {
            const dateStr = item.created_at ? new Date(item.created_at).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : 'Recent';
            const repo = item.repository_url ? item.repository_url.replace('https://github.com/', '') : item.job_id;
            const totalFindings = item.total_unique_findings ?? 0;
            const duration = this.formatDuration(item.elapsed_seconds || 0);
            const statusBadge = this.getStatusBadgeHtml(item.status);
            const isCompleted = item.status === 'COMPLETED';
            const isActive = !['COMPLETED', 'FAILED', 'CANCELLED'].includes(item.status);

            let outcomeStyle = 'color: #64748b; font-weight: 500;';
            if (item.scan_outcome === 'CLEAN') {
                outcomeStyle = 'color: #16a34a; font-weight: 600;';
            } else if (totalFindings > 0) {
                outcomeStyle = 'color: #dc2626; font-weight: 600;';
            }

            return `
                <tr>
                    <td>${this.escapeHtml(dateStr)}</td>
                    <td><strong>${this.escapeHtml(repo)}</strong></td>
                    <td>${statusBadge}</td>
                    <td style="${outcomeStyle}">${this.escapeHtml(item.scan_outcome || '—')}</td>
                    <td><strong>${totalFindings}</strong></td>
                    <td>${duration}</td>
                    <td>
                        <div style="display: flex; gap: 6px;">
                            ${isActive ? `
                                <button type="button" class="btn btn-primary btn-sm btn-history-track" data-job-id="${this.escapeHtml(item.job_id)}">
                                    Track
                                </button>
                            ` : `
                                <button type="button" class="btn btn-secondary btn-sm btn-history-view" data-job-id="${this.escapeHtml(item.job_id)}" ${isCompleted ? '' : 'disabled'}>
                                    View
                                </button>
                                <button type="button" class="btn btn-secondary btn-sm btn-history-export" data-job-id="${this.escapeHtml(item.job_id)}" ${isCompleted ? '' : 'disabled'}>
                                    JSON
                                </button>
                            `}
                        </div>
                    </td>
                </tr>
            `;
        }).join('');
    },

    renderHistoryMobileCards(historyList) {
        if (!historyList || !historyList.length) return '';

        return historyList.map(item => {
            const dateStr = item.created_at ? new Date(item.created_at).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : 'Recent';
            const repo = item.repository_url ? item.repository_url.replace('https://github.com/', '') : item.job_id;
            const totalFindings = item.total_unique_findings ?? 0;
            const duration = this.formatDuration(item.elapsed_seconds || 0);
            const statusBadge = this.getStatusBadgeHtml(item.status);
            const isCompleted = item.status === 'COMPLETED';
            const isActive = !['COMPLETED', 'FAILED', 'CANCELLED'].includes(item.status);

            return `
                <div class="history-mobile-card">
                    <div class="history-mobile-top">
                        <div class="history-mobile-repo">${this.escapeHtml(repo)}</div>
                        ${statusBadge}
                    </div>
                    <div class="history-mobile-meta">
                        <span>${this.escapeHtml(dateStr)}</span>
                        <span>Outcome: <strong>${this.escapeHtml(item.scan_outcome || '—')}</strong></span>
                        <span>Findings: <strong>${totalFindings}</strong></span>
                        <span>Duration: ${duration}</span>
                    </div>
                    <div class="history-mobile-actions">
                        ${isActive ? `
                            <button type="button" class="btn btn-primary btn-sm btn-history-track" data-job-id="${this.escapeHtml(item.job_id)}">Track Live</button>
                        ` : `
                            <button type="button" class="btn btn-secondary btn-sm btn-history-view" data-job-id="${this.escapeHtml(item.job_id)}" ${isCompleted ? '' : 'disabled'}>View Findings</button>
                            <button type="button" class="btn btn-secondary btn-sm btn-history-export" data-job-id="${this.escapeHtml(item.job_id)}" ${isCompleted ? '' : 'disabled'}>Export JSON</button>
                        `}
                    </div>
                </div>
            `;
        }).join('');
    },

    generateMarkdownPreview(scanData) {
        if (!scanData || !scanData.summary) {
            return 'No completed scan selected. Run a scan or choose one from Scan History to preview and export its report.';
        }

        const s = scanData.summary;
        const sc = s.severity_counts || {};

        return `# SecretSentry Security Scan Report
*Target Repository:* ${scanData.repository_url || 'Unknown'}
*Job ID:* ${scanData.job_id}
*Scan Outcome:* ${scanData.scan_outcome}

## 1. Executive Summary
- Execution Status: ${scanData.status}
- Scanned Commits: ${s.commits_scanned || 0}
- Scanned Files: ${s.files_scanned || 0}
- Historical Hunks: ${s.historical_hunks_scanned || 0}
- Elapsed Time: ${this.formatDuration(s.elapsed_seconds || 0)}
- Total Unique Findings: ${s.total_unique_findings || 0}
- Total Occurrences: ${s.total_occurrences || 0}

## 2. Severity Breakdown
- CRITICAL: ${sc.CRITICAL || 0}
- HIGH: ${sc.HIGH || 0}
- MEDIUM: ${sc.MEDIUM || 0}
- LOW: ${sc.LOW || 0}
- INFORMATIONAL: ${sc.INFORMATIONAL || 0}

## 3. Governance Notice
${s.disclaimer || 'All findings represent unverified potential exposures. Review remediation guidelines before taking action.'}`;
    }
};
