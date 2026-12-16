/**
 * SecretSentry Frontend Application
 * Responsive, Animated Modular ES6 Architecture
 */

import { API } from './services/api.js';
import { State } from './services/state.js';
import { Components } from './components/ui.js';
import {
    switchView,
    showScreen,
    validateUrl,
    getStatusMessage,
    getStepFromStatus,
    getErrorInfo,
    debounce,
    animateNumber,
} from './utils.js';

(function () {
    'use strict';

    const screens = {
        home: document.getElementById('screen-home'),
        progress: document.getElementById('screen-progress'),
        clean: document.getElementById('screen-clean'),
        error: document.getElementById('screen-error'),
    };

    const el = {
        // Navigation & Header
        brandLink: document.getElementById('brand-link'),
        navTabs: document.querySelectorAll('.nav-tab-link'),
        mobileNavLinks: document.querySelectorAll('.mobile-nav-link'),
        btnMobileMenu: document.getElementById('btn-mobile-menu'),
        mobileNavDrawer: document.getElementById('mobile-nav-drawer'),
        navFindingsBadge: document.getElementById('nav-findings-badge'),
        mobileFindingsBadge: document.getElementById('mobile-findings-badge'),
        navScanPulse: document.getElementById('nav-scan-pulse'),
        navVersionBadge: document.getElementById('nav-version-badge'),
        systemStatusDot: document.getElementById('system-status-dot'),
        systemStatusText: document.getElementById('system-status-text'),
        btnThemeToggle: document.getElementById('btn-theme-toggle'),
        themeIconMoon: document.getElementById('theme-icon-moon'),
        themeIconSun: document.getElementById('theme-icon-sun'),
        btnSettings: document.getElementById('btn-settings'),

        // Live Scan Banner
        liveScanBanner: document.getElementById('live-scan-banner'),
        liveBannerStage: document.getElementById('live-banner-stage'),
        liveBannerTarget: document.getElementById('live-banner-target'),
        btnReturnLiveScan: document.getElementById('btn-return-live-scan'),

        // Overview Hero & Latest Scan
        btnQuickScan: document.getElementById('btn-quick-scan'),
        btnHeroDemoScan: document.getElementById('btn-hero-demo-scan'),
        btnHeroReports: document.getElementById('btn-hero-reports'),
        latestScanRepo: document.getElementById('latest-scan-repo'),
        latestScanJobId: document.getElementById('latest-scan-jobid'),
        latestScanBadge: document.getElementById('latest-scan-badge'),
        latestScanCount: document.getElementById('latest-scan-count'),
        latestScanSublabel: document.getElementById('latest-scan-sublabel'),
        latestSeverityDonut: document.getElementById('latest-severity-donut'),
        latestDonutLabel: document.getElementById('latest-donut-label'),
        latestSevCritical: document.getElementById('latest-sev-critical'),
        latestSevHigh: document.getElementById('latest-sev-high'),
        latestSevMedium: document.getElementById('latest-sev-medium'),
        latestSevLow: document.getElementById('latest-sev-low'),
        latestSevInfo: document.getElementById('latest-sev-info'),
        latestPresenceSummary: document.getElementById('latest-presence-summary'),
        latestPresenceBar: document.getElementById('latest-presence-bar'),
        latestScanMeta: document.getElementById('latest-scan-meta'),
        btnLatestViewFindings: document.getElementById('btn-latest-view-findings'),
        btnLatestViewReport: document.getElementById('btn-latest-view-report'),

        // Overview Metrics & Governance
        overviewActiveJobsLabel: document.getElementById('overview-active-jobs-label'),
        overviewTotalScans: document.getElementById('overview-total-scans'),
        overviewTotalFindings: document.getElementById('overview-total-findings'),
        overviewCriticalFindings: document.getElementById('overview-critical-findings'),
        overviewHistoricalFindings: document.getElementById('overview-historical-findings'),
        checkBackendIcon: document.getElementById('check-backend-icon'),
        checkBackendText: document.getElementById('check-backend-text'),
        checkFirstScanIcon: document.getElementById('check-first-scan-icon'),
        checkFirstScanText: document.getElementById('check-first-scan-text'),
        overviewRecentActivity: document.getElementById('overview-recent-activity'),
        btnOverviewAllHistory: document.getElementById('btn-overview-all-history'),
        btnOverviewSettings: document.getElementById('btn-overview-settings'),
        govCloneDepth: document.getElementById('gov-clone-depth'),
        govConcurrent: document.getElementById('gov-concurrent'),
        govScratchLimit: document.getElementById('gov-scratch-limit'),
        govTimeout: document.getElementById('gov-timeout'),

        // New Scan
        scanForm: document.getElementById('scan-form'),
        repoUrl: document.getElementById('repo-url'),
        urlValidationChip: document.getElementById('url-validation-chip'),
        urlError: document.getElementById('url-error'),
        scanBtn: document.getElementById('scan-btn'),
        btnDemoScanForm: document.getElementById('btn-demo-scan-form'),
        sampleButtons: document.querySelectorAll('.sample-repos .btn'),
        scopeDepth: document.getElementById('scope-depth'),
        scopeMaxFiles: document.getElementById('scope-max-files'),
        scopeBlobSize: document.getElementById('scope-blob-size'),
        scopeHunks: document.getElementById('scope-hunks'),
        scopeScratch: document.getElementById('scope-scratch'),
        scopeTimeout: document.getElementById('scope-timeout'),

        // Progress
        progressTargetLabel: document.getElementById('progress-target-label'),
        progressStageLabel: document.getElementById('progress-stage-label'),
        progressPercentLabel: document.getElementById('progress-percent-label'),
        progressBarFill: document.getElementById('progress-bar-fill'),
        progressStepper: document.getElementById('progress-stepper'),
        elapsedTime: document.getElementById('elapsed-time'),
        commitsScanned: document.getElementById('commits-scanned'),
        filesScanned: document.getElementById('files-scanned'),
        progressStatus: document.getElementById('progress-status'),
        progressEventLog: document.getElementById('progress-event-log'),
        cancelBtn: document.getElementById('cancel-btn'),

        // Clean & Error
        cleanMetrics: document.getElementById('clean-metrics'),
        cleanNewScan: document.getElementById('clean-new-scan'),
        cleanViewReports: document.getElementById('clean-view-reports'),
        errorTitle: document.getElementById('error-title'),
        errorMessage: document.getElementById('error-message'),
        errorDetails: document.getElementById('error-details'),
        errorRetry: document.getElementById('error-retry'),
        errorHome: document.getElementById('error-home'),

        // Findings
        findingsTargetPill: document.getElementById('findings-target-pill'),
        disclaimerText: document.getElementById('disclaimer-text'),
        findingsCoverageWarnings: document.getElementById('findings-coverage-warnings'),
        summaryBar: document.getElementById('summary-bar'),
        findingsList: document.getElementById('findings-list'),
        findingsEmptyState: document.getElementById('findings-empty-state'),
        findingsCountStrip: document.getElementById('findings-count-strip'),
        findingsMatchCount: document.getElementById('findings-match-count'),
        btnToggleExpandAll: document.getElementById('btn-toggle-expand-all'),
        btnInspectSkipped: document.getElementById('btn-inspect-skipped'),
        btnFindingsStartScan: document.getElementById('btn-findings-start-scan'),
        btnFindingsDemoScan: document.getElementById('btn-findings-demo-scan'),
        filterSeverity: document.getElementById('filter-severity'),
        filterPresence: document.getElementById('filter-presence'),
        filterCategory: document.getElementById('filter-category'),
        filterConfidence: document.getElementById('filter-confidence'),
        filterAssessment: document.getElementById('filter-assessment'),
        filterSearch: document.getElementById('filter-search'),
        btnResetFilters: document.getElementById('btn-reset-filters'),
        exportJson: document.getElementById('export-json'),
        exportMd: document.getElementById('export-md'),
        newScanBtn: document.getElementById('new-scan-btn'),

        // History
        historyTableBody: document.getElementById('history-table-body'),
        historyMobileList: document.getElementById('history-mobile-list'),
        historyEmpty: document.getElementById('history-empty'),
        btnRefreshHistory: document.getElementById('btn-refresh-history'),
        btnHistoryTopbarScan: document.getElementById('btn-history-topbar-scan'),
        btnHistoryNewScan: document.getElementById('btn-history-new-scan'),

        // Reports
        reportJobSelector: document.getElementById('report-job-selector'),
        reportTargetRepo: document.getElementById('report-target-repo'),
        reportJobId: document.getElementById('report-job-id'),
        reportRiskBadge: document.getElementById('report-risk-badge'),
        reportUniqueCount: document.getElementById('report-unique-count'),
        reportPreviewContent: document.getElementById('report-preview-content'),
        exportJsonReports: document.getElementById('export-json-reports'),
        exportMdReports: document.getElementById('export-md-reports'),
        copyMdReports: document.getElementById('copy-md-reports'),

        // Drawer & Toast
        drawerOverlay: document.getElementById('drawer-overlay'),
        drawer: document.getElementById('occurrence-drawer'),
        drawerTitle: document.getElementById('drawer-title'),
        drawerClose: document.getElementById('drawer-close'),
        drawerContent: document.getElementById('drawer-content'),
        toastContainer: document.getElementById('toast-container'),
    };

    // ─── Theme Toggle ────────────────────────────────────────────────────

    function applyTheme(theme) {
        const isDark = theme === 'dark';
        document.documentElement.setAttribute('data-theme', isDark ? 'dark' : 'light');
        if (el.themeIconMoon) el.themeIconMoon.classList.toggle('hidden', isDark);
        if (el.themeIconSun) el.themeIconSun.classList.toggle('hidden', !isDark);
    }

    function initTheme() {
        const saved = localStorage.getItem('secretsentry-theme');
        if (saved === 'dark' || saved === 'light') {
            applyTheme(saved);
        } else {
            applyTheme('light');
        }
    }

    function toggleTheme() {
        const current = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
        const next = current === 'dark' ? 'light' : 'dark';
        applyTheme(next);
        localStorage.setItem('secretsentry-theme', next);
    }

    // ─── Live Telemetry Log ──────────────────────────────────────────────

    let lastLoggedSignature = '';

    function resetProgressLog(targetUrl) {
        lastLoggedSignature = '';
        if (!el.progressEventLog) return;
        el.progressEventLog.innerHTML = '';
        appendProgressLog(`Queued scan for ${targetUrl}`);
    }

    function appendProgressLog(message) {
        if (!el.progressEventLog || !message) return;
        const sig = message.trim();
        if (sig === lastLoggedSignature) return;
        lastLoggedSignature = sig;

        const li = document.createElement('li');
        const time = new Date().toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
        li.innerHTML = `<span class="progress-event-time">[${time}]</span><span>${Components.escapeHtml(sig)}</span>`;
        el.progressEventLog.appendChild(li);
        el.progressEventLog.scrollTop = el.progressEventLog.scrollHeight;
    }

    // ─── Toast Feedback ──────────────────────────────────────────────────

    function showToast(message, isError = false) {
        if (!el.toastContainer) return;
        const toast = document.createElement('div');
        toast.className = `toast${isError ? ' error' : ''}`;
        toast.textContent = message;
        el.toastContainer.appendChild(toast);
        setTimeout(() => {
            toast.remove();
        }, 3500);
    }

    // ─── Mobile Menu ─────────────────────────────────────────────────────

    function setMobileMenuOpen(isOpen) {
        if (!el.mobileNavDrawer || !el.btnMobileMenu) return;
        el.mobileNavDrawer.classList.toggle('open', isOpen);
        el.mobileNavDrawer.setAttribute('aria-hidden', String(!isOpen));
        el.btnMobileMenu.setAttribute('aria-expanded', String(isOpen));
    }

    // ─── Drawer Helpers ──────────────────────────────────────────────────

    function openDrawer(title, htmlContent) {
        if (el.drawerTitle) el.drawerTitle.textContent = title;
        if (el.drawerContent) el.drawerContent.innerHTML = htmlContent;
        if (el.drawerOverlay) el.drawerOverlay.classList.remove('hidden');
        if (el.drawer) el.drawer.classList.remove('hidden');
    }

    function closeDrawer() {
        if (el.drawerOverlay) el.drawerOverlay.classList.add('hidden');
        if (el.drawer) el.drawer.classList.add('hidden');
    }

    async function openSettingsDrawer() {
        openDrawer('Engine Settings & Governance', '<p style="color: var(--text-muted);">Loading backend configuration...</p>');
        try {
            const settingsData = await API.getSettings();
            State.set('settings', settingsData);
            applyGovernanceSpecs(settingsData);
            if (el.drawerContent) {
                el.drawerContent.innerHTML = Components.renderSettingsDrawer(settingsData);
            }
        } catch (err) {
            if (el.drawerContent) {
                el.drawerContent.innerHTML = `<div class="error-details">Failed to load backend settings: ${Components.escapeHtml(err.message)}</div>`;
            }
        }
    }

    function openSkippedFilesDrawer() {
        const scanData = State.get('scanData');
        const skipped = scanData?.summary?.skipped_files || [];
        openDrawer(`Skipped Files (${skipped.length})`, Components.renderSkippedFilesDrawer(skipped));
    }

    // ─── Live Scan Banner ────────────────────────────────────────────────

    function updateLiveScanBanner() {
        const activeJobId = State.get('activeJobId');
        const currentView = State.get('currentView');
        const currentScreen = State.get('currentScreen');
        const isOnProgressScreen = currentView === 'scan' && currentScreen === 'progress';

        if (el.navScanPulse) {
            el.navScanPulse.classList.toggle('hidden', !activeJobId);
        }

        if (!el.liveScanBanner) return;
        if (activeJobId && !isOnProgressScreen) {
            el.liveScanBanner.classList.remove('hidden');
            if (el.liveBannerTarget) {
                el.liveBannerTarget.textContent = State.get('activeRepoUrl') || activeJobId;
            }
        } else {
            el.liveScanBanner.classList.add('hidden');
        }
    }

    // ─── Navigation ──────────────────────────────────────────────────────

    function navigateToView(viewName) {
        setMobileMenuOpen(false);
        switchView(viewName);
        updateLiveScanBanner();

        if (viewName === 'overview') {
            syncBackendData();
        } else if (viewName === 'findings') {
            renderFindingsView();
        } else if (viewName === 'history') {
            syncBackendData().then(renderScanHistory);
        } else if (viewName === 'reports') {
            updateReportsView();
        }
    }

    function setupNavigation() {
        el.navTabs.forEach(tab => {
            tab.addEventListener('click', () => {
                const target = tab.dataset.viewTarget;
                if (target) navigateToView(target);
            });
        });

        el.mobileNavLinks.forEach(link => {
            link.addEventListener('click', () => {
                const target = link.dataset.viewTarget;
                if (target) navigateToView(target);
            });
        });

        if (el.btnMobileMenu) {
            el.btnMobileMenu.addEventListener('click', () => {
                const isOpen = el.mobileNavDrawer?.classList.contains('open');
                setMobileMenuOpen(!isOpen);
            });
        }

        if (el.brandLink) {
            el.brandLink.addEventListener('click', (e) => {
                e.preventDefault();
                navigateToView('overview');
            });
        }

        if (el.btnReturnLiveScan) {
            el.btnReturnLiveScan.addEventListener('click', () => {
                switchView('scan');
                showScreen('progress', screens);
                updateLiveScanBanner();
            });
        }

        if (el.btnSettings) el.btnSettings.addEventListener('click', openSettingsDrawer);
        if (el.btnOverviewSettings) el.btnOverviewSettings.addEventListener('click', openSettingsDrawer);
        if (el.btnOverviewAllHistory) el.btnOverviewAllHistory.addEventListener('click', () => navigateToView('history'));
        if (el.btnQuickScan) {
            el.btnQuickScan.addEventListener('click', () => {
                resetScanForm();
                if (el.repoUrl) el.repoUrl.focus();
            });
        }
        if (el.btnHeroDemoScan) el.btnHeroDemoScan.addEventListener('click', triggerDemoScan);
        if (el.btnHeroReports) {
            el.btnHeroReports.addEventListener('click', async () => {
                await ensureLatestScanLoaded();
                navigateToView('reports');
            });
        }
        if (el.btnLatestViewFindings) {
            el.btnLatestViewFindings.addEventListener('click', async () => {
                const history = State.get('history');
                const latestCompleted = history.find(h => h.status === 'COMPLETED');
                if (latestCompleted) {
                    const job = await loadJobById(latestCompleted.job_id, latestCompleted.repository_url);
                    if (job) navigateToView('findings');
                } else {
                    resetScanForm();
                    showToast('No completed scan yet — submit a repository or run the Demo Scan.');
                }
            });
        }
        if (el.btnLatestViewReport) {
            el.btnLatestViewReport.addEventListener('click', async () => {
                const history = State.get('history');
                const latestCompleted = history.find(h => h.status === 'COMPLETED');
                if (latestCompleted) {
                    const job = await loadJobById(latestCompleted.job_id, latestCompleted.repository_url);
                    if (job) navigateToView('reports');
                } else {
                    resetScanForm();
                    showToast('No completed scan yet — submit a repository or run the Demo Scan.');
                }
            });
        }
    }

    // ─── Backend Synchronization ─────────────────────────────────────────

    async function checkEngineHealth() {
        try {
            const data = await API.healthCheck();
            if (el.systemStatusDot) {
                el.systemStatusDot.className = data.active_jobs > 0 ? 'status-dot busy' : 'status-dot';
            }
            if (el.systemStatusText) {
                el.systemStatusText.textContent = data.active_jobs > 0 ? `Active: ${data.active_jobs}` : 'Engine Ready';
            }
            if (el.navVersionBadge && data.version) {
                el.navVersionBadge.textContent = `v${data.version}`;
            }
            if (el.overviewActiveJobsLabel) {
                el.overviewActiveJobsLabel.textContent = `${data.active_jobs ?? 0} Active`;
            }
            if (el.checkBackendIcon) el.checkBackendIcon.classList.add('done');
            if (el.checkBackendText) el.checkBackendText.textContent = 'FastAPI scanning engine connected';
        } catch {
            if (el.systemStatusDot) el.systemStatusDot.className = 'status-dot error';
            if (el.systemStatusText) el.systemStatusText.textContent = 'Engine Offline';
            if (el.checkBackendIcon) el.checkBackendIcon.classList.remove('done');
            if (el.checkBackendText) el.checkBackendText.textContent = 'Backend disconnected';
        }
    }

    function applyGovernanceSpecs(s) {
        if (!s) return;
        if (el.govCloneDepth) el.govCloneDepth.textContent = `HEAD + ${s.git_clone_depth} Commits`;
        if (el.govConcurrent) el.govConcurrent.textContent = `${s.max_concurrent_scans} Max Active`;
        if (el.govScratchLimit) el.govScratchLimit.textContent = `${s.scratch_space_limit_mib} MiB Monitored`;
        if (el.govTimeout) el.govTimeout.textContent = `${s.scan_timeout_seconds}s Hard Limit`;

        if (el.scopeDepth) el.scopeDepth.textContent = s.git_clone_depth;
        if (el.scopeMaxFiles) el.scopeMaxFiles.textContent = Number(s.max_head_files).toLocaleString();
        if (el.scopeBlobSize) el.scopeBlobSize.textContent = `${Math.round(s.max_blob_size_kib / 1024)} MiB`;
        if (el.scopeHunks) el.scopeHunks.textContent = Number(s.max_historical_hunks).toLocaleString();
        if (el.scopeScratch) el.scopeScratch.textContent = `${s.scratch_space_limit_mib} MiB`;
        if (el.scopeTimeout) el.scopeTimeout.textContent = `${s.scan_timeout_seconds}s`;
    }

    async function loadEngineSettings() {
        try {
            const s = await API.getSettings();
            State.set('settings', s);
            applyGovernanceSpecs(s);
        } catch {
            // Keep default HTML fallback labels if backend offline
        }
    }

    async function syncBackendData() {
        await checkEngineHealth();
        try {
            const res = await API.listScans();
            State.setHistoryFromServer(res.scans || []);
            updateOverviewUI();
            if (State.get('currentView') === 'history') {
                renderScanHistory();
            }
        } catch (err) {
            console.error('Failed to sync scans:', err);
        }
    }

    async function ensureLatestScanLoaded() {
        if (State.get('scanData')) return;
        await syncBackendData();
        const latestCompleted = State.get('history').find(h => h.status === 'COMPLETED');
        if (latestCompleted) {
            await loadJobById(latestCompleted.job_id, latestCompleted.repository_url);
        }
    }

    async function loadJobById(jobId, repoUrlHint = null) {
        try {
            const job = await API.pollJob(jobId);
            if (!job.repository_url && repoUrlHint) {
                job.repository_url = repoUrlHint;
            }
            State.set('jobId', job.job_id);
            State.set('scanData', job);
            updateFindingsNavBadge(job);
            return job;
        } catch (err) {
            showToast(`Could not load scan: ${err.message}`, true);
            return null;
        }
    }

    // ─── Overview Dashboard Rendering ────────────────────────────────────

    function updateOverviewUI() {
        const stats = State.getAggregatedStats();
        const history = State.get('history');

        animateNumber(el.overviewTotalScans, stats.totalScans);
        animateNumber(el.overviewTotalFindings, stats.totalFindings);
        animateNumber(el.overviewCriticalFindings, stats.criticalFindings);
        animateNumber(el.overviewHistoricalFindings, stats.historicalOnlyFindings);

        if (el.checkFirstScanIcon) {
            el.checkFirstScanIcon.classList.toggle('done', stats.totalScans > 0);
        }
        if (el.checkFirstScanText) {
            el.checkFirstScanText.textContent = stats.totalScans > 0
                ? `${stats.totalScans} repository ${stats.totalScans === 1 ? 'scan' : 'scans'} recorded`
                : 'First repository scan pending';
        }

        // Latest Scan Card
        const latest = history.find(h => h.status === 'COMPLETED') || history[0];
        if (!latest) {
            if (el.latestScanRepo) el.latestScanRepo.textContent = 'No scans executed yet';
            if (el.latestScanJobId) el.latestScanJobId.textContent = 'Run a live GitHub scan or synthetic demo scan to begin';
            if (el.latestScanBadge) {
                el.latestScanBadge.className = 'risk-pill neutral';
                el.latestScanBadge.textContent = 'Awaiting Scan';
            }
            if (el.latestScanCount) {
                el.latestScanCount.className = 'latest-scan-big-num';
                el.latestScanCount.textContent = '0';
            }
            if (el.latestScanSublabel) el.latestScanSublabel.textContent = 'unique potential exposures detected';
            if (el.latestSevCritical) el.latestSevCritical.textContent = '0';
            if (el.latestSevHigh) el.latestSevHigh.textContent = '0';
            if (el.latestSevMedium) el.latestSevMedium.textContent = '0';
            if (el.latestSevLow) el.latestSevLow.textContent = '0';
            if (el.latestSevInfo) el.latestSevInfo.textContent = '0';
            if (el.latestPresenceSummary) el.latestPresenceSummary.textContent = 'HEAD: 0 • Historical: 0 • Both: 0';
            updatePresenceBar({ CURRENT_HEAD: 0, HISTORICAL_ONLY: 0, BOTH_CURRENT_AND_HISTORICAL: 0 }, 0);
            Components.renderSeverityDonut(el.latestSeverityDonut, el.latestDonutLabel, {}, 0);
            if (el.latestScanMeta) el.latestScanMeta.textContent = 'Duration: —';
        } else {
            const sev = latest.severity_counts || {};
            const pres = latest.presence_counts || {};
            const total = latest.total_unique_findings ?? 0;
            const repoDisplay = (latest.repository_url || '').replace('https://github.com/', '') || latest.job_id;

            if (el.latestScanRepo) el.latestScanRepo.textContent = repoDisplay;
            if (el.latestScanJobId) el.latestScanJobId.textContent = latest.job_id;

            if (el.latestScanBadge) {
                if (latest.scan_outcome === 'CLEAN') {
                    el.latestScanBadge.className = 'risk-pill clean';
                    el.latestScanBadge.textContent = 'Clean';
                } else if ((sev.CRITICAL || 0) > 0) {
                    el.latestScanBadge.className = 'risk-pill critical';
                    el.latestScanBadge.textContent = 'Critical Risk';
                } else if (total > 0) {
                    el.latestScanBadge.className = 'risk-pill high';
                    el.latestScanBadge.textContent = latest.scan_outcome === 'PARTIAL_COVERAGE' ? 'Partial • Exposures' : 'Exposures Found';
                } else {
                    el.latestScanBadge.className = 'risk-pill neutral';
                    el.latestScanBadge.textContent = latest.status;
                }
            }

            if (el.latestScanCount) {
                el.latestScanCount.className = `latest-scan-big-num ${total > 0 ? 'has-findings' : 'is-clean'}`;
                animateNumber(el.latestScanCount, total);
            }
            if (el.latestScanSublabel) {
                el.latestScanSublabel.textContent = total === 1
                    ? 'unique potential exposure detected'
                    : 'unique potential exposures detected';
            }

            animateNumber(el.latestSevCritical, sev.CRITICAL || 0);
            animateNumber(el.latestSevHigh, sev.HIGH || 0);
            animateNumber(el.latestSevMedium, sev.MEDIUM || 0);
            animateNumber(el.latestSevLow, sev.LOW || 0);
            animateNumber(el.latestSevInfo, sev.INFORMATIONAL || 0);

            const headCount = pres.CURRENT_HEAD || 0;
            const histCount = pres.HISTORICAL_ONLY || 0;
            const bothCount = pres.BOTH_CURRENT_AND_HISTORICAL || 0;
            if (el.latestPresenceSummary) {
                el.latestPresenceSummary.textContent = `HEAD: ${headCount} • Historical: ${histCount} • Both: ${bothCount}`;
            }
            updatePresenceBar(pres, total);
            Components.renderSeverityDonut(el.latestSeverityDonut, el.latestDonutLabel, sev, total);

            if (el.latestScanMeta) {
                el.latestScanMeta.textContent = `${Components.formatRelativeTime(latest.created_at)} • Duration: ${Components.formatDuration(latest.elapsed_seconds)}`;
            }
        }

        // Recent Activity Panel
        if (el.overviewRecentActivity) {
            el.overviewRecentActivity.innerHTML = Components.renderRecentActivity(history);
            el.overviewRecentActivity.querySelectorAll('.btn-activity-view').forEach(btn => {
                btn.addEventListener('click', async () => {
                    const jobId = btn.dataset.jobId;
                    const item = history.find(h => h.job_id === jobId);
                    if (item && !['COMPLETED', 'FAILED', 'CANCELLED'].includes(item.status)) {
                        beginJobTracking(item.job_id, item.repository_url || item.job_id);
                        return;
                    }
                    const job = await loadJobById(jobId, item?.repository_url);
                    if (job) {
                        navigateToView('findings');
                    }
                });
            });
        }
    }

    function updatePresenceBar(presenceCounts, total) {
        if (!el.latestPresenceBar) return;
        const headEl = el.latestPresenceBar.querySelector('.head');
        const histEl = el.latestPresenceBar.querySelector('.hist');
        const bothEl = el.latestPresenceBar.querySelector('.both');

        const head = presenceCounts?.CURRENT_HEAD || 0;
        const hist = presenceCounts?.HISTORICAL_ONLY || 0;
        const both = presenceCounts?.BOTH_CURRENT_AND_HISTORICAL || 0;
        const denom = Math.max(total || (head + hist + both), 1);

        if (headEl) headEl.style.width = total > 0 ? `${(head / denom) * 100}%` : '0%';
        if (histEl) histEl.style.width = total > 0 ? `${(hist / denom) * 100}%` : '0%';
        if (bothEl) bothEl.style.width = total > 0 ? `${(both / denom) * 100}%` : '0%';
    }

    // ─── Scan Submission & Demo Scan ─────────────────────────────────────

    function updateUrlValidationChip(val) {
        if (!el.urlValidationChip) return;
        const trimmed = (val || '').trim();
        if (!trimmed) {
            el.urlValidationChip.className = 'url-validation-chip';
            el.urlValidationChip.textContent = 'HTTPS GitHub URL';
            return;
        }
        if (validateUrl(trimmed)) {
            el.urlValidationChip.className = 'url-validation-chip valid';
            el.urlValidationChip.textContent = 'Valid Format';
        } else {
            el.urlValidationChip.className = 'url-validation-chip invalid';
            el.urlValidationChip.textContent = 'Expected: https://github.com/owner/repo';
        }
    }

    function setupScanScreen() {
        if (el.scanForm) {
            el.scanForm.addEventListener('submit', async (e) => {
                e.preventDefault();
                const url = el.repoUrl.value.trim();

                if (!validateUrl(url)) {
                    showUrlError('Please enter a valid canonical HTTPS GitHub repository URL (e.g. https://github.com/owner/repo)');
                    return;
                }

                clearUrlError();
                setScanLoading(true);

                try {
                    const response = await API.startScan(url);
                    beginJobTracking(response.job_id, url);
                } catch (error) {
                    showUrlError(error.message || 'Failed to initiate scan.');
                    setScanLoading(false);
                }
            });
        }

        if (el.btnDemoScanForm) {
            el.btnDemoScanForm.addEventListener('click', triggerDemoScan);
        }

        el.sampleButtons.forEach(btn => {
            btn.addEventListener('click', () => {
                if (btn.dataset.url && el.repoUrl) {
                    el.repoUrl.value = btn.dataset.url;
                    clearUrlError();
                    updateUrlValidationChip(btn.dataset.url);
                    el.repoUrl.focus();
                }
            });
        });

        if (el.repoUrl) {
            el.repoUrl.addEventListener('input', () => {
                clearUrlError();
                updateUrlValidationChip(el.repoUrl.value);
            });
        }
    }

    async function triggerDemoScan() {
        try {
            switchView('scan');
            showScreen('progress', screens);
            if (el.progressTargetLabel) {
                el.progressTargetLabel.textContent = 'Target: synthetic-demo-repo (Built-in Fixture)';
            }
            const response = await API.startDemoScan();
            beginJobTracking(response.job_id, 'synthetic-demo-repo (Built-in Fixture)');
        } catch (error) {
            showToast(`Demo scan failed: ${error.message}`, true);
            showScreen('home', screens);
        }
    }

    function beginJobTracking(jobId, targetUrl) {
        if (State.get('pollInterval')) clearTimeout(State.get('pollInterval'));
        stopElapsedTimer();

        State.set('jobId', jobId);
        State.set('activeJobId', jobId);
        State.set('activeRepoUrl', targetUrl);
        State.set('currentRepoUrl', targetUrl);

        switchView('scan');
        showScreen('progress', screens);
        updateLiveScanBanner();

        if (el.progressTargetLabel) {
            el.progressTargetLabel.textContent = `Target: ${targetUrl}`;
        }
        if (el.cancelBtn) {
            el.cancelBtn.disabled = false;
            el.cancelBtn.textContent = 'Cancel Scan';
        }
        if (el.elapsedTime) el.elapsedTime.textContent = '0s';
        if (el.commitsScanned) el.commitsScanned.textContent = '0';
        if (el.filesScanned) el.filesScanned.textContent = '0';
        if (el.progressBarFill) {
            el.progressBarFill.style.width = '14%';
            el.progressBarFill.classList.add('indeterminate');
        }
        if (el.progressStageLabel) el.progressStageLabel.textContent = 'Validating Repository';
        if (el.progressPercentLabel) el.progressPercentLabel.textContent = 'Stage 1 of 5';
        resetProgressLog(targetUrl);

        startElapsedTimer();
        pollJobStatus();
    }

    function showUrlError(msg) {
        if (el.urlError) el.urlError.textContent = msg;
        if (el.repoUrl) el.repoUrl.style.borderColor = 'var(--sev-critical)';
    }

    function clearUrlError() {
        if (el.urlError) el.urlError.textContent = '';
        if (el.repoUrl) el.repoUrl.style.borderColor = '';
    }

    function setScanLoading(loading) {
        if (!el.scanBtn) return;
        el.scanBtn.disabled = loading;
        const text = el.scanBtn.querySelector('.btn-text');
        const loader = el.scanBtn.querySelector('.btn-loader');
        if (text) text.classList.toggle('hidden', loading);
        if (loader) loader.classList.toggle('hidden', !loading);
    }

    // ─── Polling ─────────────────────────────────────────────────────────

    function startElapsedTimer() {
        State.set('startTime', Date.now());
        State.set('elapsedTimer', setInterval(() => {
            const elapsed = (Date.now() - State.get('startTime')) / 1000;
            if (el.elapsedTime) {
                el.elapsedTime.textContent = Components.formatDuration(elapsed);
            }
        }, 1000));
    }

    function stopElapsedTimer() {
        const timer = State.get('elapsedTimer');
        if (timer) {
            clearInterval(timer);
            State.set('elapsedTimer', null);
        }
    }

    async function pollJobStatus() {
        const jobId = State.get('activeJobId') || State.get('jobId');
        if (!jobId) return;

        try {
            const job = await API.pollJob(jobId);
            if (!job.repository_url && State.get('currentRepoUrl')) {
                job.repository_url = State.get('currentRepoUrl');
            }
            updateProgressUI(job);

            if (job.status === 'COMPLETED') {
                stopElapsedTimer();
                setScanLoading(false);
                State.set('activeJobId', null);
                State.set('activeRepoUrl', null);
                State.set('scanData', job);
                updateFindingsNavBadge(job);
                updateLiveScanBanner();
                await syncBackendData();
                handleCompletedScan(job);
            } else if (job.status === 'FAILED' || job.status === 'CANCELLED') {
                stopElapsedTimer();
                setScanLoading(false);
                State.set('activeJobId', null);
                State.set('activeRepoUrl', null);
                updateLiveScanBanner();
                await syncBackendData();
                handleScanError(job);
            } else {
                State.set('pollInterval', setTimeout(pollJobStatus, 1000));
            }
        } catch (error) {
            console.error('Job polling error:', error);
            if (error.status === 404 || error.status === 410) {
                stopElapsedTimer();
                setScanLoading(false);
                State.set('activeJobId', null);
                updateLiveScanBanner();
                handleScanError({
                    error_code: error.errorCode || 'ERR_JOB_NOT_FOUND',
                    job_id: jobId,
                    message: error.message,
                });
                return;
            }
            State.set('pollInterval', setTimeout(pollJobStatus, 2200));
        }
    }

    function updateProgressUI(job) {
        const stepNum = getStepFromStatus(job.status);
        const stageText = job.progress_stage || getStatusMessage(job.status);

        if (el.progressStatus) {
            el.progressStatus.textContent = job.message || getStatusMessage(job.status);
        }
        if (el.progressStageLabel) {
            el.progressStageLabel.textContent = stageText;
        }
        if (el.liveBannerStage) {
            el.liveBannerStage.textContent = `${stageText} (${job.status})`;
        }
        appendProgressLog(`${job.status} — ${job.message || stageText}`);

        updateStepper(stepNum);

        if (el.commitsScanned && job.progress_total !== undefined) {
            el.commitsScanned.textContent = job.progress_total;
        }
        if (el.filesScanned && job.progress_current !== undefined) {
            el.filesScanned.textContent = job.progress_current;
        }

        if (el.progressBarFill && el.progressPercentLabel) {
            if (job.progress_total > 0) {
                const ratio = Math.min(1, Math.max(0, job.progress_current / job.progress_total));
                const stageBase = (stepNum - 1) * 20;
                const pct = Math.min(98, Math.round(stageBase + ratio * 20));
                el.progressBarFill.classList.remove('indeterminate');
                el.progressBarFill.style.width = `${pct}%`;
                el.progressPercentLabel.textContent = `${job.progress_current} / ${job.progress_total} • ${pct}%`;
            } else {
                const pct = Math.min(95, stepNum * 18);
                el.progressBarFill.classList.add('indeterminate');
                el.progressBarFill.style.width = `${pct}%`;
                el.progressPercentLabel.textContent = `Stage ${stepNum} of 5`;
            }
        }
    }

    function updateStepper(currentStep) {
        if (!el.progressStepper) return;
        const steps = el.progressStepper.querySelectorAll('.step');
        steps.forEach((step, index) => {
            const stepNum = index + 1;
            step.classList.remove('active', 'completed');
            if (stepNum < currentStep) step.classList.add('completed');
            else if (stepNum === currentStep) step.classList.add('active');
        });
    }

    function updateFindingsNavBadge(job) {
        const count = job?.findings?.length || 0;
        [el.navFindingsBadge, el.mobileFindingsBadge].forEach(badge => {
            if (!badge) return;
            if (count > 0) {
                badge.textContent = String(count);
                badge.classList.remove('hidden');
            } else {
                badge.classList.add('hidden');
            }
        });
    }

    function handleCompletedScan(job) {
        const outcome = job.scan_outcome;
        if (outcome === 'CLEAN' || (!job.findings || job.findings.length === 0)) {
            showCleanState(job);
        } else {
            navigateToView('findings');
        }
    }

    function showCleanState(job) {
        showScreen('clean', screens);
        const summary = job.summary || {};
        if (el.cleanMetrics) {
            el.cleanMetrics.innerHTML = Components.renderCleanMetrics(summary);
        }
        const existingWarn = document.querySelector('#screen-clean .partial-warning');
        if (existingWarn) existingWarn.remove();

        if (job.scan_outcome === 'PARTIAL_COVERAGE' && el.cleanMetrics) {
            const warning = Components.renderPartialWarning();
            el.cleanMetrics.parentNode.insertBefore(warning, el.cleanMetrics.nextSibling);
        }
    }

    function handleScanError(job) {
        showScreen('error', screens);
        const errorInfo = getErrorInfo(job.error_code);
        if (el.errorTitle) el.errorTitle.textContent = errorInfo.title;
        if (el.errorMessage) el.errorMessage.textContent = job.message || errorInfo.msg;
        if (el.errorDetails) {
            el.errorDetails.innerHTML = `
                <strong>Error Code:</strong> ${Components.escapeHtml(job.error_code || 'ERR_INTERNAL_FAILURE')}<br>
                <strong>Job ID:</strong> ${Components.escapeHtml(job.job_id || '—')}
            `;
        }
    }

    // ─── Findings Explorer ───────────────────────────────────────────────

    function renderFindingsView() {
        const job = State.get('scanData');
        if (!job) {
            if (el.findingsTargetPill) el.findingsTargetPill.classList.add('hidden');
            if (el.findingsCoverageWarnings) el.findingsCoverageWarnings.innerHTML = '';
            if (el.summaryBar) el.summaryBar.innerHTML = '';
            if (el.findingsList) el.findingsList.innerHTML = '';
            if (el.findingsCountStrip) el.findingsCountStrip.classList.add('hidden');
            if (el.findingsEmptyState) el.findingsEmptyState.classList.remove('hidden');
            return;
        }

        if (el.findingsEmptyState) el.findingsEmptyState.classList.add('hidden');
        if (el.findingsTargetPill) {
            const target = (job.repository_url || job.job_id).replace('https://github.com/', '');
            el.findingsTargetPill.textContent = target;
            el.findingsTargetPill.classList.remove('hidden');
        }
        if (el.disclaimerText && job.summary?.disclaimer) {
            el.disclaimerText.textContent = job.summary.disclaimer;
        }
        if (el.findingsCoverageWarnings) {
            el.findingsCoverageWarnings.innerHTML = Components.renderCoverageWarnings(job);
        }
        if (el.summaryBar && job.summary) {
            el.summaryBar.innerHTML = Components.renderSummaryBar(job.summary);
            const skippedTile = document.getElementById('summary-skipped-tile');
            if (skippedTile && (job.summary.skipped_files_count || 0) > 0) {
                skippedTile.addEventListener('click', openSkippedFilesDrawer);
            }
            el.summaryBar.querySelectorAll('.summary-item[data-severity]').forEach(tile => {
                tile.addEventListener('click', () => {
                    const sev = tile.dataset.severity || 'all';
                    if (el.filterSeverity) {
                        el.filterSeverity.value = el.filterSeverity.value === sev && sev !== 'all' ? 'all' : sev;
                    }
                    applyFindingsFilters();
                });
            });
        }
        if (el.btnInspectSkipped) {
            const skippedCount = job.summary?.skipped_files_count || 0;
            el.btnInspectSkipped.classList.toggle('hidden', skippedCount === 0);
            el.btnInspectSkipped.textContent = `Inspect Skipped Files (${skippedCount})`;
        }

        applyFindingsFilters();
    }

    function applyFindingsFilters() {
        const scanData = State.get('scanData');
        if (!scanData) return;

        const filters = {
            severity: el.filterSeverity ? el.filterSeverity.value : 'all',
            presence: el.filterPresence ? el.filterPresence.value : 'all',
            category: el.filterCategory ? el.filterCategory.value : 'all',
            confidence: el.filterConfidence ? el.filterConfidence.value : 'all',
            assessment: el.filterAssessment ? el.filterAssessment.value : 'all',
            search: el.filterSearch ? el.filterSearch.value.toLowerCase().trim() : '',
        };
        State.set('activeFilters', filters);

        const hasActiveFilter = filters.severity !== 'all' ||
            filters.presence !== 'all' ||
            filters.category !== 'all' ||
            filters.confidence !== 'all' ||
            filters.assessment !== 'all' ||
            Boolean(filters.search);

        if (el.btnResetFilters) {
            el.btnResetFilters.classList.toggle('hidden', !hasActiveFilter);
        }

        const allFindings = scanData.findings || [];
        const filtered = allFindings.filter(f => {
            if (filters.severity !== 'all' && f.severity !== filters.severity) return false;
            if (filters.presence !== 'all' && f.presence !== filters.presence) return false;
            if (filters.category !== 'all' && f.detector_category !== filters.category) return false;
            if (filters.confidence !== 'all' && f.confidence !== filters.confidence) return false;
            if (filters.assessment !== 'all' && f.credential_assessment !== filters.assessment) return false;
            if (filters.search) {
                const occText = (f.occurrences || []).map(o => `${o.file_path} ${o.commit_hash} ${o.commit_author || ''}`).join(' ');
                const haystack = `${f.rule_name || ''} ${f.rule_id || ''} ${f.masked_value || ''} ${f.detector_category || ''} ${occText}`.toLowerCase();
                if (!haystack.includes(filters.search)) return false;
            }
            return true;
        });

        State.set('filteredFindings', filtered);

        if (el.summaryBar) {
            el.summaryBar.querySelectorAll('.summary-item[data-severity]').forEach(tile => {
                const isMatch = tile.dataset.severity === filters.severity && filters.severity !== 'all';
                tile.classList.toggle('active-filter', isMatch);
            });
        }

        if (el.findingsCountStrip && el.findingsMatchCount) {
            el.findingsCountStrip.classList.remove('hidden');
            el.findingsMatchCount.textContent = `Showing ${filtered.length} of ${allFindings.length} unique findings`;
        }
        if (el.btnToggleExpandAll) {
            el.btnToggleExpandAll.textContent = 'Expand All';
        }

        renderFindingsList(filtered);
    }

    function resetFindingsFilters() {
        if (el.filterSeverity) el.filterSeverity.value = 'all';
        if (el.filterPresence) el.filterPresence.value = 'all';
        if (el.filterCategory) el.filterCategory.value = 'all';
        if (el.filterConfidence) el.filterConfidence.value = 'all';
        if (el.filterAssessment) el.filterAssessment.value = 'all';
        if (el.filterSearch) el.filterSearch.value = '';
        applyFindingsFilters();
    }

    function renderFindingsList(findings) {
        if (!el.findingsList) return;

        const scanData = State.get('scanData');
        if (scanData && (!scanData.findings || scanData.findings.length === 0)) {
            el.findingsList.innerHTML = `
                <div class="card-panel empty-state-box">
                    <h3>Clean Scan — Zero Potential Secrets</h3>
                    <p style="margin-top: 6px;">No exposed credentials were found in <strong>${Components.escapeHtml(scanData.repository_url || scanData.job_id)}</strong>.</p>
                </div>
            `;
            return;
        }

        if (!findings || findings.length === 0) {
            el.findingsList.innerHTML = `
                <div class="card-panel empty-state-box">
                    <p>No findings match the current filter criteria.</p>
                </div>
            `;
            return;
        }

        el.findingsList.innerHTML = findings.map((f, idx) =>
            Components.renderFindingCard(f, idx)
        ).join('');

        el.findingsList.querySelectorAll('.finding-header').forEach(header => {
            header.addEventListener('click', toggleFindingAccordion);
            header.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    toggleFindingAccordion(e);
                }
            });
        });

        el.findingsList.querySelectorAll('.btn-inspect-occurrence').forEach(btn => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                const fIdx = Number(btn.dataset.findingIndex);
                const oIdx = Number(btn.dataset.occIndex);
                const finding = findings[fIdx];
                const occ = finding?.occurrences?.[oIdx];
                if (finding && occ) {
                    openDrawer(`Occurrence: ${occ.file_path}`, Components.renderOccurrenceDrawer(finding, occ));
                }
            });
        });

        el.findingsList.querySelectorAll('.btn-copy-remediation').forEach(btn => {
            btn.addEventListener('click', async (e) => {
                e.stopPropagation();
                const fIdx = Number(btn.dataset.findingIndex);
                const finding = findings[fIdx];
                const rem = finding?.remediation;
                if (!rem) return;

                const text = [
                    `Remediation for ${finding.rule_name} (${finding.rule_id})`,
                    `1. Revocation: ${rem.priority_1_revocation}`,
                    `2. Audit: ${rem.priority_2_audit}`,
                    `3. History: ${rem.priority_3_history}`,
                    `4. Prevention: ${rem.priority_4_prevention}`,
                ].join('\n');

                try {
                    await navigator.clipboard.writeText(text);
                    showToast('Remediation checklist copied to clipboard.');
                } catch {
                    showToast('Clipboard access unavailable in this browser context.', true);
                }
            });
        });
    }

    function toggleFindingAccordion(e) {
        const card = e.currentTarget.closest('.finding-card');
        if (!card) return;
        const wasExpanded = card.classList.contains('expanded');

        document.querySelectorAll('.finding-card.expanded').forEach(c => {
            if (c !== card) {
                c.classList.remove('expanded');
                const h = c.querySelector('.finding-header');
                if (h) h.setAttribute('aria-expanded', 'false');
            }
        });

        card.classList.toggle('expanded', !wasExpanded);
        const header = card.querySelector('.finding-header');
        if (header) header.setAttribute('aria-expanded', String(!wasExpanded));
    }

    // ─── Scan History ────────────────────────────────────────────────────

    function renderScanHistory() {
        const history = State.get('history');
        if (!el.historyTableBody) return;

        if (!history || history.length === 0) {
            el.historyTableBody.innerHTML = '';
            if (el.historyMobileList) el.historyMobileList.innerHTML = '';
            if (el.historyEmpty) el.historyEmpty.classList.remove('hidden');
            return;
        }

        if (el.historyEmpty) el.historyEmpty.classList.add('hidden');
        el.historyTableBody.innerHTML = Components.renderHistoryRows(history);
        if (el.historyMobileList) {
            el.historyMobileList.innerHTML = Components.renderHistoryMobileCards(history);
        }

        const attachHistoryHandlers = (container) => {
            if (!container) return;
            container.querySelectorAll('.btn-history-view').forEach(btn => {
                btn.addEventListener('click', async () => {
                    const jobId = btn.dataset.jobId;
                    const item = history.find(h => h.job_id === jobId);
                    const job = await loadJobById(jobId, item?.repository_url);
                    if (job) navigateToView('findings');
                });
            });
            container.querySelectorAll('.btn-history-export').forEach(btn => {
                btn.addEventListener('click', () => triggerExport(btn.dataset.jobId, 'json'));
            });
            container.querySelectorAll('.btn-history-track').forEach(btn => {
                btn.addEventListener('click', () => {
                    const jobId = btn.dataset.jobId;
                    const item = history.find(h => h.job_id === jobId);
                    beginJobTracking(jobId, item?.repository_url || jobId);
                });
            });
        };

        attachHistoryHandlers(el.historyTableBody);
        attachHistoryHandlers(el.historyMobileList);
    }

    // ─── Reports Center ──────────────────────────────────────────────────

    function populateReportSelector(selectedJobId) {
        if (!el.reportJobSelector) return;
        const completed = State.get('history').filter(h => h.status === 'COMPLETED');
        if (completed.length === 0) {
            el.reportJobSelector.innerHTML = '<option value="">No completed scans available</option>';
            el.reportJobSelector.disabled = true;
            return;
        }

        el.reportJobSelector.disabled = false;
        el.reportJobSelector.innerHTML = completed.map(item => {
            const repo = (item.repository_url || item.job_id).replace('https://github.com/', '');
            const count = item.total_unique_findings ?? 0;
            return `<option value="${Components.escapeHtml(item.job_id)}">${Components.escapeHtml(repo)} (${count} findings)</option>`;
        }).join('');

        if (selectedJobId && completed.some(c => c.job_id === selectedJobId)) {
            el.reportJobSelector.value = selectedJobId;
        }
    }

    async function updateReportsView() {
        await syncBackendData();
        await ensureLatestScanLoaded();
        const scanData = State.get('scanData');

        populateReportSelector(scanData?.job_id);
        renderReportDetails(scanData);
    }

    async function renderReportDetails(scanData) {
        if (el.reportTargetRepo) {
            el.reportTargetRepo.textContent = scanData?.repository_url || '—';
        }
        if (el.reportJobId) {
            el.reportJobId.textContent = scanData?.job_id || '—';
        }
        if (el.reportUniqueCount) {
            const unique = scanData?.summary?.total_unique_findings ?? 0;
            const occs = scanData?.summary?.total_occurrences ?? 0;
            el.reportUniqueCount.textContent = `${unique} / ${occs}`;
        }
        if (el.reportRiskBadge) {
            const count = scanData?.summary?.total_unique_findings || 0;
            el.reportRiskBadge.textContent = !scanData
                ? 'Awaiting Scan'
                : `${scanData.scan_outcome || 'COMPLETED'} (${count} ${count === 1 ? 'Issue' : 'Issues'})`;
        }

        if (!el.reportPreviewContent) return;
        if (!scanData || scanData.status !== 'COMPLETED') {
            el.reportPreviewContent.textContent = Components.generateMarkdownPreview(scanData);
            return;
        }

        el.reportPreviewContent.textContent = 'Loading sanitized Markdown report preview from backend...';
        try {
            const md = await API.fetchExportMarkdown(scanData.job_id);
            el.reportPreviewContent.textContent = md;
        } catch {
            el.reportPreviewContent.textContent = Components.generateMarkdownPreview(scanData);
        }
    }

    async function triggerExport(jobId, format) {
        if (!jobId) {
            showToast('No completed scan selected to export. Run a scan first.', true);
            return;
        }
        try {
            await API.exportReport(jobId, format);
            showToast(`Downloaded ${format.toUpperCase()} report.`);
        } catch (err) {
            showToast(err.message || 'Export failed.', true);
        }
    }

    // ─── Reset & Global Events ───────────────────────────────────────────

    function resetScanForm() {
        setScanLoading(false);
        if (el.repoUrl) {
            el.repoUrl.value = '';
            clearUrlError();
            updateUrlValidationChip('');
        }
        showScreen('home', screens);
        navigateToView('scan');
    }

    function setupGlobalListeners() {
        if (el.cancelBtn) {
            el.cancelBtn.addEventListener('click', async () => {
                const jobId = State.get('activeJobId') || State.get('jobId');
                if (!jobId) return;
                el.cancelBtn.disabled = true;
                el.cancelBtn.textContent = 'Cancelling...';
                try {
                    const res = await API.cancelJob(jobId);
                    showToast(res.message || 'Cancellation requested.');
                } catch (err) {
                    showToast(`Cancel failed: ${err.message}`, true);
                    el.cancelBtn.disabled = false;
                    el.cancelBtn.textContent = 'Cancel Scan';
                }
            });
        }

        if (el.cleanNewScan) el.cleanNewScan.addEventListener('click', resetScanForm);
        if (el.cleanViewReports) el.cleanViewReports.addEventListener('click', () => navigateToView('reports'));
        if (el.errorRetry) el.errorRetry.addEventListener('click', resetScanForm);
        if (el.errorHome) el.errorHome.addEventListener('click', () => navigateToView('overview'));
        if (el.newScanBtn) el.newScanBtn.addEventListener('click', resetScanForm);
        if (el.btnFindingsStartScan) el.btnFindingsStartScan.addEventListener('click', resetScanForm);
        if (el.btnFindingsDemoScan) el.btnFindingsDemoScan.addEventListener('click', triggerDemoScan);
        if (el.btnHistoryTopbarScan) el.btnHistoryTopbarScan.addEventListener('click', resetScanForm);
        if (el.btnHistoryNewScan) el.btnHistoryNewScan.addEventListener('click', resetScanForm);
        if (el.btnInspectSkipped) el.btnInspectSkipped.addEventListener('click', openSkippedFilesDrawer);
        if (el.btnThemeToggle) el.btnThemeToggle.addEventListener('click', toggleTheme);
        if (el.btnToggleExpandAll) {
            el.btnToggleExpandAll.addEventListener('click', () => {
                const cards = el.findingsList?.querySelectorAll('.finding-card') || [];
                if (!cards.length) return;
                const anyCollapsed = Array.from(cards).some(c => !c.classList.contains('expanded'));
                cards.forEach(c => {
                    c.classList.toggle('expanded', anyCollapsed);
                    const h = c.querySelector('.finding-header');
                    if (h) h.setAttribute('aria-expanded', String(anyCollapsed));
                });
                el.btnToggleExpandAll.textContent = anyCollapsed ? 'Collapse All' : 'Expand All';
            });
        }

        if (el.btnRefreshHistory) {
            el.btnRefreshHistory.addEventListener('click', async () => {
                await syncBackendData();
                renderScanHistory();
                showToast('Scan history refreshed.');
            });
        }

        // Findings filters
        if (el.filterSeverity) el.filterSeverity.addEventListener('change', applyFindingsFilters);
        if (el.filterPresence) el.filterPresence.addEventListener('change', applyFindingsFilters);
        if (el.filterCategory) el.filterCategory.addEventListener('change', applyFindingsFilters);
        if (el.filterConfidence) el.filterConfidence.addEventListener('change', applyFindingsFilters);
        if (el.filterAssessment) el.filterAssessment.addEventListener('change', applyFindingsFilters);
        if (el.filterSearch) el.filterSearch.addEventListener('input', debounce(applyFindingsFilters, 220));
        if (el.btnResetFilters) el.btnResetFilters.addEventListener('click', resetFindingsFilters);

        // Reports selector & copy
        if (el.reportJobSelector) {
            el.reportJobSelector.addEventListener('change', async () => {
                const selectedId = el.reportJobSelector.value;
                if (!selectedId) return;
                const item = State.get('history').find(h => h.job_id === selectedId);
                const job = await loadJobById(selectedId, item?.repository_url);
                if (job) renderReportDetails(job);
            });
        }

        if (el.copyMdReports) {
            el.copyMdReports.addEventListener('click', async () => {
                const text = el.reportPreviewContent?.textContent || '';
                if (!text || !State.get('jobId')) {
                    showToast('No report preview available to copy.', true);
                    return;
                }
                try {
                    await navigator.clipboard.writeText(text);
                    showToast('Markdown report preview copied to clipboard.');
                } catch {
                    showToast('Clipboard access unavailable in this browser context.', true);
                }
            });
        }

        // Exports
        if (el.exportJson) el.exportJson.addEventListener('click', () => triggerExport(State.get('jobId'), 'json'));
        if (el.exportMd) el.exportMd.addEventListener('click', () => triggerExport(State.get('jobId'), 'markdown'));
        if (el.exportJsonReports) el.exportJsonReports.addEventListener('click', () => triggerExport(State.get('jobId'), 'json'));
        if (el.exportMdReports) el.exportMdReports.addEventListener('click', () => triggerExport(State.get('jobId'), 'markdown'));

        // Drawer close
        if (el.drawerClose) el.drawerClose.addEventListener('click', closeDrawer);
        if (el.drawerOverlay) el.drawerOverlay.addEventListener('click', closeDrawer);
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                closeDrawer();
                setMobileMenuOpen(false);
            }
        });
    }

    // ─── Init ────────────────────────────────────────────────────────────

    function init() {
        initTheme();
        setupNavigation();
        setupScanScreen();
        setupGlobalListeners();

        loadEngineSettings();
        navigateToView('overview');
        showScreen('home', screens);

        setInterval(checkEngineHealth, 10000);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
