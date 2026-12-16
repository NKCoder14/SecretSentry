/**
 * State Management - Centralized application state
 */

export const State = {
    currentView: 'overview',
    currentScreen: 'home',
    jobId: null,
    activeJobId: null,
    activeRepoUrl: null,
    currentRepoUrl: null,
    pollInterval: null,
    elapsedTimer: null,
    startTime: null,
    scanData: null,
    settings: null,
    filteredFindings: [],
    activeFilters: {
        severity: 'all',
        presence: 'all',
        category: 'all',
        confidence: 'all',
        assessment: 'all',
        search: ''
    },
    history: [],

    reset() {
        this.currentScreen = 'home';
        this.currentRepoUrl = null;
    },

    setHistoryFromServer(scans) {
        if (!Array.isArray(scans)) return;
        this.history = scans;
    },

    getAggregatedStats() {
        const totalScans = this.history.length;
        let totalFindings = 0;
        let criticalFindings = 0;
        let historicalOnlyFindings = 0;

        for (const item of this.history) {
            const sev = item.severity_counts || {};
            const pres = item.presence_counts || {};
            totalFindings += item.total_unique_findings ?? 0;
            criticalFindings += sev.CRITICAL ?? 0;
            historicalOnlyFindings += pres.HISTORICAL_ONLY ?? 0;
        }

        return {
            totalScans,
            totalFindings,
            criticalFindings,
            historicalOnlyFindings,
        };
    },

    set(key, value) {
        this[key] = value;
    },

    get(key) {
        return this[key];
    }
};
