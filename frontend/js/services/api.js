/**
 * SecretSentry API Client
 * Communicates with FastAPI backend endpoints without altering backend contract.
 */

const API_BASE_URL =
    window.location.port === "5500" ? "http://127.0.0.1:8000" : "";

export const API = {
    async request(endpoint, options = {}) {
        const response = await fetch(`${API_BASE_URL}${endpoint}`, {
            ...options,
            headers: {
                "Content-Type": "application/json",
                ...options.headers,
            },
        });

        const data = await response.json().catch(() => ({}));

        if (!response.ok) {
            const err = new Error(
                data.detail || data.message || `HTTP ${response.status}`
            );
            err.status = response.status;
            err.errorCode = data.error_code || null;
            err.jobId = data.job_id || null;
            throw err;
        }

        return data;
    },

    async startScan(url) {
        return this.request("/api/v1/scans", {
            method: "POST",
            body: JSON.stringify({ repository_url: url }),
        });
    },

    async startDemoScan() {
        return this.request("/api/v1/scans/demo", {
            method: "POST",
        });
    },

    async listScans() {
        return this.request("/api/v1/scans");
    },

    async pollJob(jobId) {
        return this.request(`/api/v1/scans/${jobId}`);
    },

    async cancelJob(jobId) {
        return this.request(`/api/v1/scans/${jobId}/cancel`, {
            method: "POST",
        });
    },

    async fetchExportMarkdown(jobId) {
        const response = await fetch(
            `${API_BASE_URL}/api/v1/scans/${jobId}/export?format=markdown`
        );
        if (!response.ok) {
            const errData = await response.json().catch(() => ({}));
            throw new Error(errData.message || `Failed to load report preview: HTTP ${response.status}`);
        }
        return response.text();
    },

    async exportReport(jobId, format) {
        const response = await fetch(
            `${API_BASE_URL}/api/v1/scans/${jobId}/export?format=${format}`
        );

        if (!response.ok) {
            const errData = await response.json().catch(() => ({}));
            throw new Error(errData.message || `Export failed: HTTP ${response.status}`);
        }

        const blob = await response.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        const ext = format === "markdown" ? "md" : format;

        a.href = url;
        a.download = `secretsentry-report-${jobId}.${ext}`;
        document.body.appendChild(a);
        a.click();
        a.remove();

        URL.revokeObjectURL(url);
    },

    async getSettings() {
        return this.request("/api/v1/settings");
    },

    async healthCheck() {
        return this.request("/health");
    },
};
