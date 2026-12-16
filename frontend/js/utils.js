/**
 * Utility functions for the SecretSentry frontend
 */

import { State } from './services/state.js';

/**
 * Debounce function calls
 */
export function debounce(fn, delay) {
    let timeoutId;
    return (...args) => {
        clearTimeout(timeoutId);
        timeoutId = setTimeout(() => fn(...args), delay);
    };
}

/**
 * Animate a numeric counter smoothly from its current text value to targetValue.
 */
export function animateNumber(element, targetValue, duration = 480) {
    if (!element) return;
    const target = Number(targetValue) || 0;
    const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced) {
        element.textContent = String(target);
        return;
    }

    const startVal = parseInt(element.textContent, 10);
    const from = Number.isFinite(startVal) ? startVal : 0;
    if (from === target) {
        element.textContent = String(target);
        return;
    }

    const startTime = performance.now();
    function tick(now) {
        const elapsed = now - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        const current = Math.round(from + (target - from) * eased);
        element.textContent = String(current);
        if (progress < 1) {
            requestAnimationFrame(tick);
        }
    }
    requestAnimationFrame(tick);
}

/**
 * Switch top-level view (overview, scan, findings, history, reports)
 */
export function switchView(viewName) {
    const tabItems = document.querySelectorAll('.nav-tab-item');
    tabItems.forEach(tab => {
        tab.classList.toggle('active', tab.dataset.tab === viewName);
    });

    const mobileLinks = document.querySelectorAll('.mobile-nav-link');
    mobileLinks.forEach(link => {
        link.classList.toggle('active', link.dataset.viewTarget === viewName);
    });

    const viewContainers = document.querySelectorAll('.view-container');
    viewContainers.forEach(container => {
        container.classList.toggle('active', container.dataset.view === viewName);
    });

    State.set('currentView', viewName);
}

/**
 * Show a specific screen within the scan workflow (home, progress, clean, error)
 */
export function showScreen(screenName, screens) {
    Object.values(screens).forEach(screen => {
        if (screen) {
            screen.classList.remove('active');
            screen.classList.add('hidden');
        }
    });
    if (screens[screenName]) {
        screens[screenName].classList.remove('hidden');
        screens[screenName].classList.add('active');
    }
    State.set('currentScreen', screenName);
}

/**
 * Validate GitHub URL format (mirrors backend GITHUB_URL_PATTERN)
 */
export function validateUrl(url) {
    if (!url || typeof url !== 'string') return false;
    const trimmed = url.trim();
    const pattern = /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\.git)?$/;
    return pattern.test(trimmed) && !trimmed.includes('@') && !trimmed.includes('?') && !trimmed.includes('#');
}

/**
 * Human-readable status message matching backend JobStatus enum
 */
export function getStatusMessage(status) {
    const messages = {
        'QUEUED': 'Waiting in job queue...',
        'VALIDATING': 'Validating repository on GitHub...',
        'CLONING': 'Cloning repository working tree...',
        'SCANNING_HEAD': 'Scanning current HEAD files...',
        'SCANNING_HISTORY': 'Scanning historical commit diffs...',
        'COMPILING_REPORT': 'Compiling and deduplicating report...',
        'COMPLETED': 'Scan completed successfully!',
        'FAILED': 'Scan failed',
        'CANCELLED': 'Scan cancelled by user'
    };
    return messages[status] || status;
}

/**
 * Map job status to progress stepper step (1-5)
 */
export function getStepFromStatus(status) {
    const stepMap = {
        'QUEUED': 1,
        'VALIDATING': 1,
        'CLONING': 2,
        'SCANNING_HEAD': 3,
        'SCANNING_HISTORY': 4,
        'COMPILING_REPORT': 5,
        'COMPLETED': 5,
        'FAILED': 5,
        'CANCELLED': 5
    };
    return stepMap[status] || 1;
}

/**
 * Map backend ErrorCode values to UI title & message
 */
export function getErrorInfo(errorCode) {
    const messages = {
        'ERR_INVALID_URL': { title: 'Invalid URL Format', msg: 'The repository URL must be a canonical HTTPS GitHub URL (e.g. https://github.com/owner/repo) without credentials or query parameters.' },
        'ERR_REPO_NOT_FOUND': { title: 'Repository Not Found', msg: 'The repository does not exist or is private/inaccessible. SecretSentry only scans publicly accessible GitHub repositories.' },
        'ERR_API_RATE_LIMITED': { title: 'GitHub API Rate Limited', msg: 'GitHub REST API rate limit exceeded. Please try again shortly.' },
        'ERR_GIT_TRANSPORT_RATE_LIMITED': { title: 'Git Transport Rate Limited', msg: 'GitHub Git network transport rate limit or clone rejection encountered. Please retry shortly.' },
        'ERR_SERVER_BUSY': { title: 'Server Busy', msg: 'Maximum concurrent scans reached. Please wait for an active scan to complete.' },
        'ERR_STORAGE_EXCEEDED': { title: 'Storage Limit Exceeded', msg: 'Repository size exceeded the 150 MiB temporary scratch storage threshold during retrieval.' },
        'ERR_SCAN_TIMEOUT': { title: 'Scan Timeout', msg: 'The scan exceeded the 180-second execution time limit and was terminated.' },
        'ERR_SCAN_CANCELLED': { title: 'Scan Cancelled', msg: 'The scan job was cancelled by the user. Ephemeral resources have been purged.' },
        'ERR_INTERNAL_FAILURE': { title: 'Internal Engine Error', msg: 'An unexpected internal error occurred during repository analysis.' },
        'ERR_JOB_NOT_FOUND': { title: 'Job Not Found', msg: 'The requested scan job could not be found in memory.' },
        'ERR_JOB_EXPIRED': { title: 'Job Expired', msg: 'The scan job exceeded the 60-minute report retention window and was cleaned up.' }
    };

    return messages[errorCode] || { title: 'Scan Error', msg: 'An unknown error occurred during scanning.' };
}
