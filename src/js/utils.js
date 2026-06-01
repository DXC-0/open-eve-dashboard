function parseNDJSON(rawText) {
    if (!rawText) return [];
    return rawText.trim().split("\n").map(row => {
        try { return JSON.parse(row); } catch (e) { return null; }
    }).filter(Boolean);
}

function mapSeverity(level) {
    switch (level) {
        case 1: return "critical";
        case 2: return "high";
        case 3: return "medium";
        default: return "low";
    }
}

function isInternalIp(ip) {
    if (!ip) return false;
    const tokens = ip.split(".");
    if (tokens.length !== 4) return false;
    const o1 = parseInt(tokens[0], 10);
    const o2 = parseInt(tokens[1], 10);
    return (
        o1 === 127 ||
        o1 === 10  ||
        (o1 === 172 && o2 >= 16 && o2 <= 31) ||
        (o1 === 192 && o2 === 168)
    );
}

function isValidIp(ip) {
    if (!ip || typeof ip !== "string") return false;
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(ip);
}

function aggregateByField(data, keySelector, filterCondition) {
    const registry = {};
    data.forEach(item => {
        const key = keySelector(item);
        if (!key || (filterCondition && !filterCondition(key))) return;
        registry[key] = (registry[key] || 0) + 1;
    });
    return Object.entries(registry).sort((a, b) => b[1] - a[1]).slice(0, 10);
}

function formatTimestamp(ts) {
    if (!ts) return "";
    try {
        const d  = new Date(ts);
        const hh = String(d.getHours()).padStart(2, "0");
        const mm = String(d.getMinutes()).padStart(2, "0");
        const ss = String(d.getSeconds()).padStart(2, "0");
        return `${hh}:${mm}:${ss}`;
    } catch (e) {
        return "";
    }
}

function makeInteractiveIpEl(ip) {
    if (!ip) {
        const el = document.createElement("span");
        el.style.color = "var(--text-muted)";
        el.textContent = "N/A";
        return el;
    }
    const el = document.createElement("span");
    el.className = "ip-interactive";
    el.textContent = ip;
    el.addEventListener("click", () => openPivotModal(ip));
    return el;
}

function makeStatusBadgeEl(eventType) {
    const el = document.createElement("span");
    el.className = "status-badge";
    if (eventType === "drop") {
        el.classList.add("badge-blocked");
        el.textContent = "● Blocked";
    } else if (eventType === "alert") {
        el.classList.add("badge-detected");
        el.textContent = "● Detected";
    } else {
        el.classList.add("badge-unknown");
        el.textContent = "Unknown";
    }
    return el;
}

function severityColor(level) {
    switch (mapSeverity(level)) {
        case "critical": return "var(--color-crit)";
        case "high":     return "var(--color-high)";
        case "medium":   return "var(--color-med)";
        default:         return "var(--color-low)";
    }
}
