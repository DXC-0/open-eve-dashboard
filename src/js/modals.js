function switchModalTab(tabMode) {
    const tabPivotBtn  = document.getElementById("tabPivotBtn");
    const tabRawBtn    = document.getElementById("tabRawBtn");
    const contentPivot = document.getElementById("tabContentPivot");
    const contentRaw   = document.getElementById("tabContentRaw");

    if (tabMode === "pivot") {
        tabPivotBtn.classList.add("active");    tabRawBtn.classList.remove("active");
        contentPivot.classList.add("active");   contentRaw.classList.remove("active");
    } else {
        tabRawBtn.classList.add("active");      tabPivotBtn.classList.remove("active");
        contentRaw.classList.add("active");     contentPivot.classList.remove("active");
    }
}

function closeToolsModal() {
    nodes.toolsModal.classList.remove("is-visible");
}

nodes.toolsModal.addEventListener("click", function(e) {
    if (e.target === this) closeToolsModal();
});

function openPivotModal(ip) {
    if (!isValidIp(ip)) return;

    if (isInternalIp(ip)) {
        alert(`Security notice: ${ip} is a private network address (RFC 1918). OSINT investigation skipped.`);
        return;
    }

    switchModalTab("pivot");
    nodes.modalIp.textContent = ip;

    const encodedIp = encodeURIComponent(ip);
    document.getElementById("pivotAbuse").href  = `https://www.abuseipdb.com/check/${encodedIp}`;
    document.getElementById("pivotVT").href     = `https://www.virustotal.com/gui/ip-address/${encodedIp}`;
    document.getElementById("pivotTalos").href  = `https://talosintelligence.com/reputation_center/lookup?search=${encodedIp}`;
    document.getElementById("pivotShodan").href = `https://www.shodan.io/host/${encodedIp}`;

    const logsFound  = dataset.filter(e => e.src_ip === ip || e.dest_ip === ip);
    const outputZone = document.getElementById("rawLogOutput");
    outputZone.textContent = logsFound.length > 0
        ? JSON.stringify(logsFound, null, 2)
        : "No context raw event available for this session.";

    nodes.modal.classList.add("is-visible");
}

function closePivotModal() {
    nodes.modal.classList.remove("is-visible");
}

nodes.modal.addEventListener("click", function(e) {
    if (e.target === this) closePivotModal();
});

function openConfigModal() {
    nodes.configModal.classList.add("is-visible");
}

function closeConfigModal() {
    nodes.configModal.classList.remove("is-visible");
}

nodes.configModal.addEventListener("click", function(e) {
    if (e.target === this) closeConfigModal();
});

const VIRT = {
    ROW_H: 155,
    OVERSCAN: 8,
    entries:  [],
    scrollEl: null,
    innerEl:  null,
    rafId:    null,
};

function virtBuildRow(e) {
    const entry = document.createElement("div");
    entry.className = "raw-log-entry";
    entry.style.cursor = "pointer";

    const tsEl = document.createElement("span");
    tsEl.className   = "raw-log-ts";
    tsEl.textContent = formatTimestamp(e.timestamp);

    const jsonEl = document.createElement("span");
    jsonEl.className   = "raw-log-json";
    jsonEl.textContent = JSON.stringify(e);

    entry.addEventListener("click", () => {
        // 1. Ouvrir la modale
        document.getElementById("rawLogModal").classList.add("is-visible");
        
        // 2. Préparer les éléments de la modale
        const scrollEl = document.getElementById("rawLogViewerBody");
        const counter  = document.getElementById("rawLogCount");
        const search   = document.getElementById("rawLogSearch");
        const clearBtn = document.getElementById("rawLogSearchClear");

        // 3. Nettoyer la recherche et les compteurs
        search.value = "";
        clearBtn.style.display = "none";
        counter.textContent = "1 alerte (vue complète)";

        // 4. CRUCIAL : On désactive le virtuel pour cette vue unique
        // On vide le conteneur et on crée un élément simple sans hauteur fixe
        scrollEl.innerHTML = "";
        
        const entryFull = document.createElement("div");
        entryFull.className = "raw-log-entry-full"; // Nouvelle classe pour le mode "pleine largeur/hauteur"
        entryFull.style.padding = "20px";
        entryFull.style.background = "rgba(0,0,0,0.02)";
        entryFull.style.borderRadius = "8px";
        entryFull.style.marginBottom = "10px";
        
        const tsFull = document.createElement("div");
        tsFull.style.fontFamily = "var(--font-mono)";
        tsFull.style.fontSize = "12px";
        tsFull.style.color = "var(--text-muted)";
        tsFull.style.marginBottom = "10px";
        tsFull.textContent = formatTimestamp(e.timestamp);

        const jsonFull = document.createElement("pre"); // <--- Utilisation de <pre> pour le formatage
        jsonFull.style.fontFamily = "var(--font-mono)";
        jsonFull.style.fontSize = "11px";
        jsonFull.style.color = "var(--text-primary)";
        jsonFull.style.whiteSpace = "pre-wrap";
        jsonFull.style.wordBreak = "break-all";
        jsonFull.style.lineHeight = "1.5";
        jsonFull.style.overflowY = "auto"; // Scroll interne si nécessaire
        jsonFull.style.maxHeight = "60vh"; // Limite la hauteur pour garder le footer visible
        jsonFull.style.padding = "10px";
        jsonFull.style.background = "rgba(255,255,255,0.05)";
        jsonFull.style.borderRadius = "6px";
        
        // On formate le JSON pour qu'il soit lisible (indentation)
        jsonFull.textContent = JSON.stringify(e, null, 2);

        entryFull.appendChild(tsFull);
        entryFull.appendChild(jsonFull);
        scrollEl.appendChild(entryFull);
    });

    entry.appendChild(tsEl);
    entry.appendChild(jsonEl);
    return entry;
}

function virtRender() {
    const scrollTop    = VIRT.scrollEl.scrollTop;
    const viewH        = VIRT.scrollEl.clientHeight;
    const total        = VIRT.entries.length;
    const rowH         = VIRT.ROW_H;

    const startIdx = Math.max(0, Math.floor(scrollTop / rowH) - VIRT.OVERSCAN);
    const endIdx   = Math.min(total, Math.ceil((scrollTop + viewH) / rowH) + VIRT.OVERSCAN);

    VIRT.innerEl.style.height = (total * rowH + 22) + "px";

    const frag     = document.createDocumentFragment();
    const rendered = VIRT.innerEl.querySelectorAll(".raw-log-entry");
    const pool     = Array.from(rendered);

    VIRT.innerEl.innerHTML = "";

    for (let i = startIdx; i < endIdx; i++) {
        const row = virtBuildRow(VIRT.entries[i]);
        row.style.position  = "absolute";
        row.style.top       = (i * rowH + 6) + "px";
        row.style.left      = "16px";
        row.style.right     = "16px";
        frag.appendChild(row);
    }

    VIRT.innerEl.appendChild(frag);
}

function virtOnScroll() {
    if (VIRT.rafId) cancelAnimationFrame(VIRT.rafId);
    VIRT.rafId = requestAnimationFrame(virtRender);
}

function virtMount(scrollEl, entries) {
    VIRT.entries  = entries;
    VIRT.scrollEl = scrollEl;

    scrollEl.innerHTML = "";

    if (entries.length === 0) {
        const empty = document.createElement("div");
        empty.className   = "raw-log-empty";
        empty.textContent = "No matching alerts";
        scrollEl.appendChild(empty);
        return;
    }

    const inner = document.createElement("div");
    inner.className      = "raw-log-virt-inner";
    inner.style.position = "relative";
    inner.style.padding  = "0";
    VIRT.innerEl = inner;
    scrollEl.appendChild(inner);

    scrollEl.removeEventListener("scroll", virtOnScroll);
    scrollEl.addEventListener("scroll", virtOnScroll);
    scrollEl.scrollTop = 0;

    virtRender();
}

function updateCounter(filtered, total) {
    const counter = document.getElementById("rawLogCount");
    counter.textContent = filtered === total
        ? `${total} alert${total > 1 ? "s" : ""}`
        : `${filtered} of ${total} alert${total > 1 ? "s" : ""}`;
}

let rawLogSorted  = [];
let rawLogFiltered = [];

function applyRawLogSearch(query) {
    const clearBtn = document.getElementById("rawLogSearchClear");
    clearBtn.style.display = query.length > 0 ? "flex" : "none";

    if (!query.trim()) {
        rawLogFiltered = rawLogSorted;
    } else {
        const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
        rawLogFiltered = rawLogSorted.filter(e => {
            const hay = JSON.stringify(e).toLowerCase();
            return terms.every(t => hay.includes(t));
        });
    }

    const scrollEl = document.getElementById("rawLogViewerBody");
    virtMount(scrollEl, rawLogFiltered);
    updateCounter(rawLogFiltered.length, rawLogSorted.length);
}

function clearRawLogSearch() {
    const input = document.getElementById("rawLogSearch");
    input.value = "";
    input.focus();
    applyRawLogSearch("");
}

function openRawLogModal() {
    const scrollEl = document.getElementById("rawLogViewerBody");
    const counter  = document.getElementById("rawLogCount");
    const search   = document.getElementById("rawLogSearch");
    const clearBtn = document.getElementById("rawLogSearchClear");

    scrollEl.innerHTML  = "";
    counter.textContent = "";
    search.value        = "";
    clearBtn.style.display = "none";
    rawLogSorted   = [];
    rawLogFiltered = [];

    document.getElementById("rawLogModal").classList.add("is-visible");
    search.focus();

    if (!dataset || dataset.length === 0) {
        const empty = document.createElement("div");
        empty.className   = "raw-log-empty";
        empty.textContent = "No alerts recorded";
        scrollEl.appendChild(empty);
        return;
    }

    const spinner = document.createElement("div");
    spinner.className = "raw-log-spinner";
    scrollEl.appendChild(spinner);

    rawLogSorted = [...dataset]
        .filter(e => e.timestamp)
        .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));

    setTimeout(() => {
        rawLogFiltered = rawLogSorted;
        virtMount(scrollEl, rawLogFiltered);
        updateCounter(rawLogFiltered.length, rawLogSorted.length);
    }, 50);
}

function closeRawLogModal() {
    document.getElementById("rawLogModal").classList.remove("is-visible");
}

document.getElementById("rawLogModal").addEventListener("click", function(e) {
    if (e.target === this) closeRawLogModal();
});

document.getElementById("rawLogSearch").addEventListener("input", function() {
    applyRawLogSearch(this.value);
});
