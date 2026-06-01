const nodes = {
    crit:            document.getElementById("countCrit"),
    high:            document.getElementById("countHigh"),
    med:             document.getElementById("countMed"),
    low:             document.getElementById("countLow"),
    statusText:      document.getElementById("statusText"),
    statusIndicator: document.getElementById("statusIndicator"),
    signatures:      document.getElementById("containerSignatures"),
    destIps:         document.getElementById("containerDestIPs"),
    srcIps:          document.getElementById("containerSrcIPs"),
    critLogs:        document.getElementById("containerCriticalLogs"),
    modal:           document.getElementById("ipContextModal"),
    modalIp:         document.getElementById("pivotIpTarget"),
    toolsModal:      document.getElementById("toolsModal"),
    configModal:     document.getElementById("configModal"),
    mitreBody:       document.getElementById("mitreTableBody"),
    mitreTotalCount: document.getElementById("mitreTotalCount"),
};

function renderEmptyState(container) {
    container.innerHTML = "";
    const el = document.createElement("div");
    el.className = "empty-state";
    el.textContent = "No events recorded";
    container.appendChild(el);
}

function buildDataRow(opts) {
    const row = document.createElement("div");
    row.className = "data-row";

    const identity = document.createElement("div");
    identity.className = "data-identity";

    const dot = document.createElement("div");
    dot.className = "row-badge-indicator";
    if (opts.badgeColor) {
        dot.style.background = opts.badgeColor;
        dot.style.boxShadow = "none";
    }
    identity.appendChild(dot);

    const textGroup = document.createElement("div");
    textGroup.className = "data-text-group";

    const main = document.createElement("span");
    main.className = "data-main";
    main.title = opts.mainText || "";
    main.textContent = opts.mainText || "";
    textGroup.appendChild(main);

    const sub = document.createElement("span");
    sub.className = "data-sub";
    if (opts.subEl) {
        sub.appendChild(opts.subEl);
    } else {
        sub.textContent = opts.subText || "";
    }
    textGroup.appendChild(sub);

    identity.appendChild(textGroup);
    row.appendChild(identity);

    if (opts.tsText) {
        const ts = document.createElement("span");
        ts.className = "data-timestamp";
        ts.textContent = opts.tsText;
        row.appendChild(ts);
    }

    if (opts.badgeEl) {
        row.appendChild(opts.badgeEl);
    }

    if (opts.countText !== undefined) {
        const counter = document.createElement("div");
        counter.className = "data-counter";
        counter.textContent = opts.countText;
        row.appendChild(counter);
    }

    return row;
}

function computeMetrics(data) {
    const counters = { critical: 0, high: 0, medium: 0, low: 0 };
    data.forEach(event => {
        counters[mapSeverity(event.alert?.severity)]++;
    });
    nodes.crit.textContent = counters.critical;
    nodes.high.textContent = counters.high;
    nodes.med.textContent  = counters.medium;
    nodes.low.textContent  = counters.low;
}

function renderMitre(data) {
    const counts  = {};
    const metaMap = {};

    data.forEach(event => {
        const sig    = event.alert?.signature || "";
        const mapped = mapToMitre(sig);
        if (!mapped) return;
        const key    = mapped.tid;
        counts[key]  = (counts[key] || 0) + 1;
        metaMap[key] = mapped;
    });

    const entries  = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    const total    = entries.reduce((s, [, v]) => s + v, 0);
    const maxCount = entries[0]?.[1] || 1;

    nodes.mitreTotalCount.textContent = total > 0
        ? `${total} mapped alert${total > 1 ? "s" : ""} / ${data.length} total`
        : "";

    nodes.mitreBody.innerHTML = "";

    if (entries.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.className = "mitre-empty";
        td.textContent = "No MITRE mapping found in current alert set";
        tr.appendChild(td);
        nodes.mitreBody.appendChild(tr);
        return;
    }

    entries.forEach(([tid, count]) => {
        const meta   = metaMap[tid];
        const pct    = total > 0 ? ((count / total) * 100).toFixed(1) : 0;
        const barW   = ((count / maxCount) * 100).toFixed(1);

        const safeTid  = /^T[\d.]+$/.test(tid) ? tid : "";
        const mitreUrl = safeTid
            ? `https://attack.mitre.org/techniques/${safeTid.replace(".", "/")}`
            : "#";

        const tr = document.createElement("tr");
        tr.className = "mitre-row";

        const tdTid   = document.createElement("td");
        const tidLink = document.createElement("a");
        tidLink.className = "mitre-tid";
        tidLink.href      = mitreUrl;
        tidLink.target    = "_blank";
        tidLink.rel       = "noopener noreferrer";
        tidLink.textContent = tid;
        tdTid.appendChild(tidLink);
        tr.appendChild(tdTid);

        const tdName   = document.createElement("td");
        tdName.className = "mitre-name-cell";
        const nameSpan   = document.createElement("span");
        nameSpan.className   = "mitre-technique-name";
        nameSpan.textContent = meta.name;
        const subSpan  = document.createElement("span");
        subSpan.className   = "mitre-technique-sub";
        subSpan.textContent = "MITRE ATT&CK";
        tdName.appendChild(nameSpan);
        tdName.appendChild(subSpan);
        tr.appendChild(tdName);

        const tdTactic = document.createElement("td");
        const pill     = document.createElement("span");
        const safeTacticClass = /^tactic-[a-z]+$/.test(meta.tacticClass) ? meta.tacticClass : "tactic-unknown";
        pill.className   = `mitre-tactic-pill ${safeTacticClass}`;
        pill.textContent = meta.tactic;
        tdTactic.appendChild(pill);
        tr.appendChild(tdTactic);

        const tdBar      = document.createElement("td");
        tdBar.className  = "mitre-bar-cell";
        const barWrap    = document.createElement("div");
        barWrap.className = "mitre-bar-wrap";
        const barTrack   = document.createElement("div");
        barTrack.className = "mitre-bar-track";
        const barFill    = document.createElement("div");
        barFill.className = "mitre-bar-fill";
        barFill.style.width = `${barW}%`;
        barTrack.appendChild(barFill);
        const pctSpan    = document.createElement("span");
        pctSpan.className   = "mitre-pct";
        pctSpan.textContent = `${pct}%`;
        barWrap.appendChild(barTrack);
        barWrap.appendChild(pctSpan);
        tdBar.appendChild(barWrap);
        tr.appendChild(tdBar);

        const tdCount    = document.createElement("td");
        tdCount.style.textAlign = "right";
        const countPill  = document.createElement("span");
        countPill.className   = "mitre-count";
        countPill.textContent = `${count} hits`;
        tdCount.appendChild(countPill);
        tr.appendChild(tdCount);

        nodes.mitreBody.appendChild(tr);
    });
}

function makePortBadgeEl(port) {
    const el = document.createElement("span");
    el.className = "port-badge";
    el.style.cssText = "font-size:10px;padding:2px 7px;margin-left:5px;vertical-align:middle;";
    el.textContent = String(port);
    return el;
}

function pipelineRender(data) {
    computeMetrics(data);

    const topSignatures = aggregateByField(data, e => e.alert?.signature);
    nodes.signatures.innerHTML = "";
    if (topSignatures.length) {
        topSignatures.forEach(([sig, count]) => {
            const row = buildDataRow({
                mainText:  sig,
                subText:   "Signature Rule Match",
                countText: `${count} hits`,
            });
            nodes.signatures.appendChild(row);
        });
    } else {
        renderEmptyState(nodes.signatures);
    }

    const topDest = aggregateByField(data, e => e.dest_ip, ip => !isInternalIp(ip));
    nodes.destIps.innerHTML = "";
    if (topDest.length) {
        topDest.forEach(([ip, count]) => {
            const row = buildDataRow({
                mainText:  "",
                subText:   "Public",
                countText: `${count} events`,
            });
            const mainSpan = row.querySelector(".data-main");
            mainSpan.textContent = "";
            mainSpan.appendChild(makeInteractiveIpEl(ip));
            nodes.destIps.appendChild(row);
        });
    } else {
        renderEmptyState(nodes.destIps);
    }

    const topSrc = aggregateByField(data, e => e.src_ip, ip => isInternalIp(ip));
    nodes.srcIps.innerHTML = "";
    if (topSrc.length) {
        topSrc.forEach(([ip, count]) => {
            const row = buildDataRow({
                mainText:  "",
                subText:   "Internal",
                countText: `${count} tx`,
            });
            const mainSpan = row.querySelector(".data-main");
            mainSpan.textContent = "";
            mainSpan.appendChild(makeInteractiveIpEl(ip));
            nodes.srcIps.appendChild(row);
        });
    } else {
        renderEmptyState(nodes.srcIps);
    }

    const liveEvents = [...data]
        .filter(e => e.timestamp && e.alert?.signature)
        .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
        .slice(0, 50);

    nodes.critLogs.innerHTML = "";
    if (liveEvents.length) {
        liveEvents.forEach(e => {
            const ts = formatTimestamp(e.timestamp);

            const subFrag = document.createDocumentFragment();
            subFrag.appendChild(makeInteractiveIpEl(e.src_ip));
            if (e.src_port) subFrag.appendChild(makePortBadgeEl(e.src_port));
            const arrow = document.createElement("span");
            arrow.className   = "flow-arrow";
            arrow.textContent = " ➔ ";
            subFrag.appendChild(arrow);
            subFrag.appendChild(makeInteractiveIpEl(e.dest_ip));
            if (e.dest_port) subFrag.appendChild(makePortBadgeEl(e.dest_port));

            const row = buildDataRow({
                mainText:   e.alert?.signature || "Unknown Alert",
                subEl:      subFrag,
                badgeColor: severityColor(e.alert?.severity),
                tsText:     ts || undefined,
                badgeEl:    makeStatusBadgeEl(e.event_type),
            });
            nodes.critLogs.appendChild(row);
        });
    } else {
        renderEmptyState(nodes.critLogs);
    }

    renderMitre(data);
}

window.nodes = nodes;
