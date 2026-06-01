
let dataset = [];

async function telemetryFetch() {
    if (!SOURCE_FILE) {
        nodes.statusIndicator.classList.remove("loading");
        nodes.statusText.textContent = "NO SOURCE CONFIGURED";
        return;
    }

    nodes.statusIndicator.classList.add("loading");
    nodes.statusText.textContent = "Synchronizing...";

    try {
        const response = await fetch(buildFetchUrl(SOURCE_FILE));
        if (!response.ok) throw new Error(`HTTP_${response.status}`);

        const textData = await response.text();
        dataset = parseNDJSON(textData).filter(e =>
            e.event_type === "alert" || e.event_type === "drop"
        );

        pipelineRender(dataset);

        nodes.statusIndicator.classList.remove("loading");
        nodes.statusText.textContent = "ONLINE";
    } catch (err) {
        console.error("[Open EVE Error]", err);
        nodes.statusIndicator.classList.remove("loading");
        nodes.statusText.textContent = "SYNCHRONIZATION FAILURE";
    }
}

(async () => {
    await loadConfig();
    telemetryFetch();
    setInterval(telemetryFetch, 10_000);
})();
