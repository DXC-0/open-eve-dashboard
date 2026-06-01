
const AUTODETECT_PATHS = ["eve.json", "/var/log/suricata/eve.json"];

let SOURCE_FILE = null;

async function probeUrl(url) {
    try {
        const r = await fetch(url, { method: "HEAD" });
        return r.ok;
    } catch (e) {
        return false;
    }
}

async function loadConfig() {
    
    try {
        const r = await fetch("config.json");
        if (r.ok) {
            const cfg = await r.json();
            if (cfg && typeof cfg.source === "string" && cfg.source.trim() !== "") {
                SOURCE_FILE = cfg.source.trim();
                document.getElementById("configCurrentDisplay").textContent = SOURCE_FILE + " (config.json)";
                return;
            }
        }
    } catch (e) {
        
    }

    for (const path of AUTODETECT_PATHS) {
        if (await probeUrl(path)) {
            SOURCE_FILE = path;
            document.getElementById("configCurrentDisplay").textContent = SOURCE_FILE + " (AUTO)";
            return;
        }
    }

    SOURCE_FILE = null;
    document.getElementById("configCurrentDisplay").textContent = "Not found";
}

function buildFetchUrl(src) {
    return `${src}?nocache=${Date.now()}`;
}
