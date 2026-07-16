document.addEventListener("DOMContentLoaded", () => {
    initClock();
    initNavigation();
    loadDashboardStats();
});

// Digital HUD Clock
function initClock() {
    const clockEl = document.getElementById("digital-clock");
    setInterval(() => {
        const now = new Date();
        const hrs = String(now.getHours()).padStart(2, '0');
        const mins = String(now.getMinutes()).padStart(2, '0');
        const secs = String(now.getSeconds()).padStart(2, '0');
        clockEl.textContent = `${hrs}:${mins}:${secs}`;
    }, 1000);
}

// Sidebar Navigation
function initNavigation() {
    const navButtons = document.querySelectorAll(".nav-btn");
    const tabPanes = document.querySelectorAll(".tab-pane");

    navButtons.forEach(btn => {
        btn.addEventListener("click", () => {
            const targetTab = btn.getAttribute("data-tab");

            navButtons.forEach(b => b.classList.remove("active"));
            tabPanes.forEach(pane => pane.classList.remove("active"));

            btn.classList.add("active");
            document.getElementById(`tab-${targetTab}`).classList.add("active");

            updateStatusMsg(`VIEWING_${targetTab.toUpperCase()}`);
            if (targetTab === "dashboard") {
                loadDashboardStats();
            }
        });
    });
}

// Live Status Bar Update
function updateStatusMsg(msg) {
    document.getElementById("console-log-status").textContent = msg;
}

// Themes Changer
function setTheme(themeName) {
    document.body.className = "";
    document.body.classList.add(`theme-${themeName}`);

    document.querySelectorAll(".theme-btn").forEach(btn => {
        btn.classList.remove("active");
    });
    document.querySelector(`.theme-${themeName}-btn`).classList.add("active");

    updateStatusMsg(`THEME_SHIFTED_TO_${themeName.toUpperCase()}`);
    logToTerminal(`[SYSTEM] Switched HUD color scheme to theme profile: ${themeName.toUpperCase()}`, "green");
}

// Print logs inside the home log terminal
function logToTerminal(text, status = "muted") {
    const term = document.getElementById("audit-log-terminal");
    const line = document.createElement("div");
    line.className = `log-line text-${status}`;
    
    const time = new Date().toLocaleTimeString();
    line.textContent = `[${time}] ${text}`;
    
    term.appendChild(line);
    term.scrollTop = term.scrollHeight;
}

// Dashboard statistics load
function loadDashboardStats() {
    fetch("/api/stats")
        .then(res => res.json())
        .then(data => {
            if (data.success) {
                document.getElementById("stat-total-searches").textContent = data.total_searches;
                document.getElementById("hud-scans").textContent = data.total_searches;
                document.getElementById("stat-db-path").textContent = data.db_path;
                document.getElementById("stat-plugins").textContent = data.plugins;
                document.getElementById("hud-os").textContent = data.os;
                
                if (data.theme) {
                    setTheme(data.theme);
                }
            }
        })
        .catch(err => {
            logToTerminal(`[ERROR] Failed to fetch system stats: ${err}`, "red");
        });

    loadScanLogsHistory();
}

function loadScanLogsHistory() {
    fetch("/api/history")
        .then(res => res.json())
        .then(data => {
            if (data.success) {
                const term = document.getElementById("audit-log-terminal");
                term.innerHTML = ""; // reset
                logToTerminal("[SYSTEM] Synced with SQLite audit history successfully.", "green");
                
                data.records.forEach(rec => {
                    const statusClass = rec.status === "success" ? "green" : "red";
                    logToTerminal(`[AUDIT] Target [${rec.target}] queried in module [${rec.module.toUpperCase()}] -> (${rec.status.toUpperCase()})`, statusClass);
                });
            }
        })
        .catch(err => {
            logToTerminal(`[ERROR] Failed to sync audit logs: ${err}`, "red");
        });
}

// API Loader Markup
function getLoaderMarkup(message) {
    return `
        <div class="diagnostics-loader">
            <div class="spinner"></div>
            <div class="loader-text text-green">${message}</div>
        </div>
    `;
}

// ==================== SCANNER API HANDLERS ====================

// 1. IP Scan
function runIPScan() {
    const target = document.getElementById("ip-target").value.trim();
    const scanPorts = document.getElementById("ip-scan-ports").checked;
    const resultsContainer = document.getElementById("ip-results");

    if (!target) {
        alert("Please enter a target IP address.");
        return;
    }

    updateStatusMsg("SCANNING_IP_GEO_ROUTE");
    resultsContainer.innerHTML = getLoaderMarkup("PROCESSING_IP_GEOLOCATION_DETAILS...");

    fetch(`/api/ip?target=${encodeURIComponent(target)}&scan_ports=${scanPorts}`)
        .then(res => res.json())
        .then(res => {
            if (!res.success) {
                resultsContainer.innerHTML = `<div class="sub-panel text-red">Scan Failed: ${res.error || "Unknown Error"}</div>`;
                updateStatusMsg("SCAN_FAILED");
                return;
            }

            let portsHTML = "";
            if (scanPorts) {
                let portsRows = "";
                const ports = res.open_ports || {};
                if (Object.keys(ports).length > 0) {
                    for (const [port, banner] of Object.entries(ports)) {
                        portsRows += `<tr><td>${port}</td><td>${banner}</td></tr>`;
                    }
                } else {
                    portsRows = `<tr><td colspan="2" class="text-muted">No common ports open.</td></tr>`;
                }

                portsHTML = `
                    <div class="sub-panel mt-2">
                        <div class="sub-panel-title">PORT_SCAN_RESULTS</div>
                        <table class="cyber-table">
                            <thead>
                                <tr><th>TCP Port</th><th>Banner / Identification</th></tr>
                            </thead>
                            <tbody>
                                ${portsRows}
                            </tbody>
                        </table>
                    </div>
                `;
            }

            resultsContainer.innerHTML = `
                <div class="sub-panel">
                    <div class="sub-panel-title">GEOLOCATION_PROFILE (${res.ip})</div>
                    <table class="cyber-table">
                        <tr><th>Parameter</th><th>Value details</th></tr>
                        <tr><td>IP Version</td><td>${res.version}</td></tr>
                        <tr><td>Private Network</td><td>${res.is_private ? "YES" : "NO"}</td></tr>
                        <tr><td>Reverse DNS</td><td>${res.reverse_dns || "N/A"}</td></tr>
                        <tr><td>Country</td><td>${res.country} (${res.country_code})</td></tr>
                        <tr><td>Region/State</td><td>${res.region || "N/A"}</td></tr>
                        <tr><td>City</td><td>${res.city || "N/A"}</td></tr>
                        <tr><td>Latitude / Longitude</td><td>${res.latitude}, ${res.longitude}</td></tr>
                        <tr><td>ISP</td><td>${res.isp || "N/A"}</td></tr>
                        <tr><td>ASN</td><td>${res.asn || "N/A"}</td></tr>
                    </table>
                </div>
                ${portsHTML}
            `;
            updateStatusMsg("SCAN_COMPLETE");
        })
        .catch(err => {
            resultsContainer.innerHTML = `<div class="sub-panel text-red">Request Error: ${err}</div>`;
            updateStatusMsg("CONNECTION_ERROR");
        });
}

// 2. Domain Scan
function runDomainScan() {
    const target = document.getElementById("domain-target").value.trim();
    const scanSubs = document.getElementById("domain-subdomains").checked;
    const resultsContainer = document.getElementById("domain-results");

    if (!target) {
        alert("Please enter a domain name.");
        return;
    }

    updateStatusMsg("RESOLVING_DNS_HIERARCHY");
    resultsContainer.innerHTML = getLoaderMarkup("RESOLVING_DNS_AND_SSL_CERTIFICATE...");

    fetch(`/api/domain?target=${encodeURIComponent(target)}&scan_subdomains=${scanSubs}`)
        .then(res => res.json())
        .then(res => {
            if (!res.success) {
                resultsContainer.innerHTML = `<div class="sub-panel text-red">Query Failed: ${res.error || "Unknown Error"}</div>`;
                updateStatusMsg("QUERY_FAILED");
                return;
            }

            // Build DNS Table
            let dnsRows = "";
            const dns = res.dns || {};
            for (const [rtype, vals] of Object.entries(dns)) {
                dnsRows += `<tr><td>${rtype}</td><td>${vals.join(", ") || "(Empty)"}</td></tr>`;
            }

            // Build subdomains Grid
            let subsHTML = "";
            if (scanSubs) {
                const subs = res.subdomains || [];
                let gridItems = "";
                if (subs.length > 0) {
                    subs.forEach(s => {
                        gridItems += `<div class="subdomain-item">${s}</div>`;
                    });
                } else {
                    gridItems = `<div class="text-muted w-100">No active subdomains resolved.</div>`;
                }

                subsHTML = `
                    <div class="sub-panel mt-2">
                        <div class="sub-panel-title">RESOLVED_SUBDOMAINS_MAP</div>
                        <div class="subdomain-grid">
                            ${gridItems}
                        </div>
                    </div>
                `;
            }

            // Build WHOIS Table
            const whois = res.whois || {};
            const whoisHTML = `
                <div class="sub-panel mt-2">
                    <div class="sub-panel-title">WHOIS_REGISTRY_RECORD</div>
                    <table class="cyber-table">
                        <tr><td>Registrar Agency</td><td>${whois.registrar || "N/A"}</td></tr>
                        <tr><td>Creation Date</td><td>${whois.creation_date || "N/A"}</td></tr>
                        <tr><td>Expiration Date</td><td>${whois.expiration_date || "N/A"}</td></tr>
                        <tr><td>Nameservers</td><td>${(whois.name_servers || []).join(", ") || "N/A"}</td></tr>
                    </table>
                </div>
            `;

            // Build SSL Table
            const ssl = res.ssl || {};
            const sslHTML = `
                <div class="sub-panel mt-2">
                    <div class="sub-panel-title">SSL_TLS_CERTIFICATE_VALIDATION</div>
                    <table class="cyber-table">
                        <tr><td>CommonName Subject</td><td>${ssl.subject_cn || "N/A"}</td></tr>
                        <tr><td>Certificate Issuer</td><td>${ssl.issuer || "N/A"}</td></tr>
                        <tr><td>Validity Dates</td><td>From: ${ssl.valid_from} | To: ${ssl.valid_to}</td></tr>
                        <tr><td>Expired Check</td><td>${ssl.expired ? "EXPIRED" : "VALID (" + ssl.days_remaining + " days left)"}</td></tr>
                    </table>
                </div>
            `;

            resultsContainer.innerHTML = `
                <div class="sub-panel">
                    <div class="sub-panel-title">DNS_RECORDS_MAPPING (${res.domain})</div>
                    <table class="cyber-table">
                        <thead>
                            <tr><th>Record Type</th><th>Configuration Value Details</th></tr>
                        </thead>
                        <tbody>
                            ${dnsRows}
                        </tbody>
                    </table>
                </div>
                ${whoisHTML}
                ${sslHTML}
                ${subsHTML}
            `;
            updateStatusMsg("SCAN_COMPLETE");
        })
        .catch(err => {
            resultsContainer.innerHTML = `<div class="sub-panel text-red">Request Error: ${err}</div>`;
            updateStatusMsg("CONNECTION_ERROR");
        });
}

// 3. Phone Scan
function runPhoneScan() {
    const target = document.getElementById("phone-target").value.trim();
    const region = document.getElementById("phone-region").value.trim();
    const resultsContainer = document.getElementById("phone-results");

    if (!target) {
        alert("Please enter a phone number.");
        return;
    }

    updateStatusMsg("PROFILING_TELECOM_CARRIER");
    resultsContainer.innerHTML = getLoaderMarkup("INTERPOLATING_CARRIER_AND_REGION...");

    fetch(`/api/phone?target=${encodeURIComponent(target)}&region=${encodeURIComponent(region)}`)
        .then(res => res.json())
        .then(res => {
            if (!res.success) {
                resultsContainer.innerHTML = `<div class="sub-panel text-red">Lookup Failed: ${res.error || "Unknown Error"}</div>`;
                updateStatusMsg("LOOKUP_FAILED");
                return;
            }

            resultsContainer.innerHTML = `
                <div class="sub-panel">
                    <div class="sub-panel-title">PHONE_METADATA_RECORD</div>
                    <table class="cyber-table">
                        <tr><th>Parameter</th><th>Value</th></tr>
                        <tr><td>Structure Validity</td><td>${res.is_valid ? "YES" : "NO"}</td></tr>
                        <tr><td>Possible Phone</td><td>${res.is_possible ? "YES" : "NO"}</td></tr>
                        <tr><td>International format</td><td>${res.international_format || "N/A"}</td></tr>
                        <tr><td>National format</td><td>${res.national_format || "N/A"}</td></tr>
                        <tr><td>E164 format</td><td>${res.e164_format || "N/A"}</td></tr>
                        <tr><td>Country Code</td><td>${res.country_code || "N/A"}</td></tr>
                        <tr><td>Region Name</td><td>${res.region || "N/A"}</td></tr>
                        <tr><td>Telecom Carrier</td><td>${res.carrier || "N/A"}</td></tr>
                        <tr><td>Number Type</td><td>${res.number_type || "N/A"}</td></tr>
                    </table>
                </div>
            `;
            updateStatusMsg("SCAN_COMPLETE");
        })
        .catch(err => {
            resultsContainer.innerHTML = `<div class="sub-panel text-red">Request Error: ${err}</div>`;
            updateStatusMsg("CONNECTION_ERROR");
        });
}

// 4. Email Scan
function runEmailScan() {
    const target = document.getElementById("email-target").value.trim();
    const resultsContainer = document.getElementById("email-results");

    if (!target) {
        alert("Please enter an email address.");
        return;
    }

    updateStatusMsg("RESOLVING_SMTP_STARTTLS");
    resultsContainer.innerHTML = getLoaderMarkup("RESOLVING_MX_RECORDS_AND_SMTP_SECURITY...");

    fetch(`/api/email?target=${encodeURIComponent(target)}`)
        .then(res => res.json())
        .then(res => {
            if (!res.success) {
                resultsContainer.innerHTML = `<div class="sub-panel text-red">Verification Failed: ${res.error || "Unknown Error"}</div>`;
                updateStatusMsg("VERIFICATION_FAILED");
                return;
            }

            let mxString = (res.mx_records || []).map(m => `Priority ${m.preference} -> ${m.exchange}`).join("<br>");

            resultsContainer.innerHTML = `
                <div class="sub-panel">
                    <div class="sub-panel-title">EMAIL_AUDIT_REPORT</div>
                    <table class="cyber-table">
                        <tr><th>Parameter</th><th>Value Details</th></tr>
                        <tr><td>Format Validity Checked</td><td>${res.valid_format ? "YES" : "NO"}</td></tr>
                        <tr><td>Domain suffix</td><td>${res.domain}</td></tr>
                        <tr><td>Is Disposable Mail</td><td>${res.is_disposable ? "YES (Blacklisted temp provider)" : "NO"}</td></tr>
                        <tr><td>MX Server exchanges</td><td>${mxString || "None"}</td></tr>
                        <tr><td>SMTP Connection Status</td><td>${res.smtp_security?.connected ? "SUCCESS" : "FAILED"}</td></tr>
                        <tr><td>SMTP Server Greeting Banner</td><td>${res.smtp_security?.banner || "N/A"}</td></tr>
                        <tr><td>Transit security (TLS)</td><td>${res.smtp_security?.has_starttls ? "YES (STARTTLS encryption supported)" : "NO (Plaintext SMTP)"}</td></tr>
                    </table>
                </div>
            `;
            updateStatusMsg("SCAN_COMPLETE");
        })
        .catch(err => {
            resultsContainer.innerHTML = `<div class="sub-panel text-red">Request Error: ${err}</div>`;
            updateStatusMsg("CONNECTION_ERROR");
        });
}

// 5. URL Scan
function runURLScan() {
    const target = document.getElementById("url-target").value.trim();
    const resultsContainer = document.getElementById("url-results");

    if (!target) {
        alert("Please enter a URL.");
        return;
    }

    updateStatusMsg("TRACING_REDIRECTS_HOP_NODES");
    resultsContainer.innerHTML = getLoaderMarkup("TRACING_RESPONSE_HEADERS_AND_REDIRECT_CHAINS...");

    fetch(`/api/url?target=${encodeURIComponent(target)}`)
        .then(res => res.json())
        .then(res => {
            if (!res.success) {
                resultsContainer.innerHTML = `<div class="sub-panel text-red">Trace Failed: ${res.error || "Unknown Error"}</div>`;
                updateStatusMsg("TRACE_FAILED");
                return;
            }

            // Redirect Hops
            let hopsRows = "";
            const chain = res.redirect_chain || [];
            chain.forEach((hop, idx) => {
                hopsRows += `<tr><td>${idx + 1}</td><td>${hop.url}</td><td>${hop.status_code}</td></tr>`;
            });
            if (chain.length === 0) {
                hopsRows = `<tr><td colspan="3" class="text-muted">No redirection chain observed. Direct endpoint.</td></tr>`;
            }

            // Security headers
            let headersRows = "";
            const headers = res.security_headers || {};
            for (const [name, meta] of Object.entries(headers)) {
                headersRows += `<tr><td>${name}</td><td>${meta.description}</td><td>${meta.present ? "Present" : "Missing"}</td><td>${meta.value || "N/A"}</td></tr>`;
            }

            resultsContainer.innerHTML = `
                <div class="sub-panel">
                    <div class="sub-panel-title">URL_AUDIT_SUMMARY</div>
                    <table class="cyber-table">
                        <tr><td>Input Address</td><td>${res.url}</td></tr>
                        <tr><td>Final Destination URL</td><td>${res.final_url}</td></tr>
                        <tr><td>Status Code</td><td>${res.status_code}</td></tr>
                        <tr><td>Latency Response</td><td>${res.response_time_sec} seconds</td></tr>
                    </table>
                </div>
                <div class="sub-panel mt-2">
                    <div class="sub-panel-title">REDRECTION_HOP_NODES_CHAIN</div>
                    <table class="cyber-table">
                        <thead>
                            <tr><th>Hop</th><th>URL Address Node</th><th>Status Code</th></tr>
                        </thead>
                        <tbody>
                            ${hopsRows}
                        </tbody>
                    </table>
                </div>
                <div class="sub-panel mt-2">
                    <div class="sub-panel-title">SECURITY_RESPONSE_HEADERS_AUDIT</div>
                    <table class="cyber-table">
                        <thead>
                            <tr><th>Security Option Header</th><th>Scope / Target</th><th>Presence</th><th>Setting Config Value</th></tr>
                        </thead>
                        <tbody>
                            ${headersRows}
                        </tbody>
                    </table>
                </div>
            `;
            updateStatusMsg("SCAN_COMPLETE");
        })
        .catch(err => {
            resultsContainer.innerHTML = `<div class="sub-panel text-red">Request Error: ${err}</div>`;
            updateStatusMsg("CONNECTION_ERROR");
        });
}

// 6. Hash Crack
function runHashCrack() {
    const target = document.getElementById("hash-crack-target").value.trim();
    const resultsContainer = document.getElementById("hash-crack-results");

    if (!target) {
        alert("Please enter a hash value.");
        return;
    }

    updateStatusMsg("CRACKING_HASH_SIGNATURE");
    resultsContainer.innerHTML = getLoaderMarkup("PROCESSING_OFFLINE_DICTIONARY_AND_BRUTEFORCE...");

    fetch(`/api/hash/crack?target=${encodeURIComponent(target)}`)
        .then(res => res.json())
        .then(res => {
            if (!res.success) {
                resultsContainer.innerHTML = `<div class="sub-panel text-red">Failed to crack hash: ${res.error || "Not found"}</div>`;
                updateStatusMsg("CRACK_FAILED");
                return;
            }

            resultsContainer.innerHTML = `
                <div class="sub-panel">
                    <div class="sub-panel-title text-green">HASH_CRACKED_SUCCESSFULLY</div>
                    <table class="cyber-table">
                        <tr><td>Target Hash</td><td>${target}</td></tr>
                        <tr><td>Detected Type</td><td>${res.hash_type}</td></tr>
                        <tr><td>Plaintext Decoded</td><td class="text-green" style="font-weight: bold; font-size: 1.2rem;">${res.plaintext}</td></tr>
                        <tr><td>Method Used</td><td>${res.method}</td></tr>
                    </table>
                </div>
            `;
            updateStatusMsg("CRACK_COMPLETE");
        })
        .catch(err => {
            resultsContainer.innerHTML = `<div class="sub-panel text-red">Request Error: ${err}</div>`;
            updateStatusMsg("CONNECTION_ERROR");
        });
}

// 7. Hash Calculate
function runHashCalculate() {
    const target = document.getElementById("hash-calc-target").value.trim();
    const resultsContainer = document.getElementById("hash-calc-results");

    if (!target) {
        alert("Please enter text to hash.");
        return;
    }

    updateStatusMsg("COMPUTING_CHKSUMS");
    resultsContainer.innerHTML = getLoaderMarkup("CALCULATING_TEXT_HASHES...");

    fetch(`/api/hash/calculate?target=${encodeURIComponent(target)}`)
        .then(res => res.json())
        .then(res => {
            if (!res.success) {
                resultsContainer.innerHTML = `<div class="sub-panel text-red">Failed: ${res.error}</div>`;
                updateStatusMsg("COMPUTE_FAILED");
                return;
            }

            let rows = "";
            for (const [algo, hash_val] of Object.entries(res.results)) {
                rows += `<tr><td>${algo.toUpperCase()}</td><td>${hash_val}</td></tr>`;
            }

            resultsContainer.innerHTML = `
                <div class="sub-panel">
                    <div class="sub-panel-title">COMPUTED_HASH_SIGNATURES</div>
                    <table class="cyber-table">
                        <thead>
                            <tr><th>Algorithm</th><th>Hash Value</th></tr>
                        </thead>
                        <tbody>
                            ${rows}
                        </tbody>
                    </table>
                </div>
            `;
            updateStatusMsg("CALCULATE_COMPLETE");
        })
        .catch(err => {
            resultsContainer.innerHTML = `<div class="sub-panel text-red">Request Error: ${err}</div>`;
            updateStatusMsg("CONNECTION_ERROR");
        });
}
