const button = document.getElementById("scanButton");
const repoInput = document.getElementById("repoUrl");
const result = document.getElementById("result");

let progressTimer = null;
let allVulnerabilities = [];


// =========================
// Escape HTML
// =========================

function escapeHtml(value) {

    return String(value ?? "-")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");

}


// =========================
// Severity Badge
// =========================

function getSeverityBadge(severity) {

    const safeSeverity =
        escapeHtml(severity || "UNKNOWN");

    const className =
        String(severity || "UNKNOWN").toLowerCase();

    return `
        <span class="severity-badge ${className}">
            ${safeSeverity}
        </span>
    `;

}


// =========================
// Progress UI
// =========================

function showProgress(percent, message) {

    result.innerHTML = `

        <div class="scan-progress">

            <h2>Scanning Repository...</h2>

            <p>${message}</p>

            <div class="progress-track">

                <div
                    class="progress-fill"
                    style="width: ${percent}%">
                </div>

            </div>

            <p class="progress-percent">
                ${percent}%
            </p>

        </div>

    `;

}


// =========================
// Start Progress
// =========================

function startProgress() {

    const stages = [

        [10, "Starting security scan..."],

        [25, "Connecting to GitHub repository..."],

        [40, "Analyzing repository files..."],

        [60, "Checking dependencies..."],

        [75, "Checking vulnerabilities..."],

        [85, "Checking for secrets..."],

        [90, "Preparing security report..."]

    ];

    let stageIndex = 0;

    showProgress(0, "Starting scan...");


    progressTimer = setInterval(() => {

        if (stageIndex < stages.length) {

            const [percent, message] =
                stages[stageIndex];

            showProgress(percent, message);

            stageIndex++;

        }

    }, 800);

}


// =========================
// Stop Progress
// =========================

function stopProgress() {

    if (progressTimer) {

        clearInterval(progressTimer);

        progressTimer = null;

    }

}


// =========================
// CVE Link
// =========================

function getCveCell(vulnerabilityId) {

    if (!vulnerabilityId) {

        return "-";

    }


    const safeId =
        escapeHtml(vulnerabilityId);


    if (/^CVE-\d{4}-\d+$/.test(vulnerabilityId)) {

        const nvdUrl =
            `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(vulnerabilityId)}`;


        return `

            <a
                href="${nvdUrl}"
                target="_blank"
                rel="noopener noreferrer">

                ${safeId}

            </a>

        `;

    }


    return safeId;

}


// =========================
// Render Vulnerability Table
// =========================

function renderVulnerabilityTable(vulnerabilities) {

    let tableRows = "";


    vulnerabilities.forEach(vuln => {

        tableRows += `

            <tr>

                <td>
                    ${getSeverityBadge(vuln.Severity)}
                </td>

                <td>
                    ${getCveCell(
                        vuln.VulnerabilityID
                    )}
                </td>

                <td>
                    ${escapeHtml(vuln.PkgName)}
                </td>

                <td>
                    ${escapeHtml(
                        vuln.InstalledVersion
                    )}
                </td>

                <td>
                    ${escapeHtml(
                        vuln.FixedVersion ||
                        "Not fixed"
                    )}
                </td>

            </tr>

        `;

    });


    const tableBody =
        document.getElementById("vulnerabilityTableBody");


    if (tableBody) {

        tableBody.innerHTML =
            tableRows ||
            `
                <tr>

                    <td
                        colspan="5"
                        class="empty-table">

                        No vulnerabilities
                        match this filter.

                    </td>

                </tr>
            `;

    }

}


// =========================
// Scan Button
// =========================

button.addEventListener("click", async () => {

    const repoUrl =
        repoInput.value.trim();


    // Empty URL
    if (!repoUrl) {

        result.innerHTML = `

            <div class="error-message">

                Please enter a GitHub repository URL.

            </div>

        `;

        return;

    }


    // GitHub URL validation
    if (!repoUrl.startsWith("https://github.com/")) {

        result.innerHTML = `

            <div class="error-message">

                Please enter a valid GitHub repository URL.

            </div>

        `;

        return;

    }


    button.disabled = true;

    startProgress();


    try {

        const response = await fetch("/scan", {

            method: "POST",

            headers: {

                "Content-Type": "application/json"

            },

            body: JSON.stringify({

                repoUrl: repoUrl

            })

        });


        const data =
            await response.json();


        if (!response.ok) {

            stopProgress();

            result.innerHTML = `

                <div class="error-message">

                    ${escapeHtml(data.error)}

                </div>

            `;

            button.disabled = false;

            return;

        }


        stopProgress();


        showProgress(
            100,
            "Scan completed successfully!"
        );


        setTimeout(() => {


            // =========================
            // Extract Results
            // =========================

            let vulnerabilities = [];

            let secrets = [];


            if (data.Results) {

                data.Results.forEach(item => {


                    if (item.Vulnerabilities) {

                        vulnerabilities =
                            vulnerabilities.concat(
                                item.Vulnerabilities
                            );

                    }


                    if (item.Secrets) {

                        secrets =
                            secrets.concat(
                                item.Secrets
                            );

                    }

                });

            }


            allVulnerabilities =
                vulnerabilities;


            // =========================
            // Severity Count
            // =========================

            let critical = 0;
            let high = 0;
            let medium = 0;
            let low = 0;


            vulnerabilities.forEach(vuln => {

                if (vuln.Severity === "CRITICAL") {
                    critical++;
                }

                if (vuln.Severity === "HIGH") {
                    high++;
                }

                if (vuln.Severity === "MEDIUM") {
                    medium++;
                }

                if (vuln.Severity === "LOW") {
                    low++;
                }

            });


            // =========================
            // Results UI
            // =========================

            result.innerHTML = `

                <!-- Result Header -->

                <div class="result-header">

                    <div>

                        <h2>
                            Scan Completed
                            <span class="success-icon">
                                ✓
                            </span>
                        </h2>

                        <p>

                            <strong>
                                Repository:
                            </strong>

                            ${escapeHtml(
                                data.ArtifactName
                            )}

                        </p>

                    </div>

                </div>


                <!-- Security Summary -->

                <h3>
                    Security Summary
                </h3>


                <div class="security-cards">


                    <div class="security-card critical">

                        <div class="card-icon">
                            🔴
                        </div>

                        <div class="card-content">

                            <span>
                                Critical
                            </span>

                            <strong>
                                ${critical}
                            </strong>

                        </div>

                    </div>


                    <div class="security-card high">

                        <div class="card-icon">
                            🟠
                        </div>

                        <div class="card-content">

                            <span>
                                High
                            </span>

                            <strong>
                                ${high}
                            </strong>

                        </div>

                    </div>


                    <div class="security-card medium">

                        <div class="card-icon">
                            🟡
                        </div>

                        <div class="card-content">

                            <span>
                                Medium
                            </span>

                            <strong>
                                ${medium}
                            </strong>

                        </div>

                    </div>


                    <div class="security-card low">

                        <div class="card-icon">
                            🟢
                        </div>

                        <div class="card-content">

                            <span>
                                Low
                            </span>

                            <strong>
                                ${low}
                            </strong>

                        </div>

                    </div>


                    <div class="security-card secrets">

                        <div class="card-icon">
                            🔐
                        </div>

                        <div class="card-content">

                            <span>
                                Secrets
                            </span>

                            <strong>
                                ${secrets.length}
                            </strong>

                        </div>

                    </div>


                </div>


                <!-- Total -->

                <div class="total-box">

                    <span>
                        Total Vulnerabilities
                    </span>

                    <strong>
                        ${vulnerabilities.length}
                    </strong>

                </div>


                <!-- Vulnerability Details -->

                <h3>
                    Vulnerability Details
                </h3>


                ${
                    vulnerabilities.length > 0

                    ? `

                        <div class="filter-bar">

                            <label>
                                Filter:
                            </label>

                            <select
                                id="severityFilter">

                                <option value="ALL">
                                    All Severities
                                </option>

                                <option value="CRITICAL">
                                    Critical
                                </option>

                                <option value="HIGH">
                                    High
                                </option>

                                <option value="MEDIUM">
                                    Medium
                                </option>

                                <option value="LOW">
                                    Low
                                </option>

                            </select>

                        </div>


                        <div class="table-container">

                            <table>

                                <thead>

                                    <tr>

                                        <th>
                                            Severity
                                        </th>

                                        <th>
                                            CVE
                                        </th>

                                        <th>
                                            Package
                                        </th>

                                        <th>
                                            Installed
                                        </th>

                                        <th>
                                            Fixed
                                        </th>

                                    </tr>

                                </thead>


                                <tbody
                                    id="vulnerabilityTableBody">

                                </tbody>

                            </table>

                        </div>

                    `

                    : `

                        <div class="no-vulnerabilities">

                            <div>
                                🛡️
                            </div>

                            <h3>
                                No Vulnerabilities Found
                            </h3>

                            <p>
                                Trivy did not find
                                any known vulnerabilities.
                            </p>

                        </div>

                    `

                }

            `;


            // Initial table
            renderVulnerabilityTable(
                allVulnerabilities
            );


            // =========================
            // Filter
            // =========================

            const filter =
                document.getElementById(
                    "severityFilter"
                );


            if (filter) {

                filter.addEventListener(
                    "change",
                    () => {

                        const selected =
                            filter.value;


                        if (selected === "ALL") {

                            renderVulnerabilityTable(
                                allVulnerabilities
                            );

                            return;

                        }


                        const filtered =
                            allVulnerabilities.filter(
                                vuln =>
                                    vuln.Severity ===
                                    selected
                            );


                        renderVulnerabilityTable(
                            filtered
                        );

                    }
                );

            }


            console.log(
                "Full Trivy Result:",
                data
            );


            button.disabled = false;


        }, 500);


    } catch (error) {

        console.error(error);

        stopProgress();

        result.innerHTML = `

            <div class="error-message">

                Something went wrong while scanning.

            </div>

        `;

        button.disabled = false;

    }

});