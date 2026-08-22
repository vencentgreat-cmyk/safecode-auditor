(() => {
    const form = document.getElementById("scan-form");
    const btn = document.getElementById("scan-btn");
    const btnLabel = btn.querySelector(".btn-label");
    const btnSpinner = btn.querySelector(".btn-spinner");
    const urlInput = document.getElementById("repo-url");
    const urlError = document.getElementById("url-error");
    const scanError = document.getElementById("scan-error");
    const results = document.getElementById("results");
    const severitySelect = document.getElementById("severity");

    // ── URL validation ──────────────────────────────────────────
    const GITHUB_RE = /^https?:\/\/github\.com\/[^/]+\/[^/]+?\/?$/;

    function validateUrl(value) {
        const trimmed = value.trim();
        if (!trimmed) return "";
        if (!GITHUB_RE.test(trimmed.replace(/\.git\/?$/, ""))) {
            return 'Invalid URL. Expected: https://github.com/{owner}/{repo}';
        }
        return "";
    }

    urlInput.addEventListener("input", () => {
        urlError.textContent = validateUrl(urlInput.value);
    });

    urlInput.addEventListener("blur", () => {
        const err = validateUrl(urlInput.value);
        urlError.textContent = err;
    });

    // ── Loading state ───────────────────────────────────────────
    function setLoading(loading) {
        btn.disabled = loading;
        btnLabel.hidden = loading;
        btnSpinner.hidden = !loading;
        if (loading) {
            scanError.hidden = true;
            results.hidden = true;
        }
    }

    // ── Submit ──────────────────────────────────────────────────
    form.addEventListener("submit", async (e) => {
        e.preventDefault();

        const url = urlInput.value.trim();
        const urlErr = validateUrl(url);
        if (urlErr) {
            urlError.textContent = urlErr;
            return;
        }
        urlError.textContent = "";
        setLoading(true);

        try {
            const resp = await fetch("/api/scan", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    repo_url: url.replace(/\.git\/?$/, "").replace(/\/$/, ""),
                    threshold: severitySelect.value,
                }),
            });

            const data = await resp.json();

            if (!data.ok) {
                showError(data.detail || "Scan failed.");
                setLoading(false);
                return;
            }

            renderResults(data);
        } catch (err) {
            showError("Network error — could not reach the server.");
        } finally {
            setLoading(false);
        }
    });

    function showError(msg) {
        scanError.textContent = msg;
        scanError.hidden = false;
        results.hidden = true;
    }

    // ── Render ──────────────────────────────────────────────────
    function renderResults(data) {
        results.hidden = false;

        // Pass/fail badge
        const badge = document.createElement("div");
        badge.className = `pass-badge ${data.pass ? "pass" : "fail"}`;
        badge.textContent = data.pass ? "PASS" : "FAIL";

        // Summary grid
        const grid = document.getElementById("summary");
        grid.innerHTML = "";

        const sevOrder = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
        const sevCls = {
            CRITICAL: "sev-critical",
            HIGH: "sev-high",
            MEDIUM: "sev-medium",
            LOW: "sev-low",
        };

        for (const sev of sevOrder) {
            const card = document.createElement("div");
            card.className = `summary-card ${sevCls[sev]}`;
            card.innerHTML = `
                <div class="value">${data.by_severity[sev] || 0}</div>
                <div class="label">${sev}</div>
            `;
            grid.appendChild(card);
        }

        // Also show total
        const totalCard = document.createElement("div");
        totalCard.className = "summary-card";
        totalCard.innerHTML = `
            <div class="value" style="color:#f0f6fc">${data.total_findings}</div>
            <div class="label">Total</div>
        `;
        grid.appendChild(totalCard);

        // Insert badge before summary
        const h2 = results.querySelector("h2");
        const existingBadge = results.querySelector(".pass-badge");
        if (existingBadge) existingBadge.remove();
        h2.insertAdjacentElement("afterend", badge);

        // Files
        const fileList = document.getElementById("file-list");
        fileList.innerHTML = "";
        for (const f of data.files_scanned || []) {
            const li = document.createElement("li");
            li.textContent = f;
            fileList.appendChild(li);
        }
        document.getElementById("files-section").hidden =
            !data.files_scanned || data.files_scanned.length === 0;

        // Findings
        const findingList = document.getElementById("finding-list");
        findingList.innerHTML = "";

        const findings = data.findings || [];
        if (findings.length === 0) {
            findingList.innerHTML = `
                <div class="empty-state">
                    No findings at or above ${data.threshold} severity.
                </div>
            `;
            return;
        }

        for (const f of findings) {
            const sev = (f.severity || "LOW").toLowerCase();
            const loc = f.location || {};
            const file = loc.file || "unknown";
            const line = loc.start_line || "—";
            const ruleId = f.rule_id || "—";

            const card = document.createElement("div");
            card.className = "finding-card";
            card.innerHTML = `
                <div class="finding-card-header">
                    <span class="rule-id ${sev}">${h(ruleId)}</span>
                    <span class="severity-tag ${sev}">${h(f.severity)}</span>
                </div>
                <div class="finding-location">
                    ${h(file)}:${line}
                </div>
                <dl>
                    <div class="finding-section">
                        <dt>Title</dt>
                        <dd>${h(f.title || f.rule_name || "—")}</dd>
                    </div>
                    <div class="finding-section">
                        <dt>Explanation</dt>
                        <dd>${h(f.explanation || f.description || "—")}</dd>
                    </div>
                    <div class="finding-section">
                        <dt>Remediation</dt>
                        <dd class="remediation">${h((f.fix && f.fix.description) || "—")}</dd>
                    </div>
                </dl>
            `;
            findingList.appendChild(card);
        }
    }

    function h(str) {
        const s = String(str);
        return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    }
})();