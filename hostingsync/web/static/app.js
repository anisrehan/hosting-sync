(() => {
  // ------------------------------------------------------------------
  // Dialog fallback for browsers without closedby="any"
  // ------------------------------------------------------------------
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      dialog.addEventListener("pointerdown", (e) => {
        pressedOutside = outside(e, dialog);
      });
      dialog.addEventListener("pointerup", (e) => {
        if (pressedOutside && outside(e, dialog)) dialog.close();
      });
    }
  }

  // Fallback for browsers without invoker commands (`command` / `commandfor`)
  if (!("commandForElement" in HTMLButtonElement.prototype)) {
    document.addEventListener("click", (e) => {
      const btn = e.target.closest("button[command][commandfor]");
      if (!btn) return;
      const target = document.getElementById(btn.getAttribute("commandfor"));
      if (!target) return;
      const cmd = btn.getAttribute("command");
      if (cmd === "show-modal" && typeof target.showModal === "function") {
        target.showModal();
      } else if (cmd === "close" && typeof target.close === "function") {
        target.close();
      } else if (cmd === "--sort") {
        target.dispatchEvent(new CustomEvent("command", { detail: { command: "--sort", source: btn } }));
      }
    });
  }

  // ------------------------------------------------------------------
  // Sortable Tables
  // ------------------------------------------------------------------
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

  function sortTableBy(table, button) {
    const th = button.closest("th");
    const tbody = table.tBodies[0];
    if (!th || !tbody) return;
    const direction = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
    for (const header of table.tHead.rows[0].cells) {
      header.removeAttribute("aria-sort");
    }
    th.setAttribute("aria-sort", direction);

    const index = th.cellIndex;
    const type = th.dataset.type || "text";
    const factor = direction === "ascending" ? 1 : -1;
    const rows = [...tbody.rows];
    const readVal = (row) => {
      const cell = row.cells[index];
      if (!cell) return "";
      return cell.dataset.value !== undefined ? cell.dataset.value : cell.textContent.trim();
    };

    rows.sort((a, b) => {
      const va = readVal(a);
      const vb = readVal(b);
      if (type === "number") {
        return factor * ((parseFloat(va) || 0) - (parseFloat(vb) || 0));
      }
      return factor * collator.compare(va, vb);
    });

    for (const row of rows) {
      if (typeof tbody.moveBefore === "function") {
        tbody.moveBefore(row, null);
      } else {
        tbody.appendChild(row);
      }
    }

    const statusId = table.dataset.statusId;
    if (statusId) {
      const statusEl = document.getElementById(statusId);
      if (statusEl) {
        statusEl.textContent = `Sorted by ${button.textContent.trim()}, ${direction}, ${rows.length} rows`;
      }
    }
  }

  for (const table of document.querySelectorAll("table[data-sortable]")) {
    table.addEventListener("command", (event) => {
      const cmd = event.command || event.detail?.command;
      const source = event.source || event.detail?.source;
      if (cmd === "--sort" && source) {
        sortTableBy(table, source);
      }
    });
  }

  // ------------------------------------------------------------------
  // Search filter for accounts table
  // ------------------------------------------------------------------
  const accountFilter = document.getElementById("account-filter");
  if (accountFilter) {
    const tbody = document.querySelector("#accounts-table tbody");
    accountFilter.addEventListener("input", () => {
      const q = accountFilter.value.trim().toLowerCase();
      if (!tbody) return;
      for (const row of tbody.rows) {
        const hay = row.textContent.toLowerCase();
        row.hidden = Boolean(q && !hay.includes(q));
      }
    });
  }

  // ------------------------------------------------------------------
  // Accessible Tabs (Account Detail Inspector)
  // ------------------------------------------------------------------
  for (const container of document.querySelectorAll("[data-tabs]")) {
    const tabs = [...container.querySelectorAll('[role="tab"]')];
    const panels = [...container.querySelectorAll('[role="tabpanel"]')];

    function activate(tab, focusTab = false) {
      const idx = tabs.indexOf(tab);
      if (idx === -1) return;
      tabs.forEach((t, i) => {
        const active = i === idx;
        t.setAttribute("aria-selected", active ? "true" : "false");
        t.tabIndex = active ? 0 : -1;
      });
      panels.forEach((p, i) => {
        if (i === idx) {
          p.removeAttribute("hidden");
          p.tabIndex = 0;
        } else {
          p.setAttribute("hidden", "until-found");
          p.removeAttribute("tabindex");
        }
      });
      if (focusTab) tab.focus();
    }

    tabs.forEach((tab, idx) => {
      tab.tabIndex = tab.getAttribute("aria-selected") === "true" ? 0 : -1;
      tab.addEventListener("click", () => activate(tab));
      tab.addEventListener("keydown", (e) => {
        let next = null;
        if (e.key === "ArrowRight") next = tabs[(idx + 1) % tabs.length];
        else if (e.key === "ArrowLeft") next = tabs[(idx - 1 + tabs.length) % tabs.length];
        else if (e.key === "Home") next = tabs[0];
        else if (e.key === "End") next = tabs[tabs.length - 1];
        if (next) {
          e.preventDefault();
          activate(next, true);
        }
      });
    });

    panels.forEach((panel, idx) => {
      panel.addEventListener("beforematch", () => activate(tabs[idx]));
    });
  }

  // ------------------------------------------------------------------
  // Post-interaction validation ARIA sync
  // ------------------------------------------------------------------
  const syncAria = (el) => {
    if (!el.matches?.("input, select, textarea")) return;
    const invalid = el.matches(":user-invalid");
    el.setAttribute("aria-invalid", invalid ? "true" : "false");
  };
  document.addEventListener("blur", (e) => syncAria(e.target), true);
  document.addEventListener("input", (e) => {
    if (e.target.hasAttribute("aria-invalid")) syncAria(e.target);
  });

  // ------------------------------------------------------------------
  // Server Modal & Probe Actions
  // ------------------------------------------------------------------
  const serverDialog = document.getElementById("server-dialog");
  const serverForm = document.getElementById("server-form");
  const dialogTitle = document.getElementById("server-dialog-title");
  const panelSelect = document.getElementById("srv-panel-type");
  const portInput = document.getElementById("srv-port");
  const authMethodSelect = document.getElementById("srv-auth-method");
  const loginFields = document.getElementById("auth-login-fields");
  const tokenFields = document.getElementById("auth-token-fields");
  const sshToggle = document.getElementById("srv-ssh-enabled");
  const sshFields = document.getElementById("ssh-fields");
  const sshAuthType = document.getElementById("srv-ssh-auth-type");
  const sshPassWrap = document.getElementById("ssh-pass-wrap");
  const sshKeyWrap = document.getElementById("ssh-key-wrap");

  function syncFormVisibility() {
    if (!serverForm) return;
    const isToken = authMethodSelect?.value === "token";
    if (loginFields) loginFields.hidden = isToken;
    if (tokenFields) tokenFields.hidden = !isToken;
    if (sshFields && sshToggle) sshFields.hidden = !sshToggle.checked;
    const isKey = sshAuthType?.value === "key";
    if (sshPassWrap) sshPassWrap.hidden = isKey;
    if (sshKeyWrap) sshKeyWrap.hidden = !isKey;
  }

  if (panelSelect && portInput) {
    panelSelect.addEventListener("change", () => {
      if (portInput.dataset.touched !== "true") {
        portInput.value = panelSelect.value === "plesk" ? "8443" : "2087";
      }
    });
    portInput.addEventListener("input", () => {
      portInput.dataset.touched = "true";
    });
  }

  authMethodSelect?.addEventListener("change", syncFormVisibility);
  sshToggle?.addEventListener("change", syncFormVisibility);
  sshAuthType?.addEventListener("change", syncFormVisibility);

  document.getElementById("add-server-btn")?.addEventListener("click", () => {
    if (!serverDialog || !serverForm) return;
    serverForm.reset();
    serverForm.action = "/servers";
    dialogTitle.textContent = "Add Server Profile";
    portInput.value = "2087";
    delete portInput.dataset.touched;
    document.getElementById("srv-password").placeholder = "Panel password";
    document.getElementById("srv-api-token").placeholder = "API token / key";
    syncFormVisibility();
    serverDialog.showModal();
  });

  document.addEventListener("click", (e) => {
    const editBtn = e.target.closest("[data-edit-server]");
    if (editBtn && serverDialog && serverForm) {
      const data = JSON.parse(editBtn.dataset.editServer);
      serverForm.action = `/servers/${data.id}/edit`;
      dialogTitle.textContent = `Edit Server: ${data.name}`;
      document.getElementById("srv-name").value = data.name;
      panelSelect.value = data.panel_type;
      document.getElementById("srv-host").value = data.host;
      portInput.value = String(data.port);
      portInput.dataset.touched = "true";
      document.getElementById("srv-verify-ssl").checked = Boolean(data.verify_ssl);
      authMethodSelect.value = data.auth_method;
      document.getElementById("srv-username").value = data.username || "";
      document.getElementById("srv-password").value = "";
      document.getElementById("srv-password").placeholder = "Leave blank to keep saved password";
      document.getElementById("srv-api-token").value = "";
      document.getElementById("srv-api-token").placeholder = "Leave blank to keep saved token";
      sshToggle.checked = Boolean(data.ssh.enabled);
      document.getElementById("srv-ssh-host").value = data.ssh.host || "";
      document.getElementById("srv-ssh-port").value = String(data.ssh.port || 22);
      document.getElementById("srv-ssh-username").value = data.ssh.username || "root";
      sshAuthType.value = data.ssh.auth_type || "password";
      document.getElementById("srv-ssh-password").value = "";
      document.getElementById("srv-ssh-private-key").value = "";
      syncFormVisibility();
      serverDialog.showModal();
    }

    const delBtn = e.target.closest("[data-delete-server]");
    const delDialog = document.getElementById("delete-dialog");
    if (delBtn && delDialog) {
      document.getElementById("delete-form").action = `/servers/${delBtn.dataset.deleteServer}/delete`;
      document.getElementById("delete-server-name").textContent = delBtn.dataset.serverName;
      delDialog.showModal();
    }
  });

  // Live probe request
  document.addEventListener("click", async (e) => {
    const probeBtn = e.target.closest("[data-probe-server]");
    if (!probeBtn) return;
    const serverId = probeBtn.dataset.probeServer;
    const csrf = probeBtn.dataset.csrf;
    const card = document.getElementById(`server-card-${serverId}`);
    const out = document.getElementById(`probe-result-${serverId}`);
    probeBtn.disabled = true;
    const orig = probeBtn.textContent;
    probeBtn.textContent = "Probing…";
    try {
      const resp = await fetch(`/api/servers/${serverId}/probe`, {
        method: "POST",
        headers: { "X-CSRF-Token": csrf },
      });
      const caps = await resp.json();
      if (!resp.ok) {
        if (out) out.innerHTML = `<div class="alert alert-error">${caps.detail || "Probe failed."}</div>`;
        return;
      }
      const badge = card?.querySelector("[data-tier-badge]");
      if (badge) {
        badge.className = `badge badge-${caps.tier}`;
        badge.textContent =
          caps.tier === "hybrid_ssh"
            ? "Hybrid (API + SSH)"
            : caps.tier === "api_only"
            ? "API-Only"
            : "Unavailable";
      }
      if (out) {
        const warns = (caps.warnings || []).map((w) => `<li>${w}</li>`).join("");
        const err = caps.error ? `<div class="alert alert-error">${caps.error}</div>` : "";
        out.innerHTML = `
          ${err}
          <div class="cap-list">
            <div class="cap-item"><strong>Auth:</strong> ${caps.auth_resolved_as || "—"} (${caps.privilege_level})</div>
            <div class="cap-item"><strong>Version:</strong> ${caps.panel_version || "—"}</div>
            <div class="cap-item"><strong>Accounts:</strong> list=${caps.can_list_accounts}, create=${caps.can_create_accounts}</div>
            <div class="cap-item"><strong>SSH:</strong> ${caps.ssh_reachable ? "Connected" : "Off / Unreachable"}</div>
          </div>
          ${warns ? `<ul class="hint">${warns}</ul>` : ""}
        `;
      }
    } catch (err) {
      if (out) out.innerHTML = `<div class="alert alert-error">Probe request error: ${err}</div>`;
    } finally {
      probeBtn.disabled = false;
      probeBtn.textContent = orig;
    }
  });
})();

// ------------------------------------------------------------------
// New Migration Wizard dynamic loaders
// ------------------------------------------------------------------
(() => {
  const srcServerSel = document.getElementById("mig-src-server");
  if (srcServerSel) {
    const accountRows = document.getElementById("mig-src-accounts");
    const filter = document.getElementById("mig-account-filter");
    const targetServer = document.getElementById("mig-dst-server");
    const planSelect = document.getElementById("mig-dst-plan");
    const targetUser = document.getElementById("mig-target-user");
    const targetDomain = document.getElementById("mig-target-domain");
    const summary = document.getElementById("mig-account-summary");
    const targetMatch = document.getElementById("mig-target-match");
    const planCheck = document.getElementById("mig-plan-check");
    const serverCheck = document.getElementById("mig-server-check");
    const normalize = (value = "") => value.trim().toLowerCase();
    const domainKey = (domain) => normalize(domain).replace(/\.$/, "");
    const names = (account) => [account.hosting_username, account.username].filter(Boolean).map(normalize);
    const cpanel = () => targetServer.selectedOptions[0].dataset.panel === "cpanel";
    const sizeText = (mb) => mb >= 1024 ? `${(mb / 1024).toFixed(1)} GiB` : `${mb.toLocaleString(undefined, { maximumFractionDigits: 1 })} MiB`;
    const statusText = (account) => account.suspended == null ? "Unknown" : account.suspended ? "Suspended" : "Active";
    const statusClass = (account) => account.suspended == null ? "badge-neutral" : account.suspended ? "badge-error" : "badge-hybrid_ssh";
    const diskText = (account) => account.disk_used_mb == null ? "Unknown" : sizeText(account.disk_used_mb);
    const selectedAccount = () => accounts.find((account) => account.identifier === chosenAccount);

    let accounts = [];
    let accountsMessage = "Loading accounts…";
    let targetAccounts = [];
    let targetAccountState = "loading";
    let plans = [];
    let planState = "loading";
    let sourceRequest = 0;
    let targetRequest = 0;
    let userEdited = Boolean(targetUser.value);
    let domainEdited = Boolean(targetDomain.value);
    let manualPlan = planSelect.dataset.manual === "true";
    let pendingAccount = accountRows.dataset.selected;
    let chosenAccount = "";
    let pendingPlan = planSelect.dataset.selected;

    async function fetchList(url) {
      const response = await fetch(url);
      if (!response.ok) throw new Error("Panel request failed");
      const result = await response.json();
      if (!Array.isArray(result)) throw new Error("Unexpected panel response");
      return result;
    }

    function sameAccount(account, existing) {
      return domainKey(account.domain) === domainKey(existing.domain) &&
        names(account).some((name) => names(existing).includes(name));
    }

    function renderAccounts(preferred = chosenAccount) {
      const query = normalize(filter.value);
      const visible = accounts.filter((account) => normalize(
        [account.domain, account.username, account.hosting_username, account.plan].filter(Boolean).join(" ")
      ).includes(query));
      const focusedAccount = accountRows.contains(document.activeElement) ? document.activeElement.value : null;
      chosenAccount = visible.some((account) => account.identifier === preferred) ? preferred : "";
      filter.setCustomValidity("");
      accountRows.replaceChildren();
      if (!visible.length) {
        const cell = accountRows.insertRow().insertCell();
        cell.colSpan = 5;
        cell.textContent = accounts.length ? "No matching accounts" : accountsMessage;
        return;
      }
      for (const account of visible) {
        const row = accountRows.insertRow();
        const label = document.createElement("label");
        const radio = document.createElement("input");
        radio.type = "radio";
        radio.name = "source_account";
        radio.value = account.identifier;
        radio.required = true;
        radio.checked = account.identifier === chosenAccount;
        const name = account.hosting_username || account.username;
        label.append(radio, `${account.domain} · ${name}`);
        row.insertCell().append(label);

        const badge = document.createElement("span");
        badge.className = `badge ${statusClass(account)}`;
        badge.textContent = statusText(account);
        row.insertCell().append(badge);
        row.insertCell().textContent = diskText(account);
        row.insertCell().textContent = account.plan || "Unknown";
        const match = srcServerSel.value !== targetServer.value && targetAccountState === "ready" &&
          targetAccounts.some((item) => sameAccount(account, item));
        row.insertCell().textContent = match ? "On both servers" : "—";
        if (account.identifier === focusedAccount) radio.focus({ preventScroll: true });
      }
    }

    function recommendPlan(source) {
      if (source?.disk_used_mb == null) return null;
      const fits = plans.filter((plan) => plan.unlimited ||
        (plan.disk_quota_mb != null && plan.disk_quota_mb >= source.disk_used_mb));
      return fits.find((plan) => normalize(plan.name) === normalize(source.plan)) ||
        fits.filter((plan) => !plan.unlimited).sort((a, b) => a.disk_quota_mb - b.disk_quota_mb)[0] ||
        fits.find((plan) => plan.unlimited) || null;
    }

    function renderDetails() {
      const source = selectedAccount();
      const sameProfile = srcServerSel.value === targetServer.value;
      serverCheck.textContent = sameProfile ? "Source and target use the same server profile. Check the destination identity." : "";
      serverCheck.dataset.warning = String(sameProfile);
      summary.hidden = !source;
      if (source) {
        const status = document.getElementById("mig-account-status");
        status.textContent = statusText(source);
        status.className = `badge ${statusClass(source)}`;
        const match = document.getElementById("mig-account-match");
        const present = !sameProfile && targetAccountState === "ready" && targetAccounts.some((item) => sameAccount(source, item));
        match.hidden = !present;
        match.textContent = present ? "On both servers" : "";
        match.className = "badge badge-done";
        document.getElementById("mig-source-plan").textContent = `Source package · ${source.plan || "Unknown"}`;
        document.getElementById("mig-source-disk").textContent = `Disk used · ${diskText(source)}`;
      }

      const chosenDomain = domainKey(targetDomain.value);
      const chosenUser = normalize(targetUser.value);
      const sameDomain = targetAccounts.find((account) => chosenDomain && domainKey(account.domain) === chosenDomain);
      const sameUser = targetAccounts.find((account) => chosenUser && names(account).includes(chosenUser));
      const existing = sameDomain && names(sameDomain).includes(chosenUser);
      let matchMessage = "";
      let conflict = false;
      if (source) {
        if (targetAccountState === "loading") matchMessage = "Checking the target account list…";
        else if (targetAccountState === "error") matchMessage = "Could not check for existing accounts on the target.";
        else if (existing) {
          matchMessage = `Matching account on target · ${statusText(sameDomain)}. Current package · ${sameDomain.plan || "Unknown"}.`;
          if (sameDomain.disk_used_mb != null) matchMessage += ` Target disk used · ${sizeText(sameDomain.disk_used_mb)}.`;
        }
        else if (sameDomain || (cpanel() && sameUser)) {
          conflict = true;
          matchMessage = sameDomain
            ? `This domain is already assigned to ${sameDomain.hosting_username || sameDomain.username} on the target.`
            : `This username is already assigned to ${sameUser.domain} on the target.`;
        } else matchMessage = "No matching account in the target account list.";
      }
      targetMatch.textContent = matchMessage;
      targetMatch.dataset.warning = String(conflict);

      const suggested = recommendPlan(source);
      if (!manualPlan) {
        planSelect.value = (sameDomain?.plan && plans.some((plan) => plan.name === sameDomain.plan))
          ? sameDomain.plan : suggested?.name || "";
      }
      const effectivePlan = plans.find((plan) => plan.name === (sameDomain ? sameDomain.plan : planSelect.value));
      let message = "";
      let warning = false;
      if (planState === "loading") message = "Loading target package quotas…";
      else if (planState === "error") message = "Could not load target packages. Server default is available.";
      else if (!source) message = "";
      else if (source.disk_used_mb == null) message = "Source disk use is unavailable. Choose a package manually.";
      else if (effectivePlan?.disk_quota_mb != null && !effectivePlan.unlimited && effectivePlan.disk_quota_mb < source.disk_used_mb) {
        warning = true;
        message = `Disk quota too small for ${sizeText(source.disk_used_mb)} of current source usage.`;
      } else if (sameDomain?.disk_used_mb != null && effectivePlan?.disk_quota_mb != null && !effectivePlan.unlimited
        && effectivePlan.disk_quota_mb - sameDomain.disk_used_mb < source.disk_used_mb) {
        warning = true;
        message = `About ${sizeText(Math.max(0, effectivePlan.disk_quota_mb - sameDomain.disk_used_mb))} remains in this account’s quota. Check space for staging another copy.`;
      } else if (!sameDomain && suggested && planSelect.value === suggested.name) {
        message = `Suggested mapping · ${source.plan || "Source account"} → ${suggested.name}. Fits current disk usage. Allow extra space for staging.`;
      } else if (effectivePlan?.unlimited || effectivePlan?.disk_quota_mb != null) {
        message = "Package quota fits current source usage.";
      } else if (source) {
        warning = true;
        message = "No confirmed quota fit for this selection. Check the target package limit.";
      }
      planCheck.textContent = message;
      planCheck.dataset.warning = String(warning);
    }

    function syncSource() {
      const source = selectedAccount();
      if (!userEdited) {
        const name = source?.hosting_username || source?.username || "";
        targetUser.value = cpanel() ? name.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 16) : name;
      }
      if (!domainEdited) targetDomain.value = source?.domain || "";
      renderDetails();
    }

    async function loadSource() {
      const request = ++sourceRequest;
      accounts = [];
      accountsMessage = "Loading accounts…";
      renderAccounts();
      syncSource();
      try {
        const data = await fetchList(`/api/servers/${srcServerSel.value}/accounts-json`);
        if (request !== sourceRequest) return;
        accounts = data;
        accountsMessage = "No accounts found";
      } catch {
        if (request !== sourceRequest) return;
        accountsMessage = "Could not load source accounts";
      }
      renderAccounts(pendingAccount || accounts[0]?.identifier);
      pendingAccount = "";
      syncSource();
    }

    async function loadTarget() {
      const request = ++targetRequest;
      const id = targetServer.value;
      targetAccounts = [];
      plans = [];
      targetAccountState = planState = "loading";
      planSelect.replaceChildren(new Option("Server default", ""));
      targetUser.pattern = cpanel() ? "[a-z0-9]{1,16}" : "[A-Za-z0-9_.\\-]+";
      document.getElementById("mig-user-hint").textContent = cpanel()
        ? "Use 1–16 lowercase letters or digits." : "Use letters, digits, underscores, periods, or hyphens.";
      renderAccounts();
      syncSource();
      await Promise.all([
        fetchList(`/api/servers/${id}/accounts-json`).then((data) => {
          if (request !== targetRequest) return;
          targetAccounts = data;
          targetAccountState = "ready";
          renderAccounts();
          renderDetails();
        }).catch(() => {
          if (request !== targetRequest) return;
          targetAccountState = "error";
          renderDetails();
        }),
        fetchList(`/api/servers/${id}/plans-json?details=true`).then((data) => {
          if (request !== targetRequest) return;
          plans = data;
          planState = "ready";
          for (const plan of plans) {
            const cap = plan.unlimited ? "Unlimited disk" : plan.disk_quota_mb == null ? "Quota unknown" : sizeText(plan.disk_quota_mb);
            planSelect.add(new Option(`${plan.name} · ${cap}`, plan.name));
          }
          if (manualPlan) {
            if (pendingPlan && !plans.some((plan) => plan.name === pendingPlan)) {
              planSelect.add(new Option(`${pendingPlan} · Previously selected`, pendingPlan));
            }
            planSelect.value = pendingPlan;
          }
          pendingPlan = "";
          renderDetails();
        }).catch(() => {
          if (request !== targetRequest) return;
          planState = "error";
          if (manualPlan && pendingPlan) {
            planSelect.add(new Option(`${pendingPlan} · Previously selected`, pendingPlan));
            planSelect.value = pendingPlan;
          }
          renderDetails();
        }),
      ]);
    }

    filter.addEventListener("input", () => { renderAccounts(); syncSource(); });
    accountRows.addEventListener("change", (event) => {
      if (event.target.name !== "source_account") return;
      chosenAccount = event.target.value;
      syncSource();
    });
    accountRows.closest("form").addEventListener("submit", (event) => {
      if (chosenAccount) return;
      event.preventDefault();
      filter.setCustomValidity("Choose a source account before building a migration plan.");
      filter.reportValidity();
    });
    targetUser.addEventListener("input", () => { userEdited = true; renderDetails(); });
    targetDomain.addEventListener("input", () => { domainEdited = true; renderDetails(); });
    planSelect.addEventListener("change", () => { manualPlan = true; renderDetails(); });
    srcServerSel.addEventListener("change", () => {
      filter.value = "";
      if (manualPlan) pendingPlan = planSelect.value;
      loadSource();
      loadTarget();
    });
    targetServer.addEventListener("change", () => { manualPlan = false; pendingPlan = ""; loadTarget(); });
    loadSource();
    loadTarget();
  }

  // ------------------------------------------------------------------
  // Live Migration Runner SSE + DNS Propagation Check
  // ------------------------------------------------------------------
  const runner = document.getElementById("migration-runner");
  if (runner) {
    const jobId = runner.dataset.jobId;
    const statusBadge = document.getElementById("job-status-badge");
    const logBox = document.getElementById("migration-logs");
    const es = new EventSource(`/api/migrations/${jobId}/events`);

    const applyStep = (s) => {
      const card = document.getElementById(`step-${s.step || s.step_name}`);
      if (!card) return;
      if (s.status) {
        card.dataset.status = s.status;
        const b = card.querySelector("[data-step-badge]");
        if (b) {
          b.className = `badge badge-${s.status}`;
          b.textContent = s.status;
        }
      }
      if (typeof s.progress_pct === "number") {
        const fill = card.querySelector(".progress-fill");
        if (fill) fill.style.width = `${s.progress_pct}%`;
      }
      const msgEl = card.querySelector("[data-step-msg]");
      if (msgEl && s.message !== undefined) msgEl.textContent = s.message;
    };

    es.addEventListener("snapshot", (e) => {
      const data = JSON.parse(e.data);
      if (statusBadge && data.status) {
        statusBadge.className = `badge badge-${data.status}`;
        statusBadge.textContent = data.status;
      }
      for (const s of data.steps || []) applyStep(s);
    });

    es.addEventListener("step", (e) => applyStep(JSON.parse(e.data)));

    es.addEventListener("log", (e) => {
      const data = JSON.parse(e.data);
      if (logBox) {
        logBox.textContent += `\n[${data.level || "info"}] ${data.step ? data.step + ": " : ""}${data.message}`;
        logBox.scrollTop = logBox.scrollHeight;
      }
    });

    es.addEventListener("job", (e) => {
      const data = JSON.parse(e.data);
      if (statusBadge && data.status) {
        statusBadge.className = `badge badge-${data.status}`;
        statusBadge.textContent = data.status;
      }
      if (["waiting_input", "ready_for_cutover", "completed", "failed", "stopped"].includes(data.status)) {
        es.close();
        window.location.reload();
      }
    });
  }

  const dnsBtn = document.getElementById("check-dns-btn");
  if (dnsBtn) {
    dnsBtn.addEventListener("click", async () => {
      const jobId = dnsBtn.dataset.jobId;
      const csrf = dnsBtn.dataset.csrf;
      const out = document.getElementById("dns-check-result");
      dnsBtn.disabled = true;
      const orig = dnsBtn.textContent;
      dnsBtn.textContent = "Checking resolvers…";
      try {
        const resp = await fetch(`/api/migrations/${jobId}/dns-check`, {
          method: "POST",
          headers: { "X-CSRF-Token": csrf },
        });
        const data = await resp.json();
        if (out) {
          const rows = (data.resolvers || []).map(
            (r) => `<li><strong>${r.resolver}</strong>: A=[${(r.a || []).join(", ")}] ${r.matches_target ? "✓ Matches target" : "… Not yet"}</li>`
          ).join("");
          out.innerHTML = `<div class="alert ${data.propagated ? "alert-success" : "alert-info"}">Propagated on ${data.propagated_count}/${data.total_resolvers} resolvers<ul>${rows}</ul></div>`;
        }
      } catch (err) {
        if (out) out.innerHTML = `<div class="alert alert-error">DNS check error: ${err}</div>`;
      } finally {
        dnsBtn.disabled = false;
        dnsBtn.textContent = orig;
      }
    });
  }
})();
