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
