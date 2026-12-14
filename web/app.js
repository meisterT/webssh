(() => {
  "use strict";

  // URL prefix when served under a sub-path behind a reverse proxy (e.g. "/webssh"); "" at the root.
  const BASE = (document.querySelector('meta[name="webssh-base"]')?.content || "").replace(/\/+$/, "");

  const FONT_STACK = '"JetBrains Mono", "Fira Code", "Cascadia Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

  const state = {
    theme: localStorage.getItem("webssh_theme") || "dark",
    fontSize: parseInt(localStorage.getItem("webssh_font_size") || "14", 10),
    ws: null,
    reconnectTimer: null,
    reconnectDelayMs: 500,
    fleet: null,
    hostsParam: null,
    readOnly: false,
    hello: null,
    frame: null,
    cellW: 8.4,
    cellH: 17.0,
    // Palette state
    paletteOpen: false,
    paletteItems: [],
    paletteIndex: 0,
    // Search state
    searchOpen: false,
    // Help state
    helpOpen: false,
    // Group members modal state
    groupModalOpen: false,
    groupModalMemberIds: [],
    // Host sidebar state (null = auto: open in Focus, closed in Grid/Merge)
    sidebarOpen: null,
    sidebarMode: localStorage.getItem("webssh_sidebar_mode") || "list",
    sidebarSearch: "",
    sidebarTag: "",
    lastSidebarSig: "",
    commonDomainSuffix: "",
    problemJumpIdx: -1,
    // Host key challenges currently displayed
    activeHostKeyId: null,
    pendingHostKeys: [],
    selectedHostKeyIds: new Set(),
    lastHostKeySig: "",
    // Selection state per pane: { sessionId, anchorCol, anchorRow, focusCol, focusRow, dragging }
    selection: null,
    // Mounted pane DOM nodes keyed by sessionId
    paneNodes: new Map(),
    lastGridKey: "",
    // Dashboard subset selection & filter per fleet
    dashSelectedHosts: new Map(),
    dashFilterText: new Map(),
  };

  if (Number.isNaN(state.fontSize) || state.fontSize < 10 || state.fontSize > 24) {
    state.fontSize = 14;
  }

  function applyTheme(t) {
    state.theme = t === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    localStorage.setItem("webssh_theme", state.theme);
    if (state.frame) renderAllCanvases();
  }

  function toggleTheme() {
    applyTheme(state.theme === "dark" ? "light" : "dark");
  }

  function measureFontMetrics() {
    const c = document.createElement("canvas");
    const ctx = c.getContext("2d");
    ctx.font = `${state.fontSize}px ${FONT_STACK}`;
    const m = ctx.measureText("MMMMMMMMMM");
    state.cellW = Math.max(5, m.width / 10);
    state.cellH = Math.max(11, Math.ceil(state.fontSize * 1.28));
  }

  function adjustFontSize(delta) {
    const next = Math.max(10, Math.min(24, state.fontSize + delta));
    if (next === state.fontSize) return;
    state.fontSize = next;
    localStorage.setItem("webssh_font_size", String(next));
    measureFontMetrics();
    sendViewport();
    if (state.frame) renderAllCanvases();
  }

  function showToast(message, level = "info") {
    const box = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${level}`;
    el.textContent = message;
    box.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 3200);
  }

  function rgbHex(u) {
    return "#" + ((u >>> 0) & 0xffffff).toString(16).padStart(6, "0");
  }

  function getCssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function route() {
    applyTheme(state.theme);
    measureFontMetrics();
    const path = window.location.pathname.startsWith(BASE + "/")
      ? window.location.pathname.slice(BASE.length)
      : window.location.pathname;
    const m = path.match(/^\/terminal\/([^/]+)\/?$/);
    if (m) {
      state.fleet = decodeURIComponent(m[1]);
      const params = new URLSearchParams(window.location.search);
      state.hostsParam = params.get("hosts");
      const ro = (params.get("readonly") || "").toLowerCase();
      state.readOnly = ro === "1" || ro === "true" || ro === "yes";
      document.title = `${state.fleet} — webssh`;
      document.getElementById("wall-view").classList.remove("hidden");
      initWall();
    } else {
      document.getElementById("dashboard-view").classList.remove("hidden");
      initDashboard();
    }
  }

  // ==================== DASHBOARD ====================
  function initDashboard() {
    document.getElementById("dash-theme-btn").addEventListener("click", toggleTheme);
    document.getElementById("dash-refresh-btn").addEventListener("click", loadDashboardData);
    document.getElementById("adhoc-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const raw = document.getElementById("adhoc-hosts-input").value.trim();
      if (!raw) return;
      const hosts = raw.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
      if (!hosts.length) return;
      const ro = document.getElementById("dash-readonly-toggle").checked ? "&readonly=1" : "";
      window.location.href = `${BASE}/terminal/adhoc?hosts=${encodeURIComponent(hosts.join(","))}${ro}`;
    });
    loadDashboardData();
  }

  async function loadDashboardData() {
    try {
      const [meRes, fleetsRes, sessionsRes] = await Promise.all([
        fetch(`${BASE}/api/me`),
        fetch(`${BASE}/api/fleets`),
        fetch(`${BASE}/api/sessions`),
      ]);
      if (meRes.ok) {
        const me = await meRes.json();
        const badge = document.getElementById("dash-user");
        badge.textContent = me.dev_no_auth ? `${me.remote_user} (dev)` : me.remote_user;
      }
      const fleets = fleetsRes.ok ? await fleetsRes.json() : [];
      const sessions = sessionsRes.ok ? await sessionsRes.json() : [];
      renderActiveSessions(sessions);
      renderFleets(fleets);
    } catch (err) {
      showToast(`Failed to load fleets: ${err.message}`, "error");
    }
  }

  function renderActiveSessions(sessions) {
    const el = document.getElementById("active-sessions-list");
    el.innerHTML = "";
    if (!sessions.length) {
      el.innerHTML = `<div class="muted">No active persistent sessions yet. Launch a fleet below.</div>`;
      return;
    }
    for (const s of sessions) {
      const card = document.createElement("div");
      card.className = "card";
      const [fleetPart, hostPart] = s.room_id.includes(":")
        ? [s.room_id.slice(0, s.room_id.indexOf(":")), s.room_id.slice(s.room_id.indexOf(":") + 1)]
        : [s.fleet_name, null];
      const baseUrl = hostPart
        ? `${BASE}/terminal/${encodeURIComponent(fleetPart)}?hosts=${encodeURIComponent(hostPart)}`
        : `${BASE}/terminal/${encodeURIComponent(fleetPart)}`;
      const roUrl = baseUrl + (baseUrl.includes("?") ? "&readonly=1" : "?readonly=1");
      card.innerHTML = `
        <div class="card-head">
          <span class="card-title">${escapeHtml(s.room_id)}</span>
          <span class="pill pill-muted">${s.connected_hosts}/${s.host_count} online · ${s.clients} admin(s)</span>
        </div>
        <div class="muted">${s.is_local ? "Local PTY demo" : "SSH fleet room"} · idle ${s.idle_secs}s</div>
        <div class="card-actions">
          <a class="btn btn-primary" href="${baseUrl}">Attach</a>
          <a class="btn" href="${roUrl}">Observe (RO)</a>
        </div>
      `;
      el.appendChild(card);
    }
  }

  function renderFleets(fleets) {
    const el = document.getElementById("fleets-list");
    el.innerHTML = "";
    if (!fleets.length) {
      el.innerHTML = `<div class="muted">No wg-fleet inventories found. Start with <code>--local 6</code>, <code>--hosts ...</code>, or configure <code>/run/wg_fleets.json</code>.</div>`;
      return;
    }
    for (const f of fleets) {
      if (!state.dashSelectedHosts.has(f.name)) {
        state.dashSelectedHosts.set(f.name, new Set());
      }
      const selSet = state.dashSelectedHosts.get(f.name);
      const card = document.createElement("div");
      card.className = "card";

      const head = document.createElement("div");
      head.className = "card-head";
      head.innerHTML = `
        <span class="card-title">${escapeHtml(f.name)}</span>
        <span class="pill pill-muted">${f.host_count} host(s)</span>
      `;
      card.appendChild(head);

      const src = document.createElement("div");
      src.className = "muted";
      src.textContent = `Source: ${f.source}`;
      card.appendChild(src);

      const suffix = computeCommonDomainSuffix(f.hosts.map((h) => h.alias));
      const allTags = Array.from(new Set(f.hosts.flatMap((h) => h.tags || []))).sort();

      const chips = document.createElement("div");
      chips.className = "host-chips";

      function matchHost(h, query) {
        if (!query) return true;
        const q = query.toLowerCase();
        const shortN = shortAlias(h.alias, suffix).toLowerCase();
        const fullN = h.alias.toLowerCase();
        if (q.includes("*") || q.includes("?")) {
          const re = new RegExp("^" + q.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$", "i");
          return re.test(shortN) || re.test(fullN);
        }
        return shortN.includes(q) || fullN.includes(q) || (h.hostname || "").toLowerCase().includes(q)
          || (h.tags || []).some((t) => ("@" + t.toLowerCase()).includes(q));
      }

      function renderChips() {
        const q = (state.dashFilterText.get(f.name) || "").trim();
        chips.innerHTML = "";
        for (const h of f.hosts) {
          if (!matchHost(h, q)) continue;
          const chip = document.createElement("span");
          chip.className = "host-chip" + (selSet.has(h.alias) ? " selected" : "");
          chip.textContent = shortAlias(h.alias, suffix);
          chip.title = `${h.alias} (${h.user}@${h.hostname}:${h.port})${h.tags.length ? " [" + h.tags.join(", ") + "]" : ""}`;
          chip.addEventListener("click", () => {
            if (selSet.has(h.alias)) selSet.delete(h.alias);
            else selSet.add(h.alias);
            chip.classList.toggle("selected");
            updateSubsetBtn();
          });
          chips.appendChild(chip);
        }
        if (!chips.children.length) {
          chips.innerHTML = `<span class="muted" style="padding:4px;font-size:11.5px">No matching hosts</span>`;
        }
      }

      if (f.hosts.length > 8) {
        const filterBar = document.createElement("div");
        filterBar.className = "dash-filter-bar";

        const filterRow = document.createElement("div");
        filterRow.className = "dash-filter-row";
        const filterInput = document.createElement("input");
        filterInput.type = "text";
        filterInput.className = "dash-filter-input";
        filterInput.placeholder = "Filter hosts or glob (e.g. web-0*, @tag)...";
        filterInput.value = state.dashFilterText.get(f.name) || "";
        filterInput.addEventListener("input", () => {
          state.dashFilterText.set(f.name, filterInput.value);
          renderChips();
        });

        const selFilteredBtn = document.createElement("button");
        selFilteredBtn.type = "button";
        selFilteredBtn.className = "btn btn-xs";
        selFilteredBtn.textContent = "Select Shown";
        selFilteredBtn.addEventListener("click", () => {
          const q = (state.dashFilterText.get(f.name) || "").trim();
          for (const h of f.hosts) {
            if (matchHost(h, q)) selSet.add(h.alias);
          }
          renderChips();
          updateSubsetBtn();
        });

        const clearBtn = document.createElement("button");
        clearBtn.type = "button";
        clearBtn.className = "btn btn-xs";
        clearBtn.textContent = "Clear";
        clearBtn.addEventListener("click", () => {
          selSet.clear();
          renderChips();
          updateSubsetBtn();
        });

        filterRow.appendChild(filterInput);
        filterRow.appendChild(selFilteredBtn);
        filterRow.appendChild(clearBtn);
        filterBar.appendChild(filterRow);

        if (allTags.length) {
          const tagRow = document.createElement("div");
          tagRow.className = "dash-tag-row";
          for (const tag of allTags) {
            const tBtn = document.createElement("button");
            tBtn.type = "button";
            tBtn.className = "sidebar-tag-chip";
            tBtn.textContent = `+ @${tag}`;
            tBtn.addEventListener("click", () => {
              for (const h of f.hosts) {
                if ((h.tags || []).includes(tag)) selSet.add(h.alias);
              }
              renderChips();
              updateSubsetBtn();
            });
            tagRow.appendChild(tBtn);
          }
          filterBar.appendChild(tagRow);
        }

        card.appendChild(filterBar);
      }

      card.appendChild(chips);

      const actions = document.createElement("div");
      actions.className = "card-actions";
      const openAll = document.createElement("button");
      openAll.className = "btn btn-primary";
      openAll.textContent = `Open All (${f.host_count})`;
      openAll.addEventListener("click", () => {
        const ro = document.getElementById("dash-readonly-toggle").checked ? "?readonly=1" : "";
        window.location.href = `${BASE}/terminal/${encodeURIComponent(f.name)}${ro}`;
      });

      const openSub = document.createElement("button");
      openSub.className = "btn";
      function updateSubsetBtn() {
        openSub.textContent = `Open Selected (${selSet.size})`;
        openSub.disabled = selSet.size === 0;
      }
      renderChips();
      updateSubsetBtn();
      openSub.addEventListener("click", () => {
        if (!selSet.size) return;
        const list = Array.from(selSet).join(",");
        const ro = document.getElementById("dash-readonly-toggle").checked ? "&readonly=1" : "";
        window.location.href = `${BASE}/terminal/${encodeURIComponent(f.name)}?hosts=${encodeURIComponent(list)}${ro}`;
      });

      actions.appendChild(openAll);
      actions.appendChild(openSub);
      card.appendChild(actions);
      el.appendChild(card);
    }
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
  }

  /**
   * Find the longest common dot-separated domain suffix across >=2 hostnames
   * (e.g. ".greece.seerc.internal") while keeping at least 1 leading label per host.
   */
  function computeCommonDomainSuffix(names) {
    if (!names || names.length < 2) return "";
    const split = names.map((n) => String(n || "").split("."));
    if (split.some((parts) => parts.length < 2)) return "";
    const minExtra = Math.min(...split.map((p) => p.length - 1));
    if (minExtra < 1) return "";
    const common = [];
    for (let i = 1; i <= minExtra; i++) {
      const seg = split[0][split[0].length - i];
      if (seg && split.every((p) => p[p.length - i] === seg)) {
        common.unshift(seg);
      } else {
        break;
      }
    }
    return common.length ? "." + common.join(".") : "";
  }

  function shortAlias(alias, suffix = state.commonDomainSuffix) {
    if (!alias || !suffix) return alias || "";
    if (alias.endsWith(suffix) && alias.length > suffix.length) {
      return alias.slice(0, alias.length - suffix.length);
    }
    return alias;
  }

  function applyReadOnlyUi() {
    const ro = state.readOnly;
    document.getElementById("wall-view").classList.toggle("is-readonly", ro);
    document.getElementById("hud-readonly-badge").classList.toggle("hidden", !ro);
    const disableIds = [
      "hud-scope-btn",
      "hud-reconnect-btn",
      "hud-clear-btn",
      "hud-diff-btn",
      "hud-norm-btn",
      "hud-next-problem-btn",
      "page-prev",
      "page-next",
      "sidebar-invert-btn",
      "sidebar-reset-btn",
      "group-target-all",
    ];
    for (const id of disableIds) {
      const el = document.getElementById(id);
      if (el) el.disabled = ro;
    }
    document.querySelectorAll(".seg-btn[data-view], .filter-pill[data-filter]").forEach((el) => {
      el.disabled = ro;
    });
  }

  // ==================== TERMINAL WALL ====================
  function initWall() {
    document.getElementById("hud-fleet-name").textContent = state.fleet;
    applyReadOnlyUi();
    wireHudEvents();
    wireSidebarEvents();
    wireModals();
    wireGlobalKeyboardAndClipboard();
    window.addEventListener("mouseup", () => {
      if (state.selection && state.selection.dragging) {
        state.selection.dragging = false;
        const s = state.selection;
        if (s.anchorCol === s.focusCol && s.anchorRow === s.focusRow) {
          state.selection = null;
          if (state.frame) renderAllCanvases();
        }
      }
    });
    window.addEventListener("resize", () => {
      sendViewport();
      if (state.frame) renderAllCanvases();
    });
    const wallEl = document.getElementById("pane-wall");
    if (wallEl && typeof ResizeObserver !== "undefined") {
      let resizeRaf = 0;
      const ro = new ResizeObserver(() => {
        if (resizeRaf) return;
        resizeRaf = requestAnimationFrame(() => {
          resizeRaf = 0;
          sendViewport();
          if (state.frame) renderAllCanvases();
        });
      });
      ro.observe(wallEl);
    }
    connectWs();
  }

  function wsSend(obj) {
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify(obj));
    }
  }

  function sendViewport() {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
    if (state.readOnly) return;
    const wallEl = document.getElementById("pane-wall");
    const rect = wallEl ? wallEl.getBoundingClientRect() : null;
    const msg = {
      type: "viewport",
      width: window.innerWidth,
      height: window.innerHeight,
      cell_w: state.cellW,
      cell_h: state.cellH,
    };
    if (rect && rect.width > 16 && rect.height > 16) {
      msg.wall_width = rect.width;
      msg.wall_height = rect.height;
    }
    wsSend(msg);
  }

  function connectWs() {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const params = new URLSearchParams();
    if (state.hostsParam) params.set("hosts", state.hostsParam);
    if (state.readOnly) params.set("readonly", "1");
    const qs = params.toString();
    const url = `${proto}//${window.location.host}${BASE}/ws/${encodeURIComponent(state.fleet)}${qs ? "?" + qs : ""}`;

    const banner = document.getElementById("conn-banner");
    const ws = new WebSocket(url);
    state.ws = ws;

    ws.addEventListener("open", () => {
      state.reconnectDelayMs = 500;
      banner.classList.add("hidden");
      sendViewport();
    });

    ws.addEventListener("message", (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      handleServerMsg(msg);
    });

    ws.addEventListener("close", (ev) => {
      if (state.ws !== ws) return;
      banner.textContent = `Disconnected (code ${ev.code}) — reconnecting to persistent session...`;
      banner.classList.remove("hidden");
      clearTimeout(state.reconnectTimer);
      const delay = state.reconnectDelayMs;
      state.reconnectDelayMs = Math.min(5000, Math.round(state.reconnectDelayMs * 1.6));
      state.reconnectTimer = setTimeout(connectWs, delay);
    });

    ws.addEventListener("error", () => {
      // close handler triggers reconnect
    });
  }

  function handleServerMsg(msg) {
    switch (msg.type) {
      case "hello":
        state.hello = msg;
        state.readOnly = Boolean(msg.read_only);
        document.getElementById("hud-fleet-name").textContent = msg.room_id || msg.fleet;
        applyReadOnlyUi();
        sendViewport();
        break;
      case "frame":
        state.frame = msg;
        renderFrame(msg);
        break;
      case "launcher_results":
        renderPaletteItems(msg.items || []);
        break;
      case "search_results":
        renderSearchResults(msg.matches || []);
        break;
      case "toast":
        showToast(msg.message, msg.level || "info");
        break;
      case "error":
        showToast(msg.message, "error");
        break;
      case "pong":
        break;
    }
  }

  // ==================== HUD & MODALS ====================
  function toggleSidebar() {
    const currentlyShown = isSidebarVisible(state.frame);
    state.sidebarOpen = !currentlyShown;
    state.lastSidebarSig = "";
    if (state.frame) {
      renderFrame(state.frame);
    }
    sendViewport();
  }

  function isSidebarVisible(frame) {
    if (!frame) return Boolean(state.sidebarOpen);
    if (frame.zoomed != null) return false;
    if (state.sidebarOpen !== null) return state.sidebarOpen;
    return frame.view_mode === "focus";
  }

  function jumpToNextProblem() {
    if (!state.frame || state.readOnly) return;
    const problems = state.frame.sessions.filter(
      (s) => (s.exit_code != null && s.exit_code !== 0) || s.waiting_password || s.is_outlier || s.state === "disconnected"
    );
    if (!problems.length) {
      showToast("No problem hosts found");
      return;
    }
    state.problemJumpIdx = (state.problemJumpIdx + 1) % problems.length;
    const target = problems[state.problemJumpIdx];
    wsSend({ type: "focus", session_id: target.id });
    showToast(`Focused ${shortAlias(target.alias)} (${state.problemJumpIdx + 1}/${problems.length})`);
  }

  function wireHudEvents() {
    document.getElementById("hud-sidebar-btn").addEventListener("click", toggleSidebar);
    document.getElementById("hud-next-problem-btn").addEventListener("click", jumpToNextProblem);

    document.querySelectorAll(".seg-btn[data-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        wsSend({ type: "set_view_mode", mode: btn.dataset.view });
      });
    });

    document.getElementById("hud-scope-btn").addEventListener("click", () => {
      wsSend({ type: "set_scope", scope: { kind: "cycle" } });
    });

    document.querySelectorAll(".filter-pill[data-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        wsSend({ type: "apply_filter", filter: btn.dataset.filter });
      });
    });

    document.getElementById("hud-diff-btn").addEventListener("click", () => {
      wsSend({ type: "toggle_diff" });
    });
    document.getElementById("hud-norm-btn").addEventListener("click", () => {
      wsSend({ type: "toggle_normalize" });
    });
    document.getElementById("page-prev").addEventListener("click", () => {
      wsSend({ type: "step_page", delta: -1 });
    });
    document.getElementById("page-next").addEventListener("click", () => {
      wsSend({ type: "step_page", delta: 1 });
    });
    document.getElementById("hud-clear-btn").addEventListener("click", () => {
      wsSend({ type: "clear_screen" });
    });
    document.getElementById("hud-reconnect-btn").addEventListener("click", () => {
      wsSend({ type: "reconnect", session_id: null, force: false });
    });
    document.getElementById("hud-search-btn").addEventListener("click", () => toggleSearch(true));
    document.getElementById("hud-palette-btn").addEventListener("click", () => openPalette());
    document.getElementById("hud-font-dec").addEventListener("click", () => adjustFontSize(-1));
    document.getElementById("hud-font-inc").addEventListener("click", () => adjustFontSize(1));
    document.getElementById("hud-theme-btn").addEventListener("click", toggleTheme);
    document.getElementById("hud-help-btn").addEventListener("click", () => toggleHelp(true));
  }

  function wireSidebarEvents() {
    document.querySelectorAll(".sidebar-mode-seg .seg-btn[data-sbmode]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.sbmode === state.sidebarMode);
      btn.addEventListener("click", () => {
        state.sidebarMode = btn.dataset.sbmode;
        localStorage.setItem("webssh_sidebar_mode", state.sidebarMode);
        document.querySelectorAll(".sidebar-mode-seg .seg-btn[data-sbmode]").forEach((b) => {
          b.classList.toggle("active", b.dataset.sbmode === state.sidebarMode);
        });
        state.lastSidebarSig = "";
        if (state.frame) renderFilmstrip(document.getElementById("filmstrip"), state.frame);
      });
    });

    const searchInput = document.getElementById("sidebar-search");
    searchInput.addEventListener("input", () => {
      state.sidebarSearch = searchInput.value.trim().toLowerCase();
      state.lastSidebarSig = "";
      if (state.frame) renderFilmstrip(document.getElementById("filmstrip"), state.frame);
    });
    searchInput.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        searchInput.value = "";
        state.sidebarSearch = "";
        searchInput.blur();
        state.lastSidebarSig = "";
        if (state.frame) renderFilmstrip(document.getElementById("filmstrip"), state.frame);
      }
    });

    document.getElementById("sidebar-invert-btn").addEventListener("click", () => {
      if (!state.frame || state.readOnly) return;
      const inverted = state.frame.sessions.filter((s) => !s.is_targeted).map((s) => s.id);
      wsSend({ type: "set_scope", scope: { kind: "subset", ids: inverted } });
    });

    document.getElementById("sidebar-reset-btn").addEventListener("click", () => {
      if (state.readOnly) return;
      wsSend({ type: "set_scope", scope: { kind: "all" } });
    });
  }

  function wireModals() {
    // Command Palette
    const palModal = document.getElementById("palette-modal");
    const palInput = document.getElementById("palette-input");
    palModal.addEventListener("click", (e) => {
      if (e.target === palModal) closePalette();
    });
    palInput.addEventListener("input", () => {
      wsSend({ type: "launcher_query", query: palInput.value });
    });
    palInput.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closePalette();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        if (state.paletteItems.length) {
          state.paletteIndex = (state.paletteIndex + 1) % state.paletteItems.length;
          highlightPaletteRow();
        }
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        if (state.paletteItems.length) {
          state.paletteIndex = (state.paletteIndex - 1 + state.paletteItems.length) % state.paletteItems.length;
          highlightPaletteRow();
        }
      } else if (e.key === "Enter") {
        e.preventDefault();
        const chosen = state.paletteItems[state.paletteIndex];
        if (chosen) executePaletteItem(chosen);
      }
    });

    // Search Bar
    const searchInput = document.getElementById("search-input");
    document.getElementById("search-close").addEventListener("click", () => toggleSearch(false));
    searchInput.addEventListener("input", () => {
      wsSend({ type: "search_query", query: searchInput.value });
    });
    searchInput.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        toggleSearch(false);
      }
    });

    // Host Key Modal
    document.getElementById("hk-trust-save").addEventListener("click", () => sendHostKeyReply("trust_and_save"));
    document.getElementById("hk-trust-once").addEventListener("click", () => sendHostKeyReply("trust_once"));
    document.getElementById("hk-reject").addEventListener("click", () => sendHostKeyReply("reject"));
    document.getElementById("hk-select-all").addEventListener("change", (e) => {
      const checked = e.target.checked;
      state.selectedHostKeyIds.clear();
      if (checked) {
        for (const ch of state.pendingHostKeys) state.selectedHostKeyIds.add(ch.challenge_id);
      }
      state.lastHostKeySig = "";
      if (state.frame) syncHostKeyModal(state.frame.pending_host_keys);
    });

    // Merge Group Members Modal
    const groupModal = document.getElementById("group-modal");
    const groupSearch = document.getElementById("group-member-search");
    document.getElementById("group-modal-close").addEventListener("click", closeGroupModal);
    groupModal.addEventListener("click", (e) => {
      if (e.target === groupModal) closeGroupModal();
    });
    groupSearch.addEventListener("input", () => renderGroupMemberList());
    groupSearch.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeGroupModal();
      }
    });
    document.getElementById("group-target-all").addEventListener("click", () => {
      if (state.readOnly || !state.groupModalMemberIds.length) return;
      wsSend({ type: "set_scope", scope: { kind: "subset", ids: state.groupModalMemberIds } });
      showToast(`Targeted ${state.groupModalMemberIds.length} host(s) in group`);
      closeGroupModal();
    });

    // Help Modal
    const helpModal = document.getElementById("help-modal");
    document.getElementById("help-close").addEventListener("click", () => toggleHelp(false));
    helpModal.addEventListener("click", (e) => {
      if (e.target === helpModal) toggleHelp(false);
    });
  }

  function openPalette() {
    state.paletteOpen = true;
    const modal = document.getElementById("palette-modal");
    const input = document.getElementById("palette-input");
    modal.classList.remove("hidden");
    input.value = "";
    input.focus();
    wsSend({ type: "launcher_query", query: "" });
  }

  function closePalette() {
    state.paletteOpen = false;
    document.getElementById("palette-modal").classList.add("hidden");
  }

  function renderPaletteItems(items) {
    state.paletteItems = items;
    state.paletteIndex = 0;
    const list = document.getElementById("palette-list");
    list.innerHTML = "";
    if (!items.length) {
      list.innerHTML = `<div class="muted" style="padding:10px">No matches</div>`;
      return;
    }
    items.forEach((item, idx) => {
      const row = document.createElement("div");
      row.className = "palette-item" + (idx === 0 ? " selected" : "");
      row.innerHTML = `
        <span>${escapeHtml(item.label)}</span>
        <span class="muted">${escapeHtml(item.detail)}</span>
      `;
      row.addEventListener("click", () => executePaletteItem(item));
      list.appendChild(row);
    });
  }

  function highlightPaletteRow() {
    const rows = document.querySelectorAll("#palette-list .palette-item");
    rows.forEach((r, i) => {
      r.classList.toggle("selected", i === state.paletteIndex);
      if (i === state.paletteIndex) r.scrollIntoView({ block: "nearest" });
    });
  }

  function executePaletteItem(item) {
    closePalette();
    switch (item.kind) {
      case "focus":
        wsSend({ type: "focus", session_id: item.session_id });
        break;
      case "target":
        wsSend({ type: "set_scope", scope: { kind: "subset", ids: item.session_ids || [] } });
        break;
      case "toggle_diff":
        wsSend({ type: "toggle_diff" });
        break;
      case "toggle_normalize":
        wsSend({ type: "toggle_normalize" });
        break;
      case "toggle_theme":
        toggleTheme();
        break;
      case "reconnect_targets":
        wsSend({ type: "reconnect", session_id: null, force: false });
        break;
      case "force_reconnect_focused":
        if (state.frame && state.frame.focused != null) {
          wsSend({ type: "reconnect", session_id: state.frame.focused, force: true });
        }
        break;
      case "close_focused":
        if (state.frame && state.frame.focused != null) {
          wsSend({ type: "close_pane", session_id: state.frame.focused });
        }
        break;
      case "connect_host":
        if (item.host) wsSend({ type: "connect_host", target: item.host });
        break;
      case "show_help":
        toggleHelp(true);
        break;
    }
  }

  function toggleSearch(open) {
    state.searchOpen = open;
    const bar = document.getElementById("search-bar");
    bar.classList.toggle("hidden", !open);
    if (open) {
      const input = document.getElementById("search-input");
      input.focus();
      input.select();
    } else {
      document.getElementById("search-results").innerHTML = "";
      document.getElementById("search-summary").textContent = "";
    }
    sendViewport();
  }

  function renderSearchResults(matches) {
    const sum = document.getElementById("search-summary");
    const box = document.getElementById("search-results");
    box.innerHTML = "";
    const totalHits = matches.reduce((a, m) => a + m.match_count, 0);
    sum.textContent = matches.length ? `${totalHits} hit(s) in ${matches.length} host(s)` : "No matches";
    for (const m of matches) {
      const btn = document.createElement("button");
      btn.className = "btn btn-sm";
      btn.textContent = `${shortAlias(m.host_alias)} (${m.match_count})`;
      btn.title = `${m.host_alias}\n` + m.sample_lines.map(([ln, txt]) => `L${ln + 1}: ${txt}`).join("\n");
      btn.addEventListener("click", () => {
        wsSend({ type: "focus", session_id: m.session_id });
      });
      box.appendChild(btn);
    }
  }

  function toggleHelp(open) {
    state.helpOpen = open;
    document.getElementById("help-modal").classList.toggle("hidden", !open);
  }

  function openGroupModal(memberIds) {
    state.groupModalOpen = true;
    state.groupModalMemberIds = memberIds.slice();
    const modal = document.getElementById("group-modal");
    const input = document.getElementById("group-member-search");
    document.getElementById("group-modal-title").textContent = `Merged Group (${memberIds.length} hosts)`;
    document.getElementById("group-modal-sub").textContent = state.commonDomainSuffix
      ? `Common suffix stripped: ${state.commonDomainSuffix}`
      : "Identical normalized terminal output";
    document.getElementById("group-target-all").disabled = state.readOnly;
    input.value = "";
    renderGroupMemberList();
    modal.classList.remove("hidden");
    input.focus();
  }

  function closeGroupModal() {
    state.groupModalOpen = false;
    document.getElementById("group-modal").classList.add("hidden");
  }

  function renderGroupMemberList() {
    const list = document.getElementById("group-member-list");
    list.innerHTML = "";
    if (!state.frame) return;
    const metaById = new Map(state.frame.sessions.map((s) => [s.id, s]));
    const q = (document.getElementById("group-member-search").value || "").trim().toLowerCase();
    const members = state.groupModalMemberIds
      .map((id) => metaById.get(id))
      .filter((m) => {
        if (!m) return false;
        if (!q) return true;
        return m.alias.toLowerCase().includes(q)
          || shortAlias(m.alias).toLowerCase().includes(q)
          || (m.hostname || "").toLowerCase().includes(q)
          || (m.tags || []).some((t) => ("@" + t.toLowerCase()).includes(q));
      });

    if (!members.length) {
      list.innerHTML = `<div class="muted" style="padding:10px">No matching hosts in group</div>`;
      return;
    }

    for (const m of members) {
      const row = document.createElement("div");
      row.className = "group-member-row";
      row.title = `${m.alias} (${m.user}@${m.hostname}:${m.port})`;
      row.innerHTML = `
        <span class="group-member-name">${escapeHtml(shortAlias(m.alias))}</span>
        <span class="group-member-acts">
          <button type="button" class="btn btn-xs gm-focus" ${state.readOnly ? "disabled" : ""}>Focus</button>
          <button type="button" class="btn btn-xs gm-excl" ${state.readOnly ? "disabled" : ""}>Exclude</button>
        </span>
      `;
      row.querySelector(".gm-focus").addEventListener("click", () => {
        wsSend({ type: "focus", session_id: m.id });
        wsSend({ type: "set_view_mode", mode: "focus" });
        closeGroupModal();
      });
      row.querySelector(".gm-excl").addEventListener("click", () => {
        const remaining = state.frame.sessions.filter((s) => s.id !== m.id).map((s) => s.id);
        wsSend({ type: "set_scope", scope: { kind: "subset", ids: remaining } });
        showToast(`Excluded ${shortAlias(m.alias)} from broadcast`);
        closeGroupModal();
      });
      list.appendChild(row);
    }
  }

  function syncHostKeyModal(pending) {
    const modal = document.getElementById("hostkey-modal");
    if (!pending || !pending.length) {
      state.activeHostKeyId = null;
      state.pendingHostKeys = [];
      state.selectedHostKeyIds.clear();
      state.lastHostKeySig = "";
      modal.classList.add("hidden");
      return;
    }

    const sig = pending.map((c) => `${c.challenge_id}:${c.host}:${c.port}`).join("|")
      + `::${Array.from(state.selectedHostKeyIds).sort((a, b) => a - b).join(",")}`;
    state.pendingHostKeys = pending;
    state.activeHostKeyId = pending[0].challenge_id;

    // Auto-select any newly arrived challenges
    for (const ch of pending) {
      if (!state.lastHostKeySig.includes(`${ch.challenge_id}:`)) {
        state.selectedHostKeyIds.add(ch.challenge_id);
      }
    }
    // Prune resolved IDs
    const liveIds = new Set(pending.map((c) => c.challenge_id));
    for (const id of Array.from(state.selectedHostKeyIds)) {
      if (!liveIds.has(id)) state.selectedHostKeyIds.delete(id);
    }

    const isBatch = pending.length > 1;
    const countPill = document.getElementById("hk-pending-count");
    const selAllWrap = document.getElementById("hk-select-all-wrap");
    const singleBox = document.getElementById("hk-single-details");
    const batchBox = document.getElementById("hk-batch-list");

    countPill.classList.toggle("hidden", !isBatch);
    selAllWrap.classList.toggle("hidden", !isBatch);
    singleBox.classList.toggle("hidden", isBatch);
    batchBox.classList.toggle("hidden", !isBatch);

    if (isBatch) {
      countPill.textContent = `${pending.length} pending`;
      const selCount = state.selectedHostKeyIds.size;
      document.getElementById("hk-select-all").checked = selCount === pending.length;
      document.getElementById("hk-trust-save").textContent = `Trust & Save (${selCount})`;
      document.getElementById("hk-trust-once").textContent = `Trust Once (${selCount})`;
      document.getElementById("hk-reject").textContent = `Reject (${selCount})`;

      if (sig !== state.lastHostKeySig) {
        batchBox.innerHTML = "";
        for (const ch of pending) {
          const row = document.createElement("label");
          row.className = "hk-batch-row";
          const checked = state.selectedHostKeyIds.has(ch.challenge_id);
          row.innerHTML = `
            <span class="hk-batch-left">
              <input type="checkbox" ${checked ? "checked" : ""} ${state.readOnly ? "disabled" : ""} />
              <span class="hk-batch-host">${escapeHtml(shortAlias(ch.host))}:${ch.port}</span>
            </span>
            <code class="hk-batch-fp" title="${escapeHtml(ch.fingerprint)}">${escapeHtml(ch.fingerprint)}</code>
          `;
          row.querySelector("input").addEventListener("change", (e) => {
            if (e.target.checked) state.selectedHostKeyIds.add(ch.challenge_id);
            else state.selectedHostKeyIds.delete(ch.challenge_id);
            state.lastHostKeySig = "";
            syncHostKeyModal(state.pendingHostKeys);
          });
          batchBox.appendChild(row);
        }
      }
    } else {
      const ch = pending[0];
      document.getElementById("hk-host").textContent = `${ch.host}:${ch.port}`;
      document.getElementById("hk-fp").textContent = ch.fingerprint;
      document.getElementById("hk-trust-save").textContent = "Trust & Save";
      document.getElementById("hk-trust-once").textContent = "Trust Once";
      document.getElementById("hk-reject").textContent = "Reject";
    }

    state.lastHostKeySig = pending.map((c) => `${c.challenge_id}:${c.host}:${c.port}`).join("|")
      + `::${Array.from(state.selectedHostKeyIds).sort((a, b) => a - b).join(",")}`;

    document.getElementById("hk-ro-note").classList.toggle("hidden", !state.readOnly);
    const noSel = isBatch && state.selectedHostKeyIds.size === 0;
    ["hk-trust-save", "hk-trust-once", "hk-reject"].forEach((id) => {
      document.getElementById(id).disabled = state.readOnly || noSel;
    });
    modal.classList.remove("hidden");
  }

  function sendHostKeyReply(decision) {
    if (state.readOnly || !state.pendingHostKeys.length) return;
    const ids = state.pendingHostKeys.length > 1
      ? Array.from(state.selectedHostKeyIds)
      : [state.pendingHostKeys[0].challenge_id];
    for (const id of ids) {
      wsSend({
        type: "host_key_reply",
        challenge_id: id,
        decision,
      });
    }
  }

  // ==================== FRAME RENDERING ====================
  function renderFrame(frame) {
    state.commonDomainSuffix = computeCommonDomainSuffix(frame.sessions.map((s) => s.alias));

    // 1. Update HUD
    document.getElementById("hud-clients").textContent = `${frame.clients} admin${frame.clients === 1 ? "" : "s"}`;
    document.querySelectorAll(".seg-btn[data-view]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === frame.view_mode);
    });

    const scopeBtn = document.getElementById("hud-scope-btn");
    const stripe = document.getElementById("broadcast-stripe");
    const total = frame.sessions.length;
    scopeBtn.className = "pill scope-pill";
    stripe.className = "broadcast-stripe";
    if (frame.scope.kind === "all") {
      scopeBtn.textContent = `ALL (${total})`;
      scopeBtn.classList.add("scope-all");
      if (total > 1) stripe.classList.add("scope-all");
    } else if (frame.scope.kind === "subset") {
      const k = (frame.scope.ids || []).length;
      if (k === 0) {
        scopeBtn.textContent = `SUBSET (0/${total}) — EMPTY`;
        scopeBtn.classList.add("scope-subset-empty");
      } else {
        scopeBtn.textContent = `SUBSET (${k}/${total})`;
        scopeBtn.classList.add("scope-subset");
        if (k > 1) stripe.classList.add("scope-subset");
      }
    } else {
      scopeBtn.textContent = "SINGLE";
      scopeBtn.classList.add("scope-single");
      stripe.classList.add("scope-single");
    }

    const fc = frame.filter_counts || { outliers: 0, failed: 0, disconnected: 0, waiting: 0 };
    updateFilterPill("filter-outliers", fc.outliers);
    updateFilterPill("filter-failed", fc.failed);
    updateFilterPill("filter-disconnected", fc.disconnected);
    updateFilterPill("filter-waiting", fc.waiting);
    const totalProblems = fc.outliers + fc.failed + fc.disconnected + fc.waiting;
    document.getElementById("hud-next-problem-btn").classList.toggle("hidden", totalProblems === 0 || state.readOnly);

    document.getElementById("hud-diff-btn").classList.toggle("active", frame.show_diff);
    document.getElementById("hud-norm-btn").classList.toggle("active", frame.normalize_diff);

    const pag = document.getElementById("hud-pagination");
    if (frame.total_pages > 1) {
      pag.classList.remove("hidden");
      document.getElementById("page-label").textContent = `${frame.current_page + 1}/${frame.total_pages}`;
    } else {
      pag.classList.add("hidden");
    }

    // 2. Host key prompt modal
    syncHostKeyModal(frame.pending_host_keys);

    // 3. Collapsible Host Sidebar (available in Grid, Focus, and Merge!)
    const filmEl = document.getElementById("filmstrip");
    const showSidebar = isSidebarVisible(frame);
    filmEl.classList.toggle("hidden", !showSidebar);
    document.getElementById("hud-sidebar-btn").classList.toggle("btn-primary", showSidebar);
    if (showSidebar) {
      renderFilmstrip(filmEl, frame);
    }

    // 4. Visible Pane Wall
    renderPaneWall(frame);
  }

  function updateFilterPill(id, count) {
    const el = document.getElementById(id);
    el.querySelector(".cnt").textContent = String(count);
    el.classList.toggle("has-hits", count > 0);
  }

  function sessionPriority(s) {
    if (s.exit_code != null && s.exit_code !== 0) return 0;
    if (s.waiting_password) return 1;
    if (s.is_outlier || s.diff_rows > 0) return 2;
    if (s.state === "disconnected") return 3;
    return 4;
  }

  function heatClassFor(s) {
    if (s.exit_code != null && s.exit_code !== 0) return "heat-failed";
    if (s.waiting_password) return "heat-waiting";
    if (s.is_outlier || s.diff_rows > 0) return "heat-outlier";
    if (s.state === "disconnected") return "heat-disconnected";
    if (s.state === "streaming") return "heat-streaming";
    return "heat-ok";
  }

  function renderFilmstrip(filmEl, frame) {
    const sig = [
      state.sidebarMode,
      state.sidebarSearch,
      state.sidebarTag,
      state.commonDomainSuffix,
      frame.focused,
      frame.scope.kind,
      state.readOnly ? "ro" : "rw",
      frame.sessions.map((s) => `${s.id}:${s.state}:${s.exit_code ?? ""}:${s.waiting_password ? 1 : 0}:${s.diff_rows}:${s.is_outlier ? 1 : 0}:${s.is_targeted ? 1 : 0}`).join(","),
    ].join("|");
    if (sig === state.lastSidebarSig) return;
    state.lastSidebarSig = sig;

    // Update tag filter pills
    const tagsEl = document.getElementById("sidebar-tags");
    const allTags = Array.from(new Set(frame.sessions.flatMap((s) => s.tags || []))).filter((t) => t !== "local").sort();
    if (allTags.length) {
      tagsEl.classList.remove("hidden");
      tagsEl.innerHTML = "";
      const makeTagChip = (label, val) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "sidebar-tag-chip" + (state.sidebarTag === val ? " active" : "");
        b.textContent = label;
        b.addEventListener("click", () => {
          state.sidebarTag = val;
          state.lastSidebarSig = "";
          renderFilmstrip(filmEl, frame);
        });
        tagsEl.appendChild(b);
      };
      makeTagChip("all", "");
      for (const t of allTags) makeTagChip(`@${t}`, t);
    } else {
      tagsEl.classList.add("hidden");
    }

    const q = state.sidebarSearch;
    const filtered = frame.sessions.filter((s) => {
      if (state.sidebarTag && !(s.tags || []).includes(state.sidebarTag)) return false;
      if (!q) return true;
      return s.alias.toLowerCase().includes(q)
        || shortAlias(s.alias).toLowerCase().includes(q)
        || (s.hostname || "").toLowerCase().includes(q)
        || (s.tags || []).some((t) => ("@" + t.toLowerCase()).includes(q));
    });

    document.getElementById("sidebar-count").textContent = filtered.length === frame.sessions.length
      ? `(${frame.sessions.length})`
      : `(${filtered.length}/${frame.sessions.length})`;

    const body = document.getElementById("filmstrip-body");
    const prevScroll = body.scrollTop;
    body.innerHTML = "";

    if (!filtered.length) {
      body.innerHTML = `<div class="muted" style="padding:8px;font-size:11.5px">No matching hosts</div>`;
      return;
    }

    if (state.sidebarMode === "heatmap") {
      const grid = document.createElement("div");
      grid.className = "heat-grid";
      for (const s of filtered) {
        const cell = document.createElement("button");
        cell.type = "button";
        cell.className = `heat-cell ${heatClassFor(s)}`;
        if (frame.focused === s.id) cell.classList.add("focused");
        if (s.is_targeted && frame.scope.kind === "subset") cell.classList.add("targeted");
        const extra = [
          s.state,
          s.exit_code != null ? `exit ${s.exit_code}` : "",
          s.waiting_password ? "PW" : "",
          s.diff_rows > 0 ? `Δ${s.diff_rows}` : "",
        ].filter(Boolean).join(" · ");
        cell.title = `${s.alias} (${s.user}@${s.hostname}) · ${extra}`;
        cell.addEventListener("click", (e) => {
          if (state.readOnly) return;
          if (e.ctrlKey || e.metaKey) {
            wsSend({ type: "set_scope", scope: { kind: "toggle_subset", ids: [s.id] } });
          } else {
            wsSend({ type: "focus", session_id: s.id });
          }
        });
        grid.appendChild(cell);
      }
      body.appendChild(grid);
    } else {
      // Status-sorted list: problems pinned to top
      const sorted = filtered.slice().sort((a, b) => sessionPriority(a) - sessionPriority(b) || a.id - b.id);
      for (const s of sorted) {
        const row = document.createElement("div");
        row.className = "film-item";
        row.title = `${s.alias} (${s.user}@${s.hostname}:${s.port}) · ${s.state}`;
        if (frame.focused === s.id) row.classList.add("focused");
        if (s.is_targeted && !state.readOnly) {
          row.classList.add(frame.scope.kind === "all" ? "targeted-all" : "targeted");
        }
        const badges = [];
        if (s.waiting_password) badges.push(`<span class="badge badge-pw">PW</span>`);
        if (s.exit_code != null) {
          badges.push(
            s.exit_code === 0
              ? `<span class="badge badge-ok">0</span>`
              : `<span class="badge badge-err">${s.exit_code}</span>`
          );
        }
        if (s.diff_rows > 0) badges.push(`<span class="badge badge-diff">&Delta;${s.diff_rows}</span>`);
        row.innerHTML = `
          <div class="film-main">
            <span class="status-dot status-${s.state}"></span>
            <span class="film-name">${escapeHtml(shortAlias(s.alias))}</span>
          </div>
          <div class="film-badges">${badges.join("")}</div>
        `;
        row.addEventListener("click", (e) => {
          if (state.readOnly) return;
          if (e.ctrlKey || e.metaKey) {
            wsSend({ type: "set_scope", scope: { kind: "toggle_subset", ids: [s.id] } });
          } else {
            wsSend({ type: "focus", session_id: s.id });
          }
        });
        body.appendChild(row);
      }
    }
    body.scrollTop = prevScroll;
  }

  function renderPaneWall(frame) {
    const wall = document.getElementById("pane-wall");
    const metaById = new Map(frame.sessions.map((s) => [s.id, s]));

    const gridKey = `${frame.layout_cols}x${frame.layout_rows}:${frame.panes.map((p) => p.session_id).join(",")}`;
    if (gridKey !== state.lastGridKey) {
      state.lastGridKey = gridKey;
      wall.style.gridTemplateColumns = `repeat(${Math.max(1, frame.layout_cols)}, minmax(0, 1fr))`;
      wall.style.gridTemplateRows = `repeat(${Math.max(1, frame.layout_rows)}, minmax(0, 1fr))`;
      wall.innerHTML = "";
      state.paneNodes.clear();

      for (const pane of frame.panes) {
        const card = createPaneCard(pane.session_id);
        wall.appendChild(card.root);
        state.paneNodes.set(pane.session_id, card);
      }
    }

    for (const pane of frame.panes) {
      const card = state.paneNodes.get(pane.session_id);
      const meta = metaById.get(pane.session_id);
      if (!card || !meta) continue;
      updatePaneCard(card, pane, meta, frame, metaById);
      drawPaneCanvas(card.canvas, pane, meta, frame);
    }
  }

  function createPaneCard(sessionId) {
    const root = document.createElement("section");
    root.className = "pane-card";
    root.dataset.sessionId = String(sessionId);

    const header = document.createElement("div");
    header.className = "pane-header";
    header.innerHTML = `
      <div class="pane-header-left">
        <span class="status-dot"></span>
        <span class="pane-alias"></span>
        <span class="pane-host-sub"></span>
      </div>
      <div class="pane-header-right">
        <span class="badge-slot"></span>
        <button class="pane-act act-zoom" title="Zoom (Alt+Enter)">&#10530;</button>
        <button class="pane-act act-reconnect" title="Reconnect host">&#8635;</button>
        <button class="pane-act act-close" title="Close pane">&times;</button>
      </div>
    `;

    const wrap = document.createElement("div");
    wrap.className = "pane-canvas-wrap";
    const canvas = document.createElement("canvas");
    canvas.className = "pane-canvas";
    wrap.appendChild(canvas);

    root.appendChild(header);
    root.appendChild(wrap);

    // Header clicks: focus or Ctrl+Click subset toggle (for whole Merge group!)
    header.addEventListener("click", (e) => {
      if (e.target.closest(".pane-act") || e.target.closest(".badge-scroll") || e.target.closest(".badge-merge")) return;
      if (state.readOnly) return;
      const paneSnap = getPaneSnap(sessionId);
      const groupIds = paneSnap && paneSnap.group_members && paneSnap.group_members.length
        ? paneSnap.group_members
        : [sessionId];
      if (e.ctrlKey || e.metaKey) {
        wsSend({ type: "set_scope", scope: { kind: "toggle_subset", ids: groupIds } });
      } else {
        wsSend({ type: "focus", session_id: sessionId });
      }
    });

    // Event delegation on badge-slot so 40fps updates never drop click handlers
    header.querySelector(".badge-slot").addEventListener("click", (e) => {
      const mergeBtn = e.target.closest(".badge-merge");
      if (mergeBtn) {
        e.stopPropagation();
        const paneSnap = getPaneSnap(sessionId);
        if (paneSnap && paneSnap.group_members && paneSnap.group_members.length > 1) {
          openGroupModal(paneSnap.group_members);
        }
        return;
      }
      const sbBtn = e.target.closest(".badge-scroll");
      if (sbBtn && !state.readOnly) {
        e.stopPropagation();
        wsSend({ type: "scroll", session_id: sessionId, action: { kind: "bottom" } });
      }
    });

    header.querySelector(".act-zoom").addEventListener("click", (e) => {
      e.stopPropagation();
      wsSend({ type: "toggle_zoom", session_id: sessionId });
    });
    header.querySelector(".act-reconnect").addEventListener("click", (e) => {
      e.stopPropagation();
      wsSend({ type: "reconnect", session_id: sessionId, force: true });
    });
    header.querySelector(".act-close").addEventListener("click", (e) => {
      e.stopPropagation();
      wsSend({ type: "close_pane", session_id: sessionId });
    });

    // Canvas mouse interactions: focus, Ctrl+Click subset, drag selection, scrollback wheel
    canvas.addEventListener("mousedown", (e) => {
      if (e.button !== 0) return;
      const paneSnap = getPaneSnap(sessionId);
      const groupIds = paneSnap && paneSnap.group_members && paneSnap.group_members.length
        ? paneSnap.group_members
        : [sessionId];
      if (e.ctrlKey || e.metaKey) {
        e.preventDefault();
        wsSend({ type: "set_scope", scope: { kind: "toggle_subset", ids: groupIds } });
        return;
      }
      wsSend({ type: "focus", session_id: sessionId });
      const cell = eventToCell(canvas, e, paneSnap);
      if (cell) {
        state.selection = {
          sessionId,
          anchorCol: cell.col,
          anchorRow: cell.row,
          focusCol: cell.col,
          focusRow: cell.row,
          dragging: true,
        };
        if (state.frame) renderAllCanvases();
      }
    });

    canvas.addEventListener("mousemove", (e) => {
      if (!state.selection || !state.selection.dragging || state.selection.sessionId !== sessionId) {
        return;
      }
      const paneSnap = getPaneSnap(sessionId);
      const cell = eventToCell(canvas, e, paneSnap);
      if (cell) {
        state.selection.focusCol = cell.col;
        state.selection.focusRow = cell.row;
        if (state.frame) renderAllCanvases();
      }
    });

    wrap.addEventListener("wheel", (e) => {
      e.preventDefault();
      if (state.readOnly) return;
      const lines = e.deltaY < 0 ? -3 : 3;
      wsSend({ type: "scroll", session_id: sessionId, action: { kind: "delta", lines } });
    }, { passive: false });

    return { root, header, wrap, canvas, lastBadgesHtml: "" };
  }

  function updatePaneCard(card, pane, meta, frame, metaById) {
    const isFocused = frame.focused === meta.id || (pane.group_members && pane.group_members.includes(frame.focused));
    const isMerged = pane.group_members && pane.group_members.length > 1;
    const anyTargeted = isMerged
      ? pane.group_members.some((id) => metaById.get(id)?.is_targeted)
      : meta.is_targeted;

    card.root.classList.toggle("focused", isFocused);
    card.root.classList.toggle("merged-stack", isMerged);
    card.root.classList.toggle("targeted-all", !state.readOnly && anyTargeted && frame.scope.kind === "all");
    card.root.classList.toggle("targeted-subset", !state.readOnly && anyTargeted && frame.scope.kind === "subset");

    const dot = card.header.querySelector(".status-dot");
    dot.className = `status-dot status-${meta.state}`;

    const aliasEl = card.header.querySelector(".pane-alias");
    const subEl = card.header.querySelector(".pane-host-sub");
    if (isMerged) {
      const fullNames = pane.group_members.map((id) => metaById.get(id)?.alias || `#${id}`);
      const otherShort = pane.group_members
        .filter((id) => id !== meta.id)
        .map((id) => shortAlias(metaById.get(id)?.alias || `#${id}`));
      const preview = otherShort.slice(0, 2).join(", ");
      const remaining = otherShort.length - 2;
      aliasEl.textContent = shortAlias(meta.alias);
      subEl.textContent = remaining > 0 ? `(+${preview}, +${remaining} more)` : `(+${preview})`;
      const tipPreview = fullNames.slice(0, 12).join(", ") + (fullNames.length > 12 ? `, +${fullNames.length - 12} more` : "");
      card.header.title = `Merged identical group (${fullNames.length}): ${tipPreview} — click ×${fullNames.length} to inspect all`;
    } else {
      aliasEl.textContent = shortAlias(meta.alias);
      subEl.textContent = meta.hostname === "127.0.0.1" && meta.tags.includes("local")
        ? "local"
        : `${meta.user}@${shortAlias(meta.hostname)}`;
      card.header.title = `${meta.alias} (${meta.user}@${meta.hostname}:${meta.port}) · ${meta.state}`;
    }

    const badges = [];
    if (isMerged) {
      badges.push(`<button type="button" class="badge badge-merge" title="Click to inspect all ${pane.group_members.length} hosts in this group">&times;${pane.group_members.length}</button>`);
    }
    if (meta.waiting_password) {
      badges.push(`<span class="badge badge-pw" title="Waiting for password">PW</span>`);
    }
    if (meta.exit_code != null) {
      badges.push(
        meta.exit_code === 0
          ? `<span class="badge badge-ok" title="Last exit code 0">0</span>`
          : `<span class="badge badge-err" title="Last exit code ${meta.exit_code}">${meta.exit_code}</span>`
      );
    }
    if (meta.diff_rows > 0 && frame.show_diff) {
      badges.push(`<span class="badge badge-diff" title="${meta.diff_rows} divergent row(s)">&Delta;${meta.diff_rows}</span>`);
    }
    if (meta.is_scrolled_back) {
      const above = Math.max(0, (meta.scrollbar.total || 0) - (meta.scrollbar.offset || 0) - (meta.scrollbar.len || 0));
      badges.push(`<span class="badge badge-scroll" data-scroll-bottom="${meta.id}" title="Click to jump to bottom">+${above}</span>`);
    }

    const badgesHtml = badges.join(" ");
    if (badgesHtml !== card.lastBadgesHtml) {
      card.lastBadgesHtml = badgesHtml;
      card.header.querySelector(".badge-slot").innerHTML = badgesHtml;
    }
  }

  function renderAllCanvases() {
    if (!state.frame) return;
    const metaById = new Map(state.frame.sessions.map((s) => [s.id, s]));
    for (const pane of state.frame.panes) {
      const card = state.paneNodes.get(pane.session_id);
      const meta = metaById.get(pane.session_id);
      if (card && meta) drawPaneCanvas(card.canvas, pane, meta, state.frame);
    }
  }

  function drawPaneCanvas(canvas, pane, meta, frame) {
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 4 || rect.height < 4) return;
    const dpr = window.devicePixelRatio || 1;
    const targetW = Math.round(rect.width * dpr);
    const targetH = Math.round(rect.height * dpr);
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }

    const ctx = canvas.getContext("2d");
    ctx.save();
    ctx.scale(dpr, dpr);

    const termBg = getCssVar("--term-bg") || "#1a1b26";
    const termFg = getCssVar("--term-fg") || "#c0caf5";
    const diffGutter = getCssVar("--diff-gutter") || "rgba(255,158,100,0.9)";
    const diffRowBg = getCssVar("--diff-row-bg") || "rgba(255,158,100,0.08)";
    const diffTokenBg = getCssVar("--diff-token-bg") || "rgba(255,158,100,0.28)";
    const selectionBg = getCssVar("--selection-bg") || "rgba(122,162,247,0.34)";
    const cursorColor = frame.focused === pane.session_id
      ? (getCssVar("--cursor-focused") || "rgba(122,162,247,0.85)")
      : (getCssVar("--cursor-unfocused") || "rgba(86,95,137,0.42)");

    ctx.fillStyle = termBg;
    ctx.fillRect(0, 0, rect.width, rect.height);

    const cw = state.cellW;
    const ch = state.cellH;
    const gutterPad = 5;
    const rows = pane.rows_runs || [];
    const diffSpans = pane.row_diff_spans || [];
    const sel = normalizedSelection(pane.session_id);

    ctx.textBaseline = "top";
    const baseFont = `${state.fontSize}px ${FONT_STACK}`;

    for (let r = 0; r < rows.length; r++) {
      const y = r * ch;
      if (y > rect.height) break;

      // Inline diff gutter & row tint
      const rSpans = diffSpans[r];
      if (frame.show_diff && rSpans) {
        ctx.fillStyle = diffRowBg;
        ctx.fillRect(0, y, rect.width, ch);
        ctx.fillStyle = diffGutter;
        ctx.fillRect(0, y + 1, 3, Math.max(1, ch - 2));
      }

      const runs = rows[r];
      let col = 0;
      for (let i = 0; i < runs.length; i++) {
        const [text, fgU, bgU, flags] = runs[i];
        const isWide = (flags & 64) !== 0;
        const charCount = isWide ? 2 : Array.from(text).length;
        const x = gutterPad + col * cw;
        const w = charCount * cw;

        // Cell background (only paint if non-default)
        if (bgU !== pane.default_bg) {
          ctx.fillStyle = rgbHex(bgU);
          ctx.fillRect(x, y, w + 0.5, ch);
        }

        // Text
        if ((flags & 32) === 0 && text.trim().length > 0) {
          let fontPrefix = "";
          if (flags & 2) fontPrefix += "italic ";
          if (flags & 1) fontPrefix += "bold ";
          ctx.font = fontPrefix ? `${fontPrefix}${baseFont}` : baseFont;
          ctx.fillStyle = fgU === pane.default_fg ? termFg : rgbHex(fgU);
          if (flags & 4) ctx.globalAlpha = 0.6;
          ctx.fillText(text, x, y + Math.floor((ch - state.fontSize) * 0.45));
          if (flags & 4) ctx.globalAlpha = 1.0;

          if (flags & 8) {
            ctx.fillRect(x, y + ch - 2, w, 1);
          }
          if (flags & 16) {
            ctx.fillRect(x, y + Math.floor(ch / 2), w, 1);
          }
        }
        col += charCount;
      }

      // Inline diff token highlights
      if (frame.show_diff && rSpans && rSpans.length) {
        ctx.fillStyle = diffTokenBg;
        for (const [sc, ec] of rSpans) {
          ctx.fillRect(gutterPad + sc * cw, y, Math.max(1, ec - sc) * cw, ch);
        }
      }

      // Selection overlay
      if (sel && r >= sel.startRow && r <= sel.endRow) {
        const sc = r === sel.startRow ? sel.startCol : 0;
        const ec = r === sel.endRow ? sel.endCol : pane.cols;
        if (ec > sc) {
          ctx.fillStyle = selectionBg;
          ctx.fillRect(gutterPad + sc * cw, y, (ec - sc) * cw, ch);
        }
      }
    }

    // Cursor
    if (pane.cursor && pane.cursor.visible && !meta.is_scrolled_back) {
      const cx = gutterPad + pane.cursor.x * cw;
      const cy = pane.cursor.y * ch;
      ctx.fillStyle = cursorColor;
      ctx.strokeStyle = cursorColor;
      if (pane.cursor.style === "bar") {
        ctx.fillRect(cx, cy, 2, ch);
      } else if (pane.cursor.style === "underline") {
        ctx.fillRect(cx, cy + ch - 2, cw, 2);
      } else if (pane.cursor.style === "hollow" || frame.focused !== pane.session_id) {
        ctx.lineWidth = 1.25;
        ctx.strokeRect(cx + 0.5, cy + 0.5, cw - 1, ch - 1);
      } else {
        ctx.fillRect(cx, cy, cw, ch);
      }
    }

    ctx.restore();
  }

  function getPaneSnap(sessionId) {
    if (!state.frame) return null;
    return state.frame.panes.find((p) => p.session_id === sessionId) || null;
  }

  function eventToCell(canvas, e, paneSnap) {
    if (!paneSnap) return null;
    const rect = canvas.getBoundingClientRect();
    const x = e.clientX - rect.left - 5;
    const y = e.clientY - rect.top;
    const col = Math.max(0, Math.min(paneSnap.cols, Math.floor(x / state.cellW)));
    const row = Math.max(0, Math.min(paneSnap.rows - 1, Math.floor(y / state.cellH)));
    return { col, row };
  }

  function normalizedSelection(sessionId) {
    const s = state.selection;
    if (!s || s.sessionId !== sessionId) return null;
    if (s.anchorRow < s.focusRow || (s.anchorRow === s.focusRow && s.anchorCol <= s.focusCol)) {
      return { startRow: s.anchorRow, startCol: s.anchorCol, endRow: s.focusRow, endCol: s.focusCol };
    }
    return { startRow: s.focusRow, startCol: s.focusCol, endRow: s.anchorRow, endCol: s.anchorCol };
  }

  function extractSelectedText() {
    if (!state.selection || !state.frame) return "";
    const pane = getPaneSnap(state.selection.sessionId);
    const sel = normalizedSelection(state.selection.sessionId);
    if (!pane || !sel) return "";
    const out = [];
    for (let r = sel.startRow; r <= sel.endRow; r++) {
      const runs = pane.rows_runs[r] || [];
      let line = "";
      for (const [txt] of runs) line += txt;
      const chars = Array.from(line);
      const sc = r === sel.startRow ? sel.startCol : 0;
      const ec = r === sel.endRow ? sel.endCol : chars.length;
      out.push(chars.slice(sc, ec).join("").replace(/\s+$/, ""));
    }
    return out.join("\n");
  }

  // ==================== KEYBOARD & CLIPBOARD ====================
  function wireGlobalKeyboardAndClipboard() {
    window.addEventListener("paste", (e) => {
      if (state.paletteOpen || state.searchOpen || state.helpOpen || state.groupModalOpen || state.activeHostKeyId != null) {
        return;
      }
      if (document.activeElement && ["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) {
        return;
      }
      if (state.readOnly) return;
      const text = e.clipboardData ? e.clipboardData.getData("text/plain") : "";
      if (text) {
        e.preventDefault();
        wsSend({ type: "paste", text });
      }
    });

    window.addEventListener("keydown", (e) => {
      // Allow modal & sidebar inputs to handle typing cleanly
      if (state.paletteOpen || state.searchOpen || state.groupModalOpen) return;
      if (document.activeElement && ["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) {
        return;
      }
      if (state.helpOpen) {
        if (e.key === "Escape" || e.key === "F1") {
          e.preventDefault();
          toggleHelp(false);
        }
        return;
      }
      if (state.activeHostKeyId != null) return;

      // Global safe browser shortcuts (Alt+... and F1)
      if (e.key === "F1") {
        e.preventDefault();
        toggleHelp(true);
        return;
      }

      if (e.altKey && !e.ctrlKey && !e.metaKey) {
        const k = e.key.toLowerCase();
        if (k === "1") { e.preventDefault(); wsSend({ type: "set_view_mode", mode: "grid" }); return; }
        if (k === "2") { e.preventDefault(); wsSend({ type: "set_view_mode", mode: "focus" }); return; }
        if (k === "3") { e.preventDefault(); wsSend({ type: "set_view_mode", mode: "merge" }); return; }
        if (k === "enter") { e.preventDefault(); wsSend({ type: "toggle_zoom", session_id: null }); return; }
        if (k === "k") { e.preventDefault(); openPalette(); return; }
        if (k === "h") { e.preventDefault(); toggleSidebar(); return; }
        if (k === "e") { e.preventDefault(); jumpToNextProblem(); return; }
        if (k === "f") { e.preventDefault(); toggleSearch(!state.searchOpen); return; }
        if (k === "d") { e.preventDefault(); wsSend({ type: "toggle_diff" }); return; }
        if (k === "n") { e.preventDefault(); wsSend({ type: "toggle_normalize" }); return; }
        if (k === "b") { e.preventDefault(); wsSend({ type: "set_scope", scope: { kind: "cycle" } }); return; }
        if (k === "r") { e.preventDefault(); wsSend({ type: "reconnect", session_id: null, force: false }); return; }
        if (k === "t") { e.preventDefault(); toggleTheme(); return; }
        if (k === "[") { e.preventDefault(); wsSend({ type: "step_page", delta: -1 }); return; }
        if (k === "]") { e.preventDefault(); wsSend({ type: "step_page", delta: 1 }); return; }
        if (k === "=" || k === "+") { e.preventDefault(); adjustFontSize(1); return; }
        if (k === "-") { e.preventDefault(); adjustFontSize(-1); return; }
        if (e.key === "ArrowLeft") { e.preventDefault(); wsSend({ type: "move_focus", direction: "left" }); return; }
        if (e.key === "ArrowRight") { e.preventDefault(); wsSend({ type: "move_focus", direction: "right" }); return; }
        if (e.key === "ArrowUp") { e.preventDefault(); wsSend({ type: "move_focus", direction: "up" }); return; }
        if (e.key === "ArrowDown") { e.preventDefault(); wsSend({ type: "move_focus", direction: "down" }); return; }
      }

      // Copy / Paste
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === "c") {
        const text = extractSelectedText();
        if (text && navigator.clipboard) {
          e.preventDefault();
          navigator.clipboard.writeText(text).then(() => showToast("Copied selection"));
          state.selection = null;
          renderAllCanvases();
        }
        return;
      }
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === "c" && state.selection) {
        const text = extractSelectedText();
        if (text && navigator.clipboard) {
          e.preventDefault();
          navigator.clipboard.writeText(text).then(() => showToast("Copied selection"));
          state.selection = null;
          renderAllCanvases();
          return;
        }
      }
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === "v") {
        if (navigator.clipboard && navigator.clipboard.readText) {
          e.preventDefault();
          navigator.clipboard.readText().then((txt) => {
            if (txt) wsSend({ type: "paste", text: txt });
          }).catch(() => {});
        }
        return;
      }

      // Do not intercept browser-reserved shortcuts (Ctrl+Shift+W/T/N/Q, Meta+...)
      if (e.metaKey) return;
      if (e.ctrlKey && e.shiftKey && ["w", "t", "n", "q", "i", "j"].includes(e.key.toLowerCase())) {
        return;
      }

      const encoded = encodeTerminalKey(e);
      if (encoded !== null) {
        e.preventDefault();
        if (state.selection) {
          state.selection = null;
          renderAllCanvases();
        }
        wsSend({ type: "input", data: encoded });
      }
    });
  }

  function encodeTerminalKey(e) {
    if (["Shift", "Control", "Alt", "Meta", "CapsLock"].includes(e.key)) return null;

    if (e.ctrlKey && !e.altKey) {
      const k = e.key.toLowerCase();
      if (k.length === 1 && k >= "a" && k <= "z") {
        return String.fromCharCode(k.charCodeAt(0) - 96);
      }
      if (e.key === " " || e.key === "@") return "\x00";
      if (e.key === "[") return "\x1b";
      if (e.key === "\\") return "\x1c";
      if (e.key === "]") return "\x1d";
      if (e.key === "^") return "\x1e";
      if (e.key === "_") return "\x1f";
    }

    switch (e.key) {
      case "Enter": return "\r";
      case "Backspace": return "\x7f";
      case "Tab": return e.shiftKey ? "\x1b[Z" : "\t";
      case "Escape": return "\x1b";
      case "ArrowUp": return "\x1b[A";
      case "ArrowDown": return "\x1b[B";
      case "ArrowRight": return "\x1b[C";
      case "ArrowLeft": return "\x1b[D";
      case "Home": return "\x1b[H";
      case "End": return "\x1b[F";
      case "Insert": return "\x1b[2~";
      case "Delete": return "\x1b[3~";
      case "PageUp": return "\x1b[5~";
      case "PageDown": return "\x1b[6~";
      case "F2": return "\x1bOQ";
      case "F3": return "\x1bOR";
      case "F4": return "\x1bOS";
      case "F5": return "\x1b[15~";
      case "F6": return "\x1b[17~";
      case "F7": return "\x1b[18~";
      case "F8": return "\x1b[19~";
      case "F9": return "\x1b[20~";
      case "F10": return "\x1b[21~";
      case "F11": return "\x1b[23~";
      case "F12": return "\x1b[24~";
      default:
        if (e.key.length === 1 && !e.ctrlKey && !e.metaKey) {
          return e.altKey ? `\x1b${e.key}` : e.key;
        }
        return null;
    }
  }

  document.addEventListener("DOMContentLoaded", route);
})();
