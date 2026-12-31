(function () {
  "use strict";

  const DEFAULT_PROBE_DOMAINS = [
    "google.com",
    "openai.com",
    "anthropic.com",
    "gemini.google.com",
    "youtube.com",
  ];

  const SOURCE_STORAGE_KEY = "blackcloud_connection_source";
  const PROBE_DOMAINS_STORAGE_KEY = "blackcloud_probe_domains";

  function loadProbeDomains() {
    try {
      const raw = window.localStorage.getItem(PROBE_DOMAINS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          return parsed
            .map(function (d) {
              return String(d || "").trim().toLowerCase();
            })
            .filter(Boolean);
        }
      }
    } catch (_) {
      // ignore storage errors
    }
    return DEFAULT_PROBE_DOMAINS.slice();
  }

  function saveProbeDomains(list) {
    try {
      window.localStorage.setItem(PROBE_DOMAINS_STORAGE_KEY, JSON.stringify(list));
    } catch (_) {
      // ignore storage errors
    }
  }

  function normalizeProbeDomain(raw) {
    let d = String(raw || "").trim().toLowerCase();
    d = d.replace(/^https?:\/\//, "");
    d = d.split("/")[0].split("?")[0].split("#")[0];
    d = d.split(":")[0];
    d = d.replace(/\.+$/, "");
    if (!d || d.indexOf(".") === -1 || /\s/.test(d) || !/^[a-z0-9.-]+$/.test(d)) {
      return "";
    }
    return d;
  }

  const state = {
    connected: false,
    connecting: false,
    firewallEnabled: false,
    firewallActive: false,
    firewallSinkhole: false,
    firewallBusy: false,
    systemDNS: true,
    newProfileSystemDNS: true,
    connectionSource: (function () {
      try {
        const saved = window.localStorage.getItem(SOURCE_STORAGE_KEY);
        return saved === "manual" ? "manual" : "account";
      } catch (_) {
        return "account";
      }
    })(),
    profiles: [],
    activeProfileId: "",
    connection: null,
    account: null,
    topDomains: [],
    queryLog: [],
    probeRunId: 0,
    probeRunning: false,
    probeDomains: loadProbeDomains(),
    probeItems: [],
    pollTimer: null,
    toastTimer: null,
    speedChart: {
      maxPoints: 40,
      down: [],
      up: [],
      lastSent: null,
      lastRecv: null,
      lastQueries: null,
      lastTime: 0,
      qps: 0,
    },
  };

  function setConnectionSource(src) {
    state.connectionSource = src === "manual" ? "manual" : "account";
    try {
      window.localStorage.setItem(SOURCE_STORAGE_KEY, state.connectionSource);
    } catch (_) {
      // ignore storage errors
    }
    renderProfiles();
    if (state.account) {
      renderCountryLocations(state.account);
    }
    renderConnection(state.connection);
  }

  function getAccountTarget() {
    const acc = state.account;
    if (!acc || !acc.logged_in) {
      return null;
    }
    const nodes = Array.isArray(acc.nodes) ? acc.nodes : [];
    const selectedSlug = (acc.selected_node_slug || "").trim();
    let matchedNode = null;
    if (selectedSlug) {
      matchedNode = nodes.find(function (n) {
        return n.slug === selectedSlug;
      });
    }
    if (!matchedNode && nodes.length > 0) {
      matchedNode =
        nodes.find(function (n) {
          return n.is_default;
        }) || nodes[0];
    }
    if (matchedNode && matchedNode.doh_url) {
      const cc = (matchedNode.country_code || "").toUpperCase();
      return {
        url: matchedNode.doh_url.trim(),
        label: (cc ? cc + " • " : "") + (matchedNode.name || matchedNode.slug),
      };
    }
    if (acc.doh_url && acc.doh_url.trim()) {
      return {
        url: acc.doh_url.trim(),
        label: acc.label || acc.username || "Account",
      };
    }
    return null;
  }

  function resolveConnectionTarget() {
    const accTarget = getAccountTarget();
    const activeProfile = getActiveProfile();
    const manualTarget =
      activeProfile && activeProfile.doh_url && activeProfile.doh_url.trim()
        ? {
            url: activeProfile.doh_url.trim(),
            label: activeProfile.name || extractHost(activeProfile.doh_url),
          }
        : null;

    if (state.connectionSource === "account" && accTarget) {
      return { source: "account", url: accTarget.url, label: accTarget.label };
    }
    if (state.connectionSource === "manual" && manualTarget) {
      return { source: "manual", url: manualTarget.url, label: manualTarget.label };
    }
    if (accTarget) {
      return { source: "account", url: accTarget.url, label: accTarget.label };
    }
    if (manualTarget) {
      return { source: "manual", url: manualTarget.url, label: manualTarget.label };
    }
    return { source: state.connectionSource, url: "", label: "" };
  }

  function renderConnectionSource() {
    // Unified radio buttons on Account Country DoH and Manual DoH rows reflect active selection.
  }

  function getActiveProfile() {
    if (!Array.isArray(state.profiles) || state.profiles.length === 0) {
      return null;
    }
    const match = state.profiles.find(function (p) {
      return p.id === state.activeProfileId;
    });
    return match || state.profiles[0];
  }

  function getBackend() {
    if (window.go && window.go.main && window.go.main.App) {
      return window.go.main.App;
    }
    return null;
  }

  function $(id) {
    return document.getElementById(id);
  }

  function showToast(message, kind) {
    const el = $("toast");
    if (!el) return;
    el.textContent = message;
    el.classList.remove("hidden", "toast-error", "toast-success");
    if (kind === "error") {
      el.classList.add("toast-error");
    } else if (kind === "success") {
      el.classList.add("toast-success");
    }
    if (state.toastTimer) {
      clearTimeout(state.toastTimer);
    }
    state.toastTimer = setTimeout(function () {
      el.classList.add("hidden");
    }, 3200);
  }

  function formatError(err) {
    if (!err) return "Unknown error";
    if (typeof err === "string") return err;
    if (err.message) return err.message;
    return String(err);
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let idx = 0;
    let val = n;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    const digits = idx === 0 ? 0 : val >= 100 ? 0 : val >= 10 ? 1 : 2;
    return val.toFixed(digits) + " " + units[idx];
  }

  function formatUptime(seconds) {
    const total = Math.max(0, Math.floor(Number(seconds) || 0));
    const hrs = Math.floor(total / 3600);
    const mins = Math.floor((total % 3600) / 60);
    const secs = total % 60;
    return (
      String(hrs).padStart(2, "0") +
      ":" +
      String(mins).padStart(2, "0") +
      ":" +
      String(secs).padStart(2, "0")
    );
  }

  function formatShortDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleDateString("en-US", {
      year: "numeric",
      month: "short",
      day: "numeric",
    });
  }

  function extractHost(rawURL) {
    const trimmed = (rawURL || "").trim();
    if (!trimmed) return "";
    try {
      return new URL(trimmed).host || trimmed;
    } catch (_) {
      return trimmed;
    }
  }

  function computeInitials(username) {
    const clean = (username || "").trim();
    if (!clean) return "BC";
    const parts = clean.split(/[\s._-]+/).filter(Boolean);
    if (parts.length >= 2) {
      return (parts[0][0] + parts[1][0]).toUpperCase();
    }
    return clean.slice(0, 2).toUpperCase();
  }

  async function copyText(text, btnEl, label) {
    const val = (text || "").trim();
    if (!val || val === "—") {
      showToast("Nothing to copy.", "error");
      return;
    }
    try {
      await navigator.clipboard.writeText(val);
      if (btnEl) {
        const prev = btnEl.textContent;
        btnEl.textContent = "Copied";
        setTimeout(function () {
          btnEl.textContent = prev;
        }, 1200);
      }
    } catch (_) {
      showToast("Failed to copy " + label + ".", "error");
    }
  }

  function switchTab(tabName) {
    document.querySelectorAll(".nav-btn").forEach(function (btn) {
      const isActive = btn.getAttribute("data-tab") === tabName;
      btn.classList.toggle("active", isActive);
      if (isActive) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    });
    document.querySelectorAll(".tab-panel").forEach(function (panel) {
      panel.classList.toggle("active", panel.id === "tab-" + tabName);
    });
  }

  function setNewProfileSwitchUI(enabled) {
    state.newProfileSystemDNS = Boolean(enabled);
    const sw = $("new-profile-sysdns-toggle");
    if (!sw) return;
    sw.setAttribute("aria-checked", String(state.newProfileSystemDNS));
    sw.classList.toggle("is-on", state.newProfileSystemDNS);
  }

  function showAddProfileForm(show) {
    const form = $("add-profile-form");
    const btn = $("btn-toggle-add-profile");
    if (!form || !btn) return;
    form.classList.toggle("hidden", !show);
    btn.textContent = show ? "Close" : "+ Add";
    if (show) {
      $("new-profile-doh").focus();
    }
  }

  function applyProfileState(listState) {
    state.profiles = Array.isArray(listState && listState.profiles) ? listState.profiles : [];
    state.activeProfileId = (listState && listState.active_profile_id) || "";
    const active = getActiveProfile();
    if (active) {
      state.systemDNS = Boolean(active.system_dns);
    }
    renderProfiles();
    renderConnectionSource();
    renderConnection(state.connection);
  }

  function renderProfiles() {
    const list = $("profiles-list");
    const badge = $("profiles-count-badge");
    if (!list) return;

    const profiles = Array.isArray(state.profiles) ? state.profiles : [];
    if (badge) {
      badge.textContent = String(profiles.length);
    }

    list.replaceChildren();

    if (profiles.length === 0) {
      const empty = document.createElement("div");
      empty.className = "list-empty body-sm muted";
      empty.textContent = 'No DoH profiles added yet. Click "+ Add" to add one.';
      list.appendChild(empty);
      return;
    }

    const resolved = resolveConnectionTarget();
    profiles.forEach(function (profile) {
      const isActive = resolved.source === "manual" && profile.id === state.activeProfileId;

      const item = document.createElement("div");
      item.className = isActive ? "profile-item is-active" : "profile-item";

      // Top row: select radio + name + Active/Use + delete
      const top = document.createElement("div");
      top.className = "profile-item-top";

      const selectBtn = document.createElement("button");
      selectBtn.type = "button";
      selectBtn.className = "profile-select-btn";
      selectBtn.title = isActive ? "Active profile" : "Set as active profile";
      selectBtn.addEventListener("click", function () {
        if (!isActive) {
          handleActivateProfile(profile.id);
        }
      });

      const radio = document.createElement("span");
      radio.className = "profile-radio";
      radio.setAttribute("aria-hidden", "true");

      const nameEl = document.createElement("span");
      nameEl.className = "headline-sm truncate";
      nameEl.textContent = profile.name || extractHost(profile.doh_url);

      selectBtn.append(radio, nameEl);

      const actions = document.createElement("div");
      actions.className = "profile-item-actions";

      if (isActive) {
        const activePill = document.createElement("span");
        activePill.className = "pill pill-success";
        activePill.textContent = "Active";
        actions.appendChild(activePill);
      } else {
        const useBtn = document.createElement("button");
        useBtn.type = "button";
        useBtn.className = "btn btn-secondary btn-xs";
        useBtn.textContent = "Use";
        useBtn.addEventListener("click", function () {
          handleActivateProfile(profile.id);
        });
        actions.appendChild(useBtn);
      }

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn-icon-danger";
      delBtn.title = "Delete profile";
      delBtn.setAttribute("aria-label", "Delete " + (profile.name || "profile"));
      delBtn.textContent = "×";
      delBtn.addEventListener("click", function () {
        handleDeleteProfile(profile.id);
      });
      actions.appendChild(delBtn);

      top.append(selectBtn, actions);

      // URL row with Copy
      const urlRow = document.createElement("div");
      urlRow.className = "profile-url-row";

      const urlText = document.createElement("span");
      urlText.className = "mono-xs muted truncate profile-url-text";
      urlText.textContent = profile.doh_url || "—";
      urlText.title = profile.doh_url || "";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-secondary btn-xs";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", function () {
        copyText(profile.doh_url, copyBtn, "DoH URL");
      });

      urlRow.append(urlText, copyBtn);

      // Bottom metadata row: Local Listener + System DNS switch
      const metaRow = document.createElement("div");
      metaRow.className = "profile-meta-row";

      const listenerEl = document.createElement("span");
      listenerEl.className = "mono-xs muted tabular-nums";
      listenerEl.textContent = "Local: " + (profile.local_dns_addr || "127.0.0.1:15353");

      const sysWrap = document.createElement("div");
      sysWrap.className = "profile-sysdns-inline";

      const sysLbl = document.createElement("span");
      sysLbl.className = "label-sm muted";
      sysLbl.textContent = "System DNS";

      const sysSw = document.createElement("button");
      sysSw.type = "button";
      sysSw.setAttribute("role", "switch");
      sysSw.setAttribute("aria-checked", String(Boolean(profile.system_dns)));
      sysSw.setAttribute("aria-label", "Toggle System DNS for " + (profile.name || "profile"));
      sysSw.className = profile.system_dns ? "switch switch-sm is-on" : "switch switch-sm";
      const thumb = document.createElement("span");
      thumb.className = "switch-thumb";
      sysSw.appendChild(thumb);
      sysSw.addEventListener("click", function () {
        handleToggleProfileSystemDNS(profile.id, !profile.system_dns);
      });

      sysWrap.append(sysLbl, sysSw);
      metaRow.append(listenerEl, sysWrap);

      item.append(top, urlRow, metaRow);
      list.appendChild(item);
    });
  }

  function renderFirewall(conn) {
    const card = $("firewall-card");
    const toggle = $("firewall-toggle");
    const pill = $("firewall-status-pill");
    const sub = $("firewall-subtitle");
    if (!card || !toggle || !pill || !sub) return;

    const enabled = Boolean(conn && conn.firewall_enabled);
    const active = Boolean(conn && conn.firewall_active);
    const sinkhole = Boolean(conn && conn.firewall_sinkhole);
    state.firewallEnabled = enabled;
    state.firewallActive = active;
    state.firewallSinkhole = sinkhole;

    toggle.disabled = state.firewallBusy;
    toggle.setAttribute("aria-checked", enabled ? "true" : "false");
    toggle.className = enabled ? "switch is-on" : "switch";

    if (enabled && sinkhole) {
      card.className = "card firewall-card is-blocking";
      pill.className = "pill pill-warning";
      pill.textContent = "Blocking · 127.0.0.1";
      sub.textContent = "All domains resolve to 127.0.0.1 until connected";
    } else if (enabled && active) {
      card.className = "card firewall-card is-active";
      pill.className = "pill pill-success";
      pill.textContent = "Active";
      sub.textContent = "Blocking direct DNS (53/853) & public DoH leaks";
    } else if (enabled) {
      card.className = "card firewall-card is-active";
      pill.className = "pill pill-primary";
      pill.textContent = "Armed";
      sub.textContent = "Will activate on connect & block leaks on drop";
    } else {
      card.className = "card firewall-card";
      pill.className = "pill pill-muted";
      pill.textContent = "Off";
      sub.textContent = "Sinkhole domains to 127.0.0.1 when disconnected & block DNS leaks";
    }
  }

  function renderConnection(conn) {
    state.connection = conn;
    state.connected = Boolean(conn && conn.connected);
    renderFirewall(conn);

    const headDot = $("header-status-dot");
    const headAddr = $("header-dns-addr");
    const heroBadge = $("hero-status-badge");
    const heroDot = $("hero-status-dot");
    const heroLabel = $("hero-status-label");
    const heroHeading = $("hero-heading");
    const heroHost = $("hero-endpoint-host");
    const ifaceBadge = $("hero-iface-badge");
    const ifaceLabel = $("hero-iface-label");
    const powerBtn = $("toggle-connection-btn");

    const activeProfile = getActiveProfile();
    const resolvedTarget = resolveConnectionTarget();
    const localAddr =
      (conn && conn.local_dns_addr) ||
      (activeProfile && activeProfile.local_dns_addr) ||
      "127.0.0.1:15353";
    const activeDohURL =
      (state.connected && conn && conn.doh_url) ||
      resolvedTarget.url ||
      (conn && conn.doh_url) ||
      "";

    if (state.connecting) {
      headDot.className = "status-dot is-connecting";
      headAddr.textContent = state.systemDNS ? "127.0.0.1:53" : localAddr;
      heroBadge.className = "pill pill-primary";
      heroDot.className = "status-dot is-connecting";
      heroLabel.textContent = "Connecting...";
      heroHeading.textContent = "Connecting";
      powerBtn.className = "power-btn is-connecting";
      powerBtn.disabled = true;
      powerBtn.setAttribute("aria-label", "Connecting");
      ifaceBadge.classList.add("hidden");
    } else if (state.connected) {
      const sysActive = Boolean(conn.system_dns_active);
      headDot.className = "status-dot is-online";
      headAddr.textContent = sysActive ? "127.0.0.1:53" : localAddr;

      heroBadge.className = "pill pill-success";
      heroDot.className = "status-dot is-online";
      heroLabel.textContent = sysActive ? "System DNS Active" : "Connected";
      heroHeading.textContent = "Protected";

      powerBtn.className = "power-btn is-connected";
      powerBtn.disabled = false;
      powerBtn.setAttribute("aria-label", "Disconnect System DNS");

      const svcs = Array.isArray(conn.system_dns_services) ? conn.system_dns_services : [];
      if (sysActive && svcs.length > 0) {
        ifaceBadge.classList.remove("hidden");
        ifaceLabel.textContent = svcs[0];
        ifaceBadge.title = svcs.join(", ");
      } else {
        ifaceBadge.classList.add("hidden");
      }
    } else {
      headDot.className = "status-dot";
      headAddr.textContent = localAddr;

      heroBadge.className = "pill pill-muted";
      heroDot.className = "status-dot";
      heroLabel.textContent = "Disconnected";
      heroHeading.textContent = "Unprotected";

      powerBtn.className = "power-btn";
      powerBtn.disabled = false;
      powerBtn.setAttribute("aria-label", "Connect System DNS");

      ifaceBadge.classList.add("hidden");
    }

    const checkCard = $("connectivity-test-card");
    if (checkCard) {
      if (state.connected && !state.connecting) {
        checkCard.classList.remove("hidden");
      } else {
        checkCard.classList.add("hidden");
      }
    }

    const speedCard = $("speed-chart-card");
    if (speedCard) {
      if (state.connected && !state.connecting) {
        speedCard.classList.remove("hidden");
        recordSpeedSample(conn);
        renderSpeedChart();
      } else {
        speedCard.classList.add("hidden");
        if (!state.connected) {
          resetSpeedChart();
        }
      }
    }

    const host = extractHost(activeDohURL);
    if (activeDohURL) {
      const matchedNode =
        state.account &&
        state.account.logged_in &&
        Array.isArray(state.account.nodes) &&
        state.account.nodes.find(function (n) {
          return n.doh_url && n.doh_url === activeDohURL;
        });
      const isAccountURL =
        Boolean(matchedNode) ||
        Boolean(state.account && state.account.logged_in && state.account.doh_url === activeDohURL);
      if (matchedNode) {
        const cc = (matchedNode.country_code || "").toUpperCase();
        heroHost.textContent =
          "Account • " + (cc ? cc + " • " : "") + (matchedNode.name || matchedNode.slug) + " • " + host;
      } else if (isAccountURL) {
        const accLabel = (state.account && (state.account.label || state.account.username)) || "Default";
        heroHost.textContent = "Account • " + accLabel + " • " + host;
      } else if (activeProfile && activeProfile.name && activeProfile.name !== host) {
        heroHost.textContent = "Manual • " + activeProfile.name + " • " + host;
      } else {
        heroHost.textContent = "Manual • " + host;
      }
    } else {
      heroHost.textContent = "No DoH source selected";
    }
    heroHost.title = activeDohURL || "";

    const totalQueries = Number((conn && conn.queries_total) || 0);
    const failedQueries = Number((conn && conn.queries_failed) || 0);
    const sent = Number((conn && conn.bytes_sent) || 0);
    const recvd = Number((conn && conn.bytes_received) || 0);
    const totalBytes = sent + recvd;
    const latency = Number((conn && conn.last_latency_ms) || 0);

    // Connect hero metrics
    $("connect-uptime").textContent = state.connected ? formatUptime(conn.uptime_seconds) : "—";
    const connectLatEl = $("connect-latency");
    if (state.connected) {
      connectLatEl.textContent = latency + " ms";
      connectLatEl.className = "mono-sm text-success tabular-nums";
    } else {
      connectLatEl.textContent = "—";
      connectLatEl.className = "mono-sm muted tabular-nums";
    }
    $("connect-queries").textContent = totalQueries.toLocaleString("en-US");
    $("connect-volume").textContent = formatBytes(totalBytes);

    // Stats tab 4-metric strip
    $("stats-queries-total").textContent = totalQueries.toLocaleString("en-US");
    const failedEl = $("stats-queries-failed");
    failedEl.textContent = failedQueries.toLocaleString("en-US");
    failedEl.className = failedQueries > 0 ? "mono-sm text-error tabular-nums" : "mono-sm tabular-nums";

    const statsLatEl = $("stats-latency");
    if (state.connected) {
      statsLatEl.textContent = latency + " ms";
      statsLatEl.className = "mono-sm text-success tabular-nums";
    } else {
      statsLatEl.textContent = "—";
      statsLatEl.className = "mono-sm muted tabular-nums";
    }
    $("stats-bytes-total").textContent = formatBytes(totalBytes);
  }

  function protocolClass(protocol) {
    const p = (protocol || "").trim().toLowerCase();
    if (p === "vless") return "protocol-pill protocol-vless";
    if (p === "vmess") return "protocol-pill protocol-vmess";
    if (p === "trojan") return "protocol-pill protocol-trojan";
    if (p === "ss" || p === "shadowsocks") return "protocol-pill protocol-ss";
    return "protocol-pill";
  }

  function renderCountryNodesList(container, nodes, selectedSlug) {
    if (!container) return;
    container.replaceChildren();

    const row = document.createElement("div");
    row.className = "input-row";
    row.style.padding = "12px 14px";
    row.style.gap = "8px";
    row.style.alignItems = "center";

    const select = document.createElement("select");
    select.className = "input";
    select.style.flex = "1";
    select.setAttribute("aria-label", "Select server location");

    nodes.forEach(function (node) {
      const opt = document.createElement("option");
      opt.value = node.slug;
      const cc = (node.country_code || node.slug || "--").toUpperCase();
      opt.textContent = cc + " — " + (node.name || node.slug || "Location");
      if (selectedSlug && node.slug === selectedSlug) {
        opt.selected = true;
      }
      select.appendChild(opt);
    });

    select.addEventListener("change", function () {
      const chosen = nodes.find(function (n) {
        return n.slug === select.value;
      });
      if (chosen) {
        handleSelectCountryRadio(chosen);
      }
    });

    const connectBtn = document.createElement("button");
    connectBtn.type = "button";
    connectBtn.className = "btn btn-primary btn-sm";
    connectBtn.textContent = "Connect";
    connectBtn.disabled = state.connecting;
    connectBtn.addEventListener("click", function () {
      const chosen =
        nodes.find(function (n) {
          return n.slug === select.value;
        }) || nodes[0];
      if (chosen) {
        handleSelectCountryNode(chosen, connectBtn);
      }
    });

    row.append(select, connectBtn);
    container.appendChild(row);
  }

  function renderCountryLocations(acc) {
    const loggedIn = Boolean(acc && acc.logged_in);
    const nodes = loggedIn && Array.isArray(acc.nodes) ? acc.nodes : [];
    const selectedSlug = loggedIn && acc.selected_node_slug ? acc.selected_node_slug : "";
    const show = loggedIn && nodes.length > 0;

    const connectCard = $("connect-locations-card");
    const accountCard = $("account-locations-card");

    if (connectCard) connectCard.classList.toggle("hidden", !show);
    if (accountCard) accountCard.classList.toggle("hidden", !show);

    if (!show) {
      return;
    }

    const activeNode = nodes.find(function (n) {
      return n.slug === selectedSlug;
    });
    const activeLabel = activeNode
      ? (activeNode.country_code ? activeNode.country_code.toUpperCase() + " • " : "") +
        (activeNode.name || activeNode.slug)
      : "";

    [
      {
        countId: "connect-locations-count",
        pillId: "connect-active-location-pill",
        listId: "connect-locations-list",
      },
      {
        countId: "account-locations-count",
        pillId: "account-active-location-pill",
        listId: "account-locations-list",
      },
    ].forEach(function (target) {
      const countEl = $(target.countId);
      if (countEl) countEl.textContent = String(nodes.length);

      const pillEl = $(target.pillId);
      if (pillEl) {
        if (activeLabel) {
          pillEl.textContent = activeLabel;
          pillEl.classList.remove("hidden");
        } else {
          pillEl.classList.add("hidden");
        }
      }

      renderCountryNodesList($(target.listId), nodes, selectedSlug);
    });
  }

  function renderAccount(acc) {
    state.account = acc;
    const loggedIn = Boolean(acc && acc.logged_in);

    const detailsCard = $("account-details-card");
    const loginForm = $("login-form");
    const quotaPctEl = $("quota-percent-text");
    const quotaEmpty = $("quota-empty-state");
    const quotaContent = $("quota-content");

    const expiredBanner = $("expired-banner");
    if (!loggedIn) {
      if (expiredBanner) expiredBanner.classList.add("hidden");
      detailsCard.classList.add("hidden");
      if (loginForm) loginForm.classList.remove("hidden");
      quotaPctEl.classList.add("hidden");
      quotaEmpty.classList.remove("hidden");
      quotaContent.classList.add("hidden");
      renderCountryLocations(acc);
      renderProfiles();
      renderConnection(state.connection);
      return;
    }

    detailsCard.classList.remove("hidden");
    if (loginForm) loginForm.classList.add("hidden");
    $("acc-avatar-initials").textContent = computeInitials(acc.username);
    $("acc-username").textContent = acc.username || "Account";

    const labelPill = $("acc-label-pill");
    if (acc.label && acc.label.trim()) {
      labelPill.textContent = acc.label.trim();
      labelPill.classList.remove("hidden");
    } else {
      labelPill.classList.add("hidden");
    }

    const isExpired = acc.plan_mode === "expired";
    const isTimePlan = acc.plan_mode === "time" && Boolean(acc.active);
    const daysLeft = Number(acc.days_remaining) || 0;
    const isUnlimited =
      !isExpired &&
      !isTimePlan &&
      (acc.plan_mode === "unlimited" ||
        (!acc.active && !acc.expires_at && !(Number(acc.quota_bytes) > 0)));

    if (expiredBanner) {
      expiredBanner.classList.toggle("hidden", !isExpired);
    }

    $("acc-expires").textContent = isExpired
      ? (acc.expires_at ? "Expired on " + formatShortDate(acc.expires_at) : "Subscription expired")
      : acc.expires_at
        ? "Expires " + formatShortDate(acc.expires_at)
        : (isUnlimited ? "Unlimited access" : "No expiry set");

    const activeBadge = $("account-active-badge");
    const activeDot = $("account-active-dot");
    const activeText = $("account-active-text");
    if (isExpired) {
      activeBadge.className = "pill pill-error";
      activeDot.className = "status-dot is-error";
      activeText.textContent = "Expired";
    } else if (isTimePlan) {
      activeBadge.className = "pill pill-success";
      activeDot.className = "status-dot is-online";
      activeText.textContent = "Active · " + String(daysLeft) + "d left";
    } else if (acc.active) {
      activeBadge.className = "pill pill-success";
      activeDot.className = "status-dot is-online";
      activeText.textContent = "Active";
    } else if (isUnlimited) {
      activeBadge.className = "pill pill-success";
      activeDot.className = "status-dot is-online";
      activeText.textContent = "Active · Unlimited";
    } else {
      activeBadge.className = "pill pill-error";
      activeDot.className = "status-dot is-error";
      activeText.textContent = "Inactive";
    }

    $("synced-doh-url").value = acc.doh_url || "";
    $("acc-relay").textContent = acc.relay_addr || "—";

    // Quota card in Stats tab
    quotaEmpty.classList.add("hidden");
    quotaContent.classList.remove("hidden");
    quotaPctEl.classList.remove("hidden");

    const pct = (isUnlimited || isTimePlan) ? 0 : isExpired ? 100 : Math.max(0, Math.min(100, Number(acc.used_percent) || 0));
    quotaPctEl.textContent = isExpired ? "0d" : isTimePlan ? String(daysLeft) + "d" : isUnlimited ? "∞" : pct.toFixed(1) + "%";

    const bar = $("quota-progressbar");
    bar.setAttribute("aria-valuenow", String(Math.round(pct)));

    const fill = $("quota-progress-fill");
    fill.style.width = pct + "%";
    fill.classList.remove("is-warning", "is-error");
    if (isExpired) {
      fill.classList.add("is-error");
    } else if (!isUnlimited && !isTimePlan) {
      if (pct >= 90) {
        fill.classList.add("is-error");
      } else if (pct >= 70) {
        fill.classList.add("is-warning");
      }
    }

    if (isExpired) {
      $("quota-used-total").textContent = "Subscription Expired";
      $("quota-left-exp").textContent = acc.expires_at ? "Expired " + formatShortDate(acc.expires_at) : "Renew in Portal";
    } else if (isTimePlan) {
      $("quota-used-total").textContent = String(daysLeft) + (daysLeft === 1 ? " day left" : " days left");
      const expPart = acc.expires_at ? " • Exp " + formatShortDate(acc.expires_at) : "";
      $("quota-left-exp").textContent = "Unlimited bandwidth" + expPart;
    } else if (isUnlimited) {
      $("quota-used-total").textContent = "Unlimited";
      $("quota-left-exp").textContent = "No quota cap";
    } else {
      $("quota-used-total").textContent =
        formatBytes(acc.used_bytes) + " / " + formatBytes(acc.quota_bytes);

      const expPart = acc.expires_at ? " • Exp " + formatShortDate(acc.expires_at) : "";
      $("quota-left-exp").textContent = formatBytes(acc.remaining_bytes) + " left" + expPart;
    }

    renderCountryLocations(acc);
    renderProfiles();
    renderConnection(state.connection);
  }

  function updateConnectivitySummary(items) {
    const summaryEl = $("connectivity-test-summary");
    if (!summaryEl) return;
    if (!Array.isArray(items) || items.length === 0) {
      summaryEl.textContent = "0/0";
      return;
    }
    const passed = items.filter(function (it) {
      return it.state === "ok";
    }).length;
    summaryEl.textContent = passed + "/" + items.length + " passed";
  }

  function removeProbeDomain(domain) {
    state.probeDomains = state.probeDomains.filter(function (d) {
      return d !== domain;
    });
    saveProbeDomains(state.probeDomains);
    state.probeItems = state.probeItems.filter(function (it) {
      return it.domain !== domain;
    });
    renderConnectivityRows(state.probeItems);
    if (!state.probeRunning) {
      updateConnectivitySummary(state.probeItems);
    }
    showToast("Removed " + domain + " from check list.", "success");
  }

  function renderConnectivityRows(items) {
    const list = $("connectivity-test-list");
    if (!list) return;
    list.replaceChildren();

    if (!Array.isArray(items) || items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "list-empty body-sm muted";
      empty.textContent = 'No test domains configured. Click "+" to add one.';
      list.appendChild(empty);
      return;
    }

    items.forEach(function (item) {
      const row = document.createElement("div");
      row.className = "list-row";
      if (item.ipsText) {
        row.title = item.domain + " → " + item.ipsText;
      }

      const left = document.createElement("div");
      left.className = "query-row-left";

      const badge = document.createElement("span");
      if (item.state === "ok") {
        badge.className = "rcode-pill rcode-success";
        badge.textContent = item.rcode || "NOERROR";
      } else if (item.state === "warn") {
        badge.className = "rcode-pill rcode-warning";
        badge.textContent = item.rcode || "NXDOMAIN";
      } else if (item.state === "error") {
        badge.className = "rcode-pill rcode-error";
        badge.textContent = item.rcode || "ERROR";
      } else if (item.state === "testing") {
        badge.className = "rcode-pill rcode-pending";
        badge.textContent = "TESTING";
      } else {
        badge.className = "rcode-pill rcode-queued";
        badge.textContent = "QUEUED";
      }

      const domainEl = document.createElement("span");
      domainEl.className = "mono-xs truncate";
      domainEl.textContent = item.domain;

      left.append(badge, domainEl);

      const right = document.createElement("div");
      right.className = "check-row-right";

      const ipEl = document.createElement("span");
      ipEl.className = "mono-xs muted tabular-nums truncate check-row-ip";
      ipEl.textContent = item.ip || "—";

      const latEl = document.createElement("span");
      if (item.state === "ok") {
        latEl.className = "mono-xs text-success tabular-nums";
        latEl.textContent = String(item.latencyMs || 0) + " ms";
      } else if (item.state === "warn") {
        latEl.className = "mono-xs text-warning tabular-nums";
        latEl.textContent = String(item.latencyMs || 0) + " ms";
      } else if (item.state === "error") {
        latEl.className = "mono-xs text-error tabular-nums";
        latEl.textContent = item.errorText || "failed";
      } else if (item.state === "testing") {
        latEl.className = "mono-xs text-primary tabular-nums";
        latEl.textContent = "...";
      } else {
        latEl.className = "mono-xs muted tabular-nums";
        latEl.textContent = "—";
      }

      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "btn-icon-danger check-remove-btn";
      removeBtn.textContent = "−";
      removeBtn.title = "Remove " + item.domain;
      removeBtn.setAttribute("aria-label", "Remove " + item.domain);
      removeBtn.addEventListener("click", function () {
        removeProbeDomain(item.domain);
      });

      right.append(ipEl, latEl, removeBtn);
      row.append(left, right);
      list.appendChild(row);
    });
  }

  async function runConnectivityChecks() {
    const api = getBackend();
    if (!api || !state.connected) return;

    const runId = ++state.probeRunId;
    state.probeRunning = true;

    const retryBtn = $("retry-test-btn");
    const summaryEl = $("connectivity-test-summary");
    if (retryBtn) retryBtn.disabled = true;

    const items = state.probeDomains.map(function (domain) {
      return { domain: domain, state: "queued", rcode: "", ip: "", ipsText: "", latencyMs: 0, errorText: "" };
    });
    state.probeItems = items;
    renderConnectivityRows(items);

    if (items.length === 0) {
      state.probeRunning = false;
      if (retryBtn) retryBtn.disabled = false;
      updateConnectivitySummary(items);
      return;
    }

    let passed = 0;

    for (let i = 0; i < items.length; i += 1) {
      if (runId !== state.probeRunId || !state.connected) {
        return;
      }
      items[i].state = "testing";
      if (summaryEl) {
        summaryEl.textContent = "Testing " + (i + 1) + "/" + items.length + "...";
      }
      renderConnectivityRows(items);

      try {
        const res = await api.TestDoHQuery(items[i].domain);
        if (runId !== state.probeRunId || !state.connected) {
          return;
        }
        const rcode = res.rcode_text || "NOERROR";
        const ips = Array.isArray(res.addresses) ? res.addresses : [];
        items[i].rcode = rcode;
        items[i].ipsText = ips.join(", ");
        items[i].ip = ips.length > 0 ? ips[0] : "No records";
        items[i].latencyMs = Number(res.latency_ms || 0);

        if (rcode === "NOERROR" && ips.length > 0) {
          items[i].state = "ok";
          passed += 1;
        } else if (rcode === "NXDOMAIN") {
          items[i].state = "warn";
        } else {
          items[i].state = "error";
        }
      } catch (_) {
        if (runId !== state.probeRunId || !state.connected) {
          return;
        }
        items[i].state = "error";
        items[i].rcode = "ERROR";
        items[i].ip = "—";
        items[i].errorText = "timeout";
      }

      renderConnectivityRows(items);
    }

    if (runId !== state.probeRunId) return;
    state.probeRunning = false;
    if (retryBtn) retryBtn.disabled = false;
    updateConnectivitySummary(items);
    await pollConnectionStatus();
  }

  function renderTopDomains(domains) {
    const container = $("top-domains-list");
    if (!container) return;
    const list = Array.isArray(domains) ? domains : [];
    container.replaceChildren();

    if (list.length === 0) {
      const empty = document.createElement("div");
      empty.className = "list-empty body-sm muted";
      empty.textContent = state.connected
        ? "Waiting for DNS traffic..."
        : "Connect to view per-domain DNS statistics.";
      container.appendChild(empty);
      return;
    }

    list.forEach(function (item) {
      const row = document.createElement("div");
      row.className = "list-row";

      const left = document.createElement("div");
      left.className = "domain-row-left";

      const domainEl = document.createElement("span");
      domainEl.className = "mono-xs truncate";
      domainEl.textContent = item.domain || "—";
      domainEl.title = item.domain || "";

      const ipEl = document.createElement("span");
      ipEl.className = "mono-xs muted tabular-nums truncate";
      ipEl.textContent = item.last_ip || "—";

      left.append(domainEl, ipEl);

      const right = document.createElement("div");
      right.className = "domain-row-right";

      const countEl = document.createElement("span");
      countEl.className = "mono-xs muted tabular-nums";
      countEl.textContent = Number(item.queries || 0).toLocaleString("en-US");

      const latEl = document.createElement("span");
      latEl.className = "mono-xs text-success tabular-nums";
      latEl.textContent = String(item.last_latency_ms || 0) + " ms";

      right.append(countEl, latEl);
      row.append(left, right);
      container.appendChild(row);
    });
  }

  function renderQueryLog(entries) {
    const container = $("query-log-list");
    if (!container) return;
    const filterEl = $("query-log-filter");
    const needle = filterEl ? filterEl.value.trim().toLowerCase() : "";

    const list = (Array.isArray(entries) ? entries : []).filter(function (e) {
      if (!needle) return true;
      const ips = Array.isArray(e.answers) ? e.answers.join(",") : "";
      return (
        (e.domain || "").toLowerCase().includes(needle) ||
        (e.qtype || "").toLowerCase().includes(needle) ||
        (e.rcode || "").toLowerCase().includes(needle) ||
        ips.toLowerCase().includes(needle)
      );
    });

    const sortEl = $("query-log-sort");
    const sortMode = sortEl ? sortEl.value : "newest";
    if (sortMode === "latency_desc") {
      list.sort(function (a, b) {
        return Number(b.latency_ms || 0) - Number(a.latency_ms || 0);
      });
    } else if (sortMode === "latency_asc") {
      list.sort(function (a, b) {
        return Number(a.latency_ms || 0) - Number(b.latency_ms || 0);
      });
    } else if (sortMode === "volume_desc") {
      list.sort(function (a, b) {
        const volA = Number(a.bytes_in || 0) + Number(a.bytes_out || 0);
        const volB = Number(b.bytes_in || 0) + Number(b.bytes_out || 0);
        return volB - volA;
      });
    } else if (sortMode === "domain_asc") {
      list.sort(function (a, b) {
        return (a.domain || "").localeCompare(b.domain || "");
      });
    } else if (sortMode === "most_queried") {
      const counts = Object.create(null);
      (Array.isArray(state.topDomains) ? state.topDomains : []).forEach(function (d) {
        if (d && d.domain) counts[d.domain] = Number(d.queries || 0);
      });
      list.forEach(function (e) {
        const dom = e.domain || "";
        if (dom && counts[dom] === undefined) counts[dom] = 0;
        if (dom && counts[dom] === 0) counts[dom] = 1;
      });
      list.sort(function (a, b) {
        const diff = (counts[b.domain || ""] || 0) - (counts[a.domain || ""] || 0);
        if (diff !== 0) return diff;
        return Number(b.latency_ms || 0) - Number(a.latency_ms || 0);
      });
    }

    container.replaceChildren();

    if (list.length === 0) {
      const empty = document.createElement("div");
      empty.className = "list-empty body-sm muted";
      empty.textContent = needle ? "No queries match filter." : "No DNS queries recorded yet.";
      container.appendChild(empty);
      return;
    }

    list.forEach(function (e) {
      const row = document.createElement("div");
      row.className = "list-row";
      const ipsText = Array.isArray(e.answers) && e.answers.length > 0 ? e.answers.join(", ") : "—";
      row.title =
        (e.timestamp ? e.timestamp + " • " : "") +
        (e.protocol ? e.protocol.toUpperCase() + " • " : "") +
        "IPs: " +
        ipsText;

      const left = document.createElement("div");
      left.className = "query-row-left";

      const qtype = (e.qtype || "A").toUpperCase();
      const typeEl = document.createElement("span");
      if (qtype === "HTTPS" || qtype === "SVCB") {
        typeEl.className = "qtype-badge qtype-https";
      } else if (qtype === "A") {
        typeEl.className = "qtype-badge qtype-a";
      } else {
        typeEl.className = "qtype-badge qtype-other";
      }
      typeEl.textContent = qtype;

      const domainEl = document.createElement("span");
      domainEl.className = "mono-xs truncate";
      domainEl.textContent = e.domain || "—";

      left.append(typeEl, domainEl);

      const right = document.createElement("div");
      right.className = "query-row-right";

      const rcode = e.rcode || (e.status === "error" ? "ERROR" : "NOERROR");
      const isErr = e.status === "error" || rcode === "SERVFAIL" || rcode === "REFUSED" || rcode === "ERROR";
      const isWarn = rcode === "NXDOMAIN";

      const rcodeEl = document.createElement("span");
      rcodeEl.className = isErr
        ? "rcode-pill rcode-error"
        : isWarn
          ? "rcode-pill rcode-warning"
          : "rcode-pill rcode-success";
      rcodeEl.textContent = rcode;

      const latEl = document.createElement("span");
      latEl.className = isErr
        ? "mono-xs text-error tabular-nums"
        : isWarn
          ? "mono-xs text-warning tabular-nums"
          : "mono-xs text-success tabular-nums";
      latEl.textContent = isErr && !e.latency_ms ? "timeout" : String(e.latency_ms || 0) + " ms";

      right.append(rcodeEl, latEl);
      row.append(left, right);
      container.appendChild(row);
    });
  }

  async function pollConnectionStatus() {
    const api = getBackend();
    if (!api) return;
    try {
      const status = await api.GetConnectionStatus();
      renderConnection(status);
      if (typeof api.GetTopDomains === "function" && typeof api.GetQueryLog === "function") {
        const [domains, entries] = await Promise.all([
          api.GetTopDomains(15),
          api.GetQueryLog(150),
        ]);
        state.topDomains = Array.isArray(domains) ? domains : [];
        state.queryLog = Array.isArray(entries) ? entries : [];
        renderTopDomains(state.topDomains);
        renderQueryLog(state.queryLog);
      }
    } catch (_) {
      // ignore transient poll errors
    }
  }

  function formatSpeed(bps) {
    const val = Math.max(0, Number(bps) || 0);
    if (val < 1024) return Math.round(val) + " B/s";
    if (val < 1024 * 1024) return (val / 1024).toFixed(1) + " KB/s";
    return (val / (1024 * 1024)).toFixed(2) + " MB/s";
  }

  function resetSpeedChart() {
    const sc = state.speedChart;
    sc.down = [];
    sc.up = [];
    sc.lastSent = null;
    sc.lastRecv = null;
    sc.lastQueries = null;
    sc.lastTime = 0;
    sc.qps = 0;
  }

  function recordSpeedSample(conn) {
    if (!conn) return;
    const sc = state.speedChart;
    const now = Date.now();
    const sent = Number(conn.bytes_sent || 0);
    const recvd = Number(conn.bytes_received || 0);
    const queries = Number(conn.queries_total || 0);

    if (sc.lastTime === 0 || sc.lastSent === null || sc.lastRecv === null) {
      sc.lastSent = sent;
      sc.lastRecv = recvd;
      sc.lastQueries = queries;
      sc.lastTime = now;
      sc.down = [0];
      sc.up = [0];
      sc.qps = 0;
      return;
    }

    const elapsedMs = now - sc.lastTime;
    if (elapsedMs < 750) {
      return;
    }

    const elapsedSec = elapsedMs / 1000;
    const dSent = Math.max(0, sent - sc.lastSent);
    const dRecv = Math.max(0, recvd - sc.lastRecv);
    const dQueries = Math.max(0, queries - (sc.lastQueries || 0));

    sc.lastSent = sent;
    sc.lastRecv = recvd;
    sc.lastQueries = queries;
    sc.lastTime = now;

    sc.down.push(dRecv / elapsedSec);
    sc.up.push(dSent / elapsedSec);
    sc.qps = dQueries / elapsedSec;

    if (sc.down.length > sc.maxPoints) {
      sc.down.shift();
    }
    if (sc.up.length > sc.maxPoints) {
      sc.up.shift();
    }
  }

  function buildSmoothPath(values, maxVal, width, height, padTop, padBottom) {
    const n = values.length;
    if (n === 0) return { line: "", area: "" };
    const usableH = height - padTop - padBottom;
    const stepX = n > 1 ? width / (state.speedChart.maxPoints - 1) : width;
    const startX = width - (n - 1) * stepX;

    const pts = values.map(function (v, idx) {
      const ratio = Math.min(1, Math.max(0, v / maxVal));
      return {
        x: n === 1 ? width : startX + idx * stepX,
        y: height - padBottom - ratio * usableH,
      };
    });

    if (pts.length === 1) {
      const p = pts[0];
      const line = "M 0 " + p.y.toFixed(2) + " L " + width.toFixed(2) + " " + p.y.toFixed(2);
      const area = line + " L " + width.toFixed(2) + " " + height + " L 0 " + height + " Z";
      return { line: line, area: area };
    }

    let d = "M " + pts[0].x.toFixed(2) + " " + pts[0].y.toFixed(2);
    for (let i = 0; i < pts.length - 1; i += 1) {
      const p0 = pts[i];
      const p1 = pts[i + 1];
      const midX = ((p0.x + p1.x) / 2).toFixed(2);
      d +=
        " C " +
        midX +
        " " +
        p0.y.toFixed(2) +
        ", " +
        midX +
        " " +
        p1.y.toFixed(2) +
        ", " +
        p1.x.toFixed(2) +
        " " +
        p1.y.toFixed(2);
    }

    const first = pts[0];
    const last = pts[pts.length - 1];
    const area =
      d +
      " L " +
      last.x.toFixed(2) +
      " " +
      height +
      " L " +
      first.x.toFixed(2) +
      " " +
      height +
      " Z";
    return { line: d, area: area };
  }

  function renderSpeedChart() {
    const sc = state.speedChart;
    const downEl = $("speed-down-val");
    const upEl = $("speed-up-val");
    const qpsEl = $("speed-qps");
    const scaleEl = $("speed-scale-max");
    const lineDown = $("speed-line-down");
    const areaDown = $("speed-area-down");
    const lineUp = $("speed-line-up");
    const areaUp = $("speed-area-up");
    if (!lineDown || !areaDown || !lineUp || !areaUp) return;

    const latestDown = sc.down.length > 0 ? sc.down[sc.down.length - 1] : 0;
    const latestUp = sc.up.length > 0 ? sc.up[sc.up.length - 1] : 0;

    if (downEl) downEl.textContent = "↓ " + formatSpeed(latestDown);
    if (upEl) upEl.textContent = "↑ " + formatSpeed(latestUp);
    if (qpsEl) qpsEl.textContent = sc.qps.toFixed(sc.qps >= 10 ? 0 : 1) + " q/s";

    let peak = 1024; // minimum 1 KB/s scale so idle stays flat near bottom
    for (let i = 0; i < sc.down.length; i += 1) {
      if (sc.down[i] > peak) peak = sc.down[i];
    }
    for (let i = 0; i < sc.up.length; i += 1) {
      if (sc.up[i] > peak) peak = sc.up[i];
    }
    const maxVal = peak * 1.15;
    if (scaleEl) scaleEl.textContent = formatSpeed(maxVal);

    const downPaths = buildSmoothPath(sc.down, maxVal, 400, 100, 14, 4);
    const upPaths = buildSmoothPath(sc.up, maxVal, 400, 100, 14, 4);

    lineDown.setAttribute("d", downPaths.line);
    areaDown.setAttribute("d", downPaths.area);
    lineUp.setAttribute("d", upPaths.line);
    areaUp.setAttribute("d", upPaths.area);
  }

  function startPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
    }
    state.pollTimer = setInterval(function () {
      if (state.connected || state.firewallEnabled || state.firewallActive) {
        pollConnectionStatus();
      }
    }, 1000);
  }

  async function handleSelectCountryRadio(node) {
    const api = getBackend();
    if (!api || !node || !node.slug) return;
    try {
      const updatedAcc = await api.SelectCountryNode(node.slug);
      state.account = updatedAcc;
      setConnectionSource("account");
      renderAccount(updatedAcc);
      showToast(
        state.connected
          ? "Selected " + (node.name || node.slug) + " (Account DoH). Reconnect to apply."
          : "Active DoH: " + (node.name || node.slug) + " (Account DoH).",
        "success"
      );
    } catch (err) {
      showToast(formatError(err), "error");
    }
  }

  async function handleSelectCountryNode(node, btnEl) {
    const api = getBackend();
    if (!api) {
      showToast("Wails backend unavailable.", "error");
      return;
    }
    if (!node || !node.slug) return;
    if (state.connecting) return;

    if (btnEl) {
      btnEl.disabled = true;
      btnEl.textContent = "Switching...";
    }

    try {
      const updatedAcc = await api.SelectCountryNode(node.slug);
      setConnectionSource("account");
      renderAccount(updatedAcc);
      const targetDoHURL = (node.doh_url || (updatedAcc && updatedAcc.doh_url) || "").trim();
      const syncedInput = $("synced-doh-url");
      if (syncedInput && targetDoHURL) {
        syncedInput.value = targetDoHURL;
      }
      switchTab("connect");
      await handleConnect(targetDoHURL);
    } catch (err) {
      showToast(formatError(err), "error");
    } finally {
      if (state.account) {
        renderCountryLocations(state.account);
      }
    }
  }

  async function handleConnect(overrideDohURL) {
    const api = getBackend();
    if (!api) {
      showToast("Wails backend unavailable.", "error");
      return;
    }
    const active = getActiveProfile();
    const resolved = resolveConnectionTarget();
    const dohURL = (
      typeof overrideDohURL === "string" && overrideDohURL.trim()
        ? overrideDohURL
        : resolved.url
    ).trim();
    if (!dohURL) {
      showToast("Add and activate a DoH profile first.", "error");
      switchTab("account");
      showAddProfileForm(true);
      return;
    }

    state.connecting = true;
    renderConnection(state.connection);

    try {
      const preferredLocal = (active && active.local_dns_addr ? active.local_dns_addr : "").trim();
      if (preferredLocal) {
        await api.SetLocalDNSAddr(preferredLocal);
      }
      const sysEnabled = active ? Boolean(active.system_dns) : state.systemDNS;
      await api.SetSystemDNSEnabled(sysEnabled);
      const status = await api.ConnectWithDoH(dohURL);
      state.connecting = false;
      renderConnection(status);
      if (status.system_dns_active) {
        const svcs = Array.isArray(status.system_dns_services) ? status.system_dns_services.join(", ") : "";
        showToast("Protected — System DNS active" + (svcs ? " (" + svcs + ")" : ""), "success");
      } else {
        showToast("Connected on " + status.local_dns_addr, "success");
      }
      runConnectivityChecks();
    } catch (err) {
      state.connecting = false;
      renderConnection(state.connection);
      showToast(formatError(err), "error");
    }
  }

  async function handleAddProfile(e) {
    e.preventDefault();
    const api = getBackend();
    if (!api) {
      showToast("Wails backend unavailable.", "error");
      return;
    }
    const name = $("new-profile-name").value.trim();
    const dohURL = $("new-profile-doh").value.trim();
    const localAddr = $("new-profile-local").value.trim() || "127.0.0.1:15353";
    const sysDNS = state.newProfileSystemDNS;
    const btn = $("btn-save-profile");
    btn.disabled = true;
    try {
      const updated = await api.AddProfile(name, dohURL, localAddr, sysDNS);
      applyProfileState(updated);
      $("new-profile-name").value = "";
      $("new-profile-doh").value = "";
      $("new-profile-local").value = "127.0.0.1:15353";
      setNewProfileSwitchUI(true);
      showAddProfileForm(false);
      showToast("Profile saved.", "success");
    } catch (err) {
      showToast(formatError(err), "error");
    } finally {
      btn.disabled = false;
    }
  }

  async function handleActivateProfile(id) {
    const api = getBackend();
    if (!api) return;
    try {
      const updated = await api.SetActiveProfile(id);
      applyProfileState(updated);
      setConnectionSource("manual");
      const active = getActiveProfile();
      if (state.connected) {
        showToast(
          'Active profile set to "' + (active ? active.name : "") + '". Reconnect to apply.',
          "success"
        );
      } else {
        showToast('Active profile: "' + (active ? active.name : "") + '".', "success");
      }
    } catch (err) {
      showToast(formatError(err), "error");
    }
  }

  async function handleDeleteProfile(id) {
    const api = getBackend();
    if (!api) return;
    try {
      const updated = await api.DeleteProfile(id);
      applyProfileState(updated);
      showToast("Profile removed.", "success");
    } catch (err) {
      showToast(formatError(err), "error");
    }
  }

  async function handleToggleProfileSystemDNS(id, enabled) {
    const api = getBackend();
    if (!api) return;
    try {
      const updated = await api.ToggleProfileSystemDNS(id, enabled);
      applyProfileState(updated);
    } catch (err) {
      showToast(formatError(err), "error");
    }
  }

  async function handleToggleFirewall() {
    const api = getBackend();
    if (!api || typeof api.SetFirewallEnabled !== "function") {
      showToast("Wails backend unavailable.", "error");
      return;
    }
    if (state.firewallBusy) return;
    const next = !state.firewallEnabled;
    state.firewallBusy = true;
    renderFirewall(state.connection);
    try {
      const status = await api.SetFirewallEnabled(next);
      state.firewallBusy = false;
      renderConnection(status);
      if (next) {
        showToast(
          status.firewall_sinkhole
            ? "Firewall ON — All domains sinkholed to 127.0.0.1 until connected."
            : "Firewall ON — DNS leak protection active.",
          "success"
        );
      } else {
        showToast("Firewall OFF — Normal DNS restored.", "success");
      }
    } catch (err) {
      state.firewallBusy = false;
      renderFirewall(state.connection);
      showToast(formatError(err), "error");
    }
  }

  async function handleDisconnect() {
    const api = getBackend();
    if (!api) return;
    state.probeRunId += 1;
    state.probeRunning = false;
    const retryBtn = $("retry-test-btn");
    if (retryBtn) retryBtn.disabled = false;
    $("toggle-connection-btn").disabled = true;
    try {
      const status = await api.Disconnect();
      renderConnection(status);
      showToast("Disconnected.", "success");
    } catch (err) {
      showToast(formatError(err), "error");
    } finally {
      $("toggle-connection-btn").disabled = false;
    }
  }

  async function handleLogin(e) {
    e.preventDefault();
    const api = getBackend();
    if (!api) {
      showToast("Wails backend unavailable.", "error");
      return;
    }
    const serverURL = $("cp-server-url").value.trim();
    if (!serverURL) {
      showToast("Enter your blackCloud Server URL under Advanced first.", "error");
      return;
    }
    const token = $("user-token-input").value.trim();
    const btn = $("btn-login");
    btn.disabled = true;
    try {
      const acc = await api.Login(serverURL, token);
      state.account = acc;
      setConnectionSource("account");
      renderAccount(acc);
      if (acc.doh_url) {
        const existing = state.profiles.find(function (p) {
          return p.doh_url === acc.doh_url;
        });
        if (!existing) {
          try {
            const added = await api.AddProfile(
              acc.label || acc.username || extractHost(acc.doh_url),
              acc.doh_url,
              "127.0.0.1:15353",
              true
            );
            applyProfileState(added);
          } catch (_) {
            // ignore if profile add fails
          }
        }
      }
      $("user-token-input").value = "";
      $("stored-token-hint").textContent = "Token saved securely (0600 permissions)";
      showToast("Signed in as " + (acc.username || "user") + ".", "success");
    } catch (err) {
      showToast(formatError(err), "error");
    } finally {
      btn.disabled = false;
    }
  }

  async function handleBrowserLogin() {
    const api = getBackend();
    if (!api || typeof api.StartBrowserLogin !== "function") {
      showToast("Browser sign-in is unavailable in this runtime.", "error");
      return;
    }
    const serverURL = $("cp-server-url").value.trim();
    if (!serverURL) {
      const adv = $("advanced-doh-details");
      if (adv) adv.open = true;
      $("cp-server-url").focus();
      showToast("Enter your blackCloud Server URL under Advanced first.", "error");
      return;
    }
    const btn = $("btn-browser-login");
    const waiting = $("browser-login-waiting");
    btn.disabled = true;
    btn.textContent = "Opening Browser…";
    if (waiting) waiting.classList.remove("hidden");
    try {
      const acc = await api.StartBrowserLogin(serverURL);
      state.account = acc;
      setConnectionSource("account");
      renderAccount(acc);
      if (acc.doh_url) {
        const existing = state.profiles.find(function (p) {
          return p.doh_url === acc.doh_url;
        });
        if (!existing) {
          try {
            const added = await api.AddProfile(
              acc.label || acc.username || extractHost(acc.doh_url),
              acc.doh_url,
              "127.0.0.1:15353",
              true
            );
            applyProfileState(added);
          } catch (_) {
            // ignore if profile add fails
          }
        }
      }
      $("stored-token-hint").textContent = "Signed in via browser (0600 permissions)";
      const signedInUser = acc.username || acc.label || "user";
      if (!state.connection || !state.connection.connected) {
        showToast("Signed in as " + signedInUser + " — click Connect to start.", "success");
      } else {
        showToast("Signed in as " + signedInUser + ".", "success");
      }
    } catch (err) {
      showToast(formatError(err), "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Sign in with Browser";
      if (waiting) waiting.classList.add("hidden");
    }
  }

  async function handleCancelBrowserLogin() {
    const api = getBackend();
    if (api && typeof api.CancelBrowserLogin === "function") {
      try {
        await api.CancelBrowserLogin();
      } catch (_) {
        // ignore
      }
    }
  }

  async function handleLogout() {
    const api = getBackend();
    if (!api) return;
    try {
      await api.Logout();
      renderAccount({ logged_in: false });
      const status = await api.GetConnectionStatus();
      renderConnection(status);
      $("user-token-input").value = "";
      $("stored-token-hint").textContent = "Stored locally with 0600 permissions";
      showToast("Signed out and disconnected.", "success");
    } catch (err) {
      showToast(formatError(err), "error");
    }
  }

  async function handleRefreshStats() {
    const api = getBackend();
    if (!api) {
      showToast("Wails backend unavailable.", "error");
      return;
    }
    const btn = $("refresh-stats-btn");
    btn.disabled = true;
    try {
      await pollConnectionStatus();
      const acc = await api.RefreshAccount();
      renderAccount(acc);
      showToast("Quota and stats refreshed.", "success");
    } catch (err) {
      const msg = formatError(err);
      if (msg.toLowerCase().includes("not logged in")) {
        showToast("Session stats refreshed.", "success");
      } else {
        showToast(msg, "error");
      }
    } finally {
      btn.disabled = false;
    }
  }

  async function bootstrap() {
    document.querySelectorAll(".nav-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchTab(btn.getAttribute("data-tab"));
      });
    });

    $("toggle-connection-btn").addEventListener("click", function () {
      if (state.connecting) return;
      if (state.connected) {
        handleDisconnect();
      } else {
        handleConnect();
      }
    });

    const fwToggle = $("firewall-toggle");
    if (fwToggle) {
      fwToggle.addEventListener("click", handleToggleFirewall);
    }

    $("btn-toggle-add-profile").addEventListener("click", function () {
      const form = $("add-profile-form");
      showAddProfileForm(form.classList.contains("hidden"));
    });
    $("btn-cancel-add-profile").addEventListener("click", function () {
      showAddProfileForm(false);
    });
    $("add-profile-form").addEventListener("submit", handleAddProfile);
    $("new-profile-sysdns-toggle").addEventListener("click", function () {
      setNewProfileSwitchUI(!state.newProfileSystemDNS);
    });

    $("btn-copy-acc-doh").addEventListener("click", function () {
      copyText($("synced-doh-url").value, $("btn-copy-acc-doh"), "Server DoH URL");
    });

    $("add-probe-domain-btn").addEventListener("click", function (e) {
      e.preventDefault();
      e.stopPropagation();
      const card = $("connectivity-test-card");
      const form = $("add-probe-form");
      const input = $("new-probe-domain-input");
      if (!form) return;
      if (card && !card.open) {
        card.open = true;
        form.classList.remove("hidden");
      } else {
        form.classList.toggle("hidden");
      }
      if (!form.classList.contains("hidden") && input) {
        input.focus();
      }
    });

    $("cancel-probe-domain-btn").addEventListener("click", function () {
      const form = $("add-probe-form");
      const input = $("new-probe-domain-input");
      if (form) form.classList.add("hidden");
      if (input) input.value = "";
    });

    $("add-probe-form").addEventListener("submit", function (e) {
      e.preventDefault();
      const input = $("new-probe-domain-input");
      const form = $("add-probe-form");
      const domain = normalizeProbeDomain(input ? input.value : "");
      if (!domain) {
        showToast("Enter a valid domain (e.g. github.com).", "error");
        return;
      }
      if (state.probeDomains.includes(domain)) {
        showToast(domain + " is already in the list.", "error");
        return;
      }
      state.probeDomains.push(domain);
      saveProbeDomains(state.probeDomains);
      if (input) input.value = "";
      if (form) form.classList.add("hidden");
      showToast("Added " + domain + ".", "success");
      if (state.connected) {
        runConnectivityChecks();
      }
    });

    $("retry-test-btn").addEventListener("click", function (e) {
      e.preventDefault();
      e.stopPropagation();
      if (!state.probeRunning) {
        runConnectivityChecks();
      }
    });
    $("login-form").addEventListener("submit", handleLogin);
    $("btn-logout").addEventListener("click", handleLogout);
    $("refresh-stats-btn").addEventListener("click", handleRefreshStats);

    $("toggle-token-vis").addEventListener("click", function () {
      const input = $("user-token-input");
      const btn = $("toggle-token-vis");
      const isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      btn.textContent = isHidden ? "Hide" : "Show";
    });

    $("btn-use-server-doh").addEventListener("click", async function () {
      const target = getAccountTarget();
      const url = (target && target.url) || (state.account && state.account.doh_url) || $("synced-doh-url").value.trim();
      if (!url) {
        showToast("No server DoH URL available.", "error");
        return;
      }
      setConnectionSource("account");
      switchTab("connect");
      handleConnect(url);
    });

    const btnSourceAccount = $("btn-source-account");
    if (btnSourceAccount) {
      btnSourceAccount.addEventListener("click", function () {
        if (!getAccountTarget()) {
          showToast("Sign in first to use Account DoH.", "error");
          return;
        }
        setConnectionSource("account");
        showToast(
          state.connected
            ? "Switched source to Account DoH. Reconnect to apply."
            : "Active source: Account DoH.",
          "success"
        );
      });
    }

    const btnSourceManual = $("btn-source-manual");
    if (btnSourceManual) {
      btnSourceManual.addEventListener("click", function () {
        const active = getActiveProfile();
        if (!active || !active.doh_url) {
          showToast("Add a manual DoH profile under Advanced first.", "error");
          const details = $("advanced-doh-details");
          if (details) details.open = true;
          return;
        }
        setConnectionSource("manual");
        showToast(
          state.connected
            ? "Switched source to Manual DoH (" + active.name + "). Reconnect to apply."
            : "Active source: Manual DoH (" + active.name + ").",
          "success"
        );
      });
    }

    $("btn-go-login").addEventListener("click", function () {
      switchTab("account");
    });

    $("query-log-filter").addEventListener("input", function () {
      renderQueryLog(state.queryLog || []);
    });

    const queryLogSort = $("query-log-sort");
    if (queryLogSort) {
      queryLogSort.addEventListener("change", function () {
        renderQueryLog(state.queryLog || []);
      });
    }

    $("clear-history-btn").addEventListener("click", async function () {
      const api = getBackend();
      if (api && typeof api.ClearQueryLog === "function") {
        await api.ClearQueryLog();
      }
      state.queryLog = [];
      state.topDomains = [];
      renderQueryLog([]);
      renderTopDomains([]);
      await pollConnectionStatus();
      showToast("Query history cleared.", "success");
    });

    let latestUpdateInfo = null;

    async function openUpdateDownload() {
      const api = getBackend();
      const target = latestUpdateInfo && (latestUpdateInfo.download_url || latestUpdateInfo.release_url);
      if (!api || !target || typeof api.OpenUpdateURL !== "function") {
        return;
      }
      try {
        await api.OpenUpdateURL(target);
      } catch (err) {
        showToast("Failed to open download link: " + formatError(err), "error");
      }
    }

    async function handleCheckUpdates(silent) {
      const api = getBackend();
      if (!api || typeof api.CheckForUpdates !== "function") {
        return;
      }
      const btn = $("btn-check-updates");
      const statusEl = $("update-status-text");
      const dlBtn = $("btn-download-update");
      const banner = $("update-banner");
      const bannerLabel = $("update-banner-label");

      if (btn) {
        btn.disabled = true;
        btn.textContent = "Checking...";
      }
      if (!silent && statusEl) {
        statusEl.textContent = "Checking GitHub Releases...";
      }

      try {
        const info = await api.CheckForUpdates();
        latestUpdateInfo = info;
        if (info.error) {
          if (statusEl) {
            statusEl.textContent = info.error;
          }
          if (!silent) {
            showToast(info.error, "error");
          }
          return;
        }

        if (info.update_available) {
          const msg = "Update available: " + info.latest_version + " (current " + info.current_version + ")";
          if (statusEl) statusEl.textContent = msg;
          if (dlBtn) dlBtn.classList.remove("hidden");
          if (bannerLabel) bannerLabel.textContent = "New version " + info.latest_version + " is available";
          if (banner) banner.classList.remove("hidden");
          if (!silent) {
            showToast("Update available: " + info.latest_version, "success");
          }
        } else {
          const latestSuffix = info.latest_version ? " (latest " + info.latest_version + ")" : "";
          if (statusEl) statusEl.textContent = "Up to date" + latestSuffix;
          if (dlBtn) dlBtn.classList.add("hidden");
          if (banner) banner.classList.add("hidden");
          if (!silent) {
            showToast("You're up to date (" + info.current_version + ").", "success");
          }
        }
      } catch (err) {
        if (!silent) {
          showToast("Update check failed: " + formatError(err), "error");
        }
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.textContent = "Check for Updates";
        }
      }
    }

    const btnBrowserLogin = $("btn-browser-login");
    if (btnBrowserLogin) {
      btnBrowserLogin.addEventListener("click", handleBrowserLogin);
    }
    const btnCancelBrowserLogin = $("btn-cancel-browser-login");
    if (btnCancelBrowserLogin) {
      btnCancelBrowserLogin.addEventListener("click", handleCancelBrowserLogin);
    }

    const btnCheckUpdates = $("btn-check-updates");
    if (btnCheckUpdates) {
      btnCheckUpdates.addEventListener("click", function () {
        handleCheckUpdates(false);
      });
    }
    const btnDownloadUpdate = $("btn-download-update");
    if (btnDownloadUpdate) {
      btnDownloadUpdate.addEventListener("click", openUpdateDownload);
    }
    const btnBannerDownload = $("btn-banner-download");
    if (btnBannerDownload) {
      btnBannerDownload.addEventListener("click", openUpdateDownload);
    }
    const btnBannerDismiss = $("btn-banner-dismiss");
    if (btnBannerDismiss) {
      btnBannerDismiss.addEventListener("click", function () {
        const banner = $("update-banner");
        if (banner) banner.classList.add("hidden");
      });
    }
    const btnExpiredPortal = $("btn-expired-portal");
    if (btnExpiredPortal) {
      btnExpiredPortal.addEventListener("click", async function () {
        const api = getBackend();
        const url = (state.account && state.account.server_url) || ($("cp-server-url") && $("cp-server-url").value.trim()) || "";
        if (api && typeof api.OpenPortalURL === "function" && url) {
          try {
            await api.OpenPortalURL(url);
          } catch (err) {
            showToast(formatError(err), "error");
          }
        }
      });
    }
    const btnExpiredDisconnect = $("btn-expired-disconnect");
    if (btnExpiredDisconnect) {
      btnExpiredDisconnect.addEventListener("click", handleDisconnect);
    }

    const api = getBackend();
    if (!api) {
      $("wails-missing-banner").classList.remove("hidden");
      return;
    }

    try {
      const initial = await api.GetInitialState();
      const verEl = $("app-version-label");
      if (verEl) {
        verEl.textContent = initial.app_version || "dev";
      }
      $("cp-server-url").value = initial.server_url || "";
      if (initial.has_token) {
        $("stored-token-hint").textContent = "Saved token: " + (initial.masked_token || "••••••••");
      }
      applyProfileState({
        profiles: initial.profiles || [],
        active_profile_id: initial.active_profile_id || "",
      });
      if (state.profiles.length === 0) {
        showAddProfileForm(true);
      }
      renderConnection(initial.connection);
      renderAccount(initial.account);
      if (state.connected) {
        runConnectivityChecks();
      }
      await pollConnectionStatus();

      if (initial.has_token && initial.server_url) {
        try {
          const refreshed = await api.RefreshAccount();
          renderAccount(refreshed);
        } catch (_) {
          // Keep UI interactive even if offline on startup
        }
      }
    } catch (err) {
      showToast("Failed to load initial state: " + formatError(err), "error");
    }

    startPolling();
    // Non-blocking background update check against GitHub Releases
    handleCheckUpdates(true);
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
