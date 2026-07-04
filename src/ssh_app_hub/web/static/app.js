(function () {
  const state = {
    token: "",
    hosts: [],
    apps: [],
    tunnels: [],
    selectedHostId: ""
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function make(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined) {
      node.textContent = String(text);
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function setStatus(text) {
    byId("api-status").textContent = text;
  }

  function setToken(token) {
    state.token = token;
    if (token) {
      sessionStorage.setItem("ssh_apphub_token", token);
      byId("token-panel").classList.remove("visible");
    } else {
      sessionStorage.removeItem("ssh_apphub_token");
      byId("token-panel").classList.add("visible");
    }
  }

  function readInitialToken() {
    const saved = sessionStorage.getItem("ssh_apphub_token") || "";
    let hashToken = "";
    if (location.hash.indexOf("token=") >= 0) {
      const params = new URLSearchParams(location.hash.slice(1));
      hashToken = params.get("token") || "";
      history.replaceState(null, "", location.pathname + location.search);
    }
    setToken(hashToken || saved);
  }

  async function api(path, options) {
    const request = options || {};
    request.headers = request.headers || {};
    request.headers["X-AppHub-Token"] = state.token;
    const response = await fetch("/api/v1" + path, request);
    const contentType = response.headers.get("content-type") || "";
    const payload = contentType.indexOf("application/json") >= 0 ? await response.json() : null;
    if (!response.ok) {
      const error = payload && payload.error ? payload.error : { code: "HTTP_ERROR", message: "Request failed" };
      throw new Error(error.code + ": " + error.message);
    }
    return payload;
  }

  async function withButton(button, callback) {
    button.disabled = true;
    try {
      await callback();
    } catch (error) {
      showMessage(error.message, true);
    } finally {
      button.disabled = false;
    }
  }

  function showMessage(text, isError) {
    const messages = byId("messages");
    const item = make("div", isError ? "message error" : "message", text);
    messages.prepend(item);
  }

  async function refreshAll() {
    if (!state.token) {
      setStatus("token required");
      return;
    }
    try {
      const system = await api("/system");
      byId("version").textContent = "v" + system.version;
      setStatus("online");
      await Promise.all([loadAliases(), loadTunnels()]);
      await loadHosts();
      await loadApps();
    } catch (error) {
      setStatus("auth required");
      byId("token-panel").classList.add("visible");
    }
  }

  async function loadAliases() {
    const aliases = await api("/ssh-aliases");
    const list = byId("alias-options");
    clear(list);
    aliases.forEach(function (alias) {
      const option = make("option");
      option.value = alias.alias;
      list.appendChild(option);
    });
  }

  async function loadHosts() {
    state.hosts = await api("/hosts");
    if (state.selectedHostId && !state.hosts.some(function (host) { return host.id === state.selectedHostId; })) {
      state.selectedHostId = "";
    }
    if (!state.selectedHostId && state.hosts.length === 1) {
      selectHost(state.hosts[0]);
    }
    renderHosts();
  }

  async function loadApps() {
    if (!state.selectedHostId) {
      state.apps = [];
      renderApps();
      return;
    }
    state.apps = await api("/apps?host_id=" + encodeURIComponent(state.selectedHostId));
    renderApps();
  }

  async function loadTunnels() {
    state.tunnels = await api("/tunnels");
    renderTunnels();
  }

  function renderHosts() {
    const list = byId("hosts-list");
    clear(list);
    state.hosts.forEach(function (host) {
      const button = make("button", host.id === state.selectedHostId ? "secondary selected" : "secondary", host.display_name);
      button.type = "button";
      button.addEventListener("click", function () {
        selectHost(host);
        loadApps().catch(function (error) {
          showMessage(error.message, true);
        });
      });
      list.appendChild(button);
    });
  }

  function selectHost(host) {
    state.selectedHostId = host.id;
    byId("alias-input").value = host.ssh_alias;
  }

  function renderApps() {
    const body = byId("apps-body");
    clear(body);
    state.apps.forEach(function (app) {
      const row = make("tr");
      appendCell(row, app.name);
      appendCell(row, app.app_type);
      appendCell(row, app.remote_host + ":" + app.remote_port + app.path);
      appendCell(row, app.source);
      appendCell(row, app.confidence);
      appendCell(row, app.last_seen_at);
      const actionCell = make("td");
      const button = make("button", "", "Open");
      button.type = "button";
      button.addEventListener("click", function () {
        withButton(button, async function () {
          await api("/tunnels", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ app_id: app.id, open_browser: true, health_check: true })
          });
          await loadTunnels();
        });
      });
      actionCell.appendChild(button);
      row.appendChild(actionCell);
      body.appendChild(row);
    });
  }

  function renderTunnels() {
    const body = byId("tunnels-body");
    clear(body);
    state.tunnels.forEach(function (tunnel) {
      const row = make("tr");
      const linkCell = make("td");
      const link = make("a", "", tunnel.local_url);
      link.href = tunnel.local_url;
      link.target = "_blank";
      link.rel = "noreferrer";
      linkCell.appendChild(link);
      row.appendChild(linkCell);
      appendCell(row, tunnel.app_id);
      appendCell(row, tunnel.status);
      appendCell(row, tunnel.pid || "");
      const actionCell = make("td");
      const button = make("button", "secondary", "Stop");
      button.type = "button";
      button.addEventListener("click", function () {
        withButton(button, async function () {
          await api("/tunnels/" + tunnel.tunnel_id, { method: "DELETE" });
          await loadTunnels();
        });
      });
      actionCell.appendChild(button);
      row.appendChild(actionCell);
      body.appendChild(row);
    });
  }

  function appendCell(row, text) {
    const cell = make("td", "", text);
    row.appendChild(cell);
  }

  function bindEvents() {
    byId("save-token").addEventListener("click", function () {
      setToken(byId("token-input").value.trim());
      refreshAll();
    });
    byId("scan-button").addEventListener("click", function () {
      const button = byId("scan-button");
      withButton(button, async function () {
        const alias = byId("alias-input").value.trim();
        const result = await api("/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ssh_alias: alias })
        });
        result.warnings.forEach(function (warning) {
          showMessage(warning.code + ": " + warning.message, false);
        });
        await loadHosts();
        const selected = state.hosts.find(function (host) {
          return host.ssh_alias === alias;
        });
        if (selected) {
          selectHost(selected);
          renderHosts();
        }
        await loadApps();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    readInitialToken();
    bindEvents();
    refreshAll();
    setInterval(loadTunnels, 5000);
  });
})();
