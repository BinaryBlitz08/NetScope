(function () {
  'use strict';

  const graph = new GraphManager('graph-container');
  const heatmap = new HeatmapManager('heatmap-container');
  const alerts = new AlertManager('alert-list', 'alert-count');

  const socket = io({ transports: ['websocket', 'polling'] });

  const connDot = document.getElementById('conn-dot');
  const connLabel = document.getElementById('conn-label');

  function setConnected(ok) {
    if (ok) {
      connDot.className = 'conn-dot connected';
      connLabel.textContent = 'Live';
    } else {
      connDot.className = 'conn-dot disconnected';
      connLabel.textContent = 'Disconnected';
    }
  }

  socket.on('connect', () => setConnected(true));
  socket.on('disconnect', () => setConnected(false));
  socket.on('connect_error', () => setConnected(false));

  setInterval(() => socket.emit('ping'), 25_000);

  socket.on('topology_update', payload => {
    const { devices = [], links = [], online_count = 0 } = payload;

    document.getElementById('stat-online-count').textContent = online_count;
    document.getElementById('stat-total-count').textContent = devices.length;
    document.getElementById('stat-links-count').textContent = links.length;

    graph.update(devices, links);
    heatmap.update(devices);
    renderDeviceList(devices);
  });

  socket.on('new_device', payload => {
    alerts.addNewDevice(payload);
  });

  socket.on('alert', payload => {
    alerts.addAlert(payload);
  });

  const nodeDetail = document.getElementById('node-detail');
  const nodeDetailClose = document.getElementById('node-detail-close');
  let selectedMac = null;

  graph.onSelect(mac => {
    if (!mac) { hideNodeDetail(); return; }
    selectedMac = mac;
    showNodeDetail(mac);
    document.querySelectorAll('.device-item').forEach(el => {
      el.classList.toggle('selected', el.dataset.mac === mac);
    });
  });

  nodeDetailClose.addEventListener('click', hideNodeDetail);

  function showNodeDetail(mac) {
    const dev = graph.getNodeDevice(mac);
    if (!dev) return;

    document.getElementById('nd-hostname').textContent = dev.hostname || dev.ip || mac;
    document.getElementById('nd-ip').textContent = dev.ip || '—';
    document.getElementById('nd-mac').textContent = dev.mac || '—';
    document.getElementById('nd-vendor').textContent = dev.vendor || '—';
    document.getElementById('nd-latency').textContent   =
      dev.latency_ms != null ? `${dev.latency_ms.toFixed(1)} ms` : 'timeout';
    document.getElementById('nd-lastseen').textContent  =
      dev.last_seen ? _fmtTime(dev.last_seen) : '—';

    const statusEl = document.getElementById('nd-status');
    statusEl.textContent = dev.status || '—';
    statusEl.style.color = dev.status === 'online' ? '#3fb950' :
                           dev.status === 'offline' ? '#484f58' : '#f85149';

    nodeDetail.style.display = 'block';
  }

  function hideNodeDetail() {
    nodeDetail.style.display = 'none';
    selectedMac = null;
    document.querySelectorAll('.device-item').forEach(el => el.classList.remove('selected'));
  }

  function renderDeviceList(devices) {
    const list = document.getElementById('device-list');
    if (!devices.length) {
      list.innerHTML = '<p class="empty-msg">Scanning network…</p>';
      document.getElementById('device-list-count').textContent = '0';
      return;
    }

    const sorted = [...devices].sort((a, b) => {
      if (a.status !== b.status) return a.status === 'online' ? -1 : 1;
      return (a.ip || '').localeCompare(b.ip || '', undefined, { numeric: true });
    });

    document.getElementById('device-list-count').textContent = sorted.length;

    list.innerHTML = '';
    for (const dev of sorted) {
      const item = document.createElement('div');
      item.className = 'device-item' + (dev.mac === selectedMac ? ' selected' : '');
      item.dataset.mac = dev.mac;

      const statusClass = dev.status === 'online' ? 'online' : 'offline';
      const latency     = _renderLatency(dev.latency_ms, dev.status);
      const label       = dev.hostname || dev.ip || dev.mac;

      item.innerHTML = `
        <span class="device-status-dot ${statusClass}"></span>
        <div class="device-info">
          <div class="device-ip">${_esc(dev.ip || dev.mac)}</div>
          <div class="device-hostname">${_esc(label !== dev.ip ? label : (dev.vendor || '—'))}</div>
        </div>
        <span class="device-latency ${latency.cls}">${latency.text}</span>
      `;

      item.addEventListener('click', () => {
        document.querySelectorAll('.device-item').forEach(el => el.classList.remove('selected'));
        item.classList.add('selected');
        selectedMac = dev.mac;
        graph.selectNode(dev.mac);
        showNodeDetail(dev.mac);
      });

      list.appendChild(item);
    }
  }

  function _renderLatency(ms, status) {
    if (status !== 'online' || ms == null) return { cls: 'latency-timeout', text: '—' };
    if (ms < 10) return { cls: 'latency-low', text: `${ms.toFixed(0)} ms` };
    if (ms < 50) return { cls: 'latency-mid', text: `${ms.toFixed(0)} ms` };
    if (ms < 150) return { cls: 'latency-high', text: `${ms.toFixed(0)} ms` };
    return { cls: 'latency-very-high', text: `${ms.toFixed(0)} ms` };
  }

  document.getElementById('btn-fit').addEventListener('click', () => graph.fit());

  const btnPhysics = document.getElementById('btn-physics');
  btnPhysics.addEventListener('click', () => {
    const enabled = graph.togglePhysics();
    btnPhysics.textContent = enabled ? '⚡ Physics' : '🔒 Locked';
    btnPhysics.style.color = enabled ? '' : '#3fb950';
  });

  document.getElementById('btn-clear-alerts').addEventListener('click', () => alerts.clear());

  const _startTime = Date.now();
  const uptimeEl = document.getElementById('stat-uptime');

  function _tick() {
    const s = Math.floor((Date.now() - _startTime) / 1000);
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    uptimeEl.textContent = [h, m, sec].map(v => String(v).padStart(2, '0')).join(':');
  }
  setInterval(_tick, 1000);
  _tick();

  function _fmtTime(unixTs) {
    const d = new Date(unixTs * 1000);
    const p = v => String(v).padStart(2, '0');
    return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  function _esc(str) {
    return String(str || '—')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }
})();
