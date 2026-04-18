(function () {
  'use strict';

  const STATUS_COLOURS = {
    online: { bg: '#1a3a2e', border: '#3fb950', text: '#3fb950' },
    offline: { bg: '#1c1c26', border: '#484f58', text: '#484f58' },
    flagged: { bg: '#3a1c1c', border: '#f85149', text: '#f85149' },
  };

  function nodeColour(status) {
    return STATUS_COLOURS[status] || STATUS_COLOURS.offline;
  }

  function edgeWidth(bytes) {
    if (!bytes) return 1;
    if (bytes < 10_000) return 1;
    if (bytes < 100_000) return 2;
    if (bytes < 1_000_000) return 3;
    return 5;
  }

  function edgeColour(bytes) {
    if (!bytes) return 'rgba(56,139,253,0.25)';
    if (bytes < 10_000) return 'rgba(56,139,253,0.4)';
    if (bytes < 500_000) return 'rgba(57,208,216,0.6)';
    return 'rgba(227,179,65,0.8)';
  }

  const visOptions = {
    nodes: {
      shape: 'dot',
      size: 16,
      font: {
        size: 12,
        color: '#e6edf3',
        face: 'Inter, system-ui, sans-serif',
        background: 'rgba(13,21,36,0.85)',
        strokeWidth: 0,
      },
      borderWidth: 2,
      borderWidthSelected: 3,
      shadow: { enabled: true, color: 'rgba(56,139,253,0.35)', size: 12 },
    },
    edges: {
      width: 1.5,
      smooth: { type: 'continuous', roundness: 0.3 },
      arrows: { to: { enabled: false } },
      hoverWidth: 2.5,
    },
    physics: {
      enabled: true,
      barnesHut: {
        gravitationalConstant: -6000,
        centralGravity: 0.3,
        springLength: 120,
        springConstant: 0.04,
        damping: 0.12,
      },
      stabilization: { iterations: 200 },
    },
    interaction: {
      hover: true,
      tooltipDelay: 200,
      zoomView: true,
      dragView: true,
    },
    layout: { improvedLayout: true }
  };

  class GraphManager {
    constructor(containerId) {
      this._container = document.getElementById(containerId);
      this._nodes = new vis.DataSet([]);
      this._edges = new vis.DataSet([]);
      this._network = new vis.Network(
        this._container,
        { nodes: this._nodes, edges: this._edges },
        visOptions
      );
      this._onSelectCb = null;
      this._physicsEnabled = true;

      this._network.on('click', evt => {
        if (evt.nodes.length && this._onSelectCb) {
          this._onSelectCb(evt.nodes[0]);
        } else if (!evt.nodes.length && this._onSelectCb) {
          this._onSelectCb(null);
        }
      });

      this._network.once('stabilizationIterationsDone', () => {
        setTimeout(() => {
          if (this._physicsEnabled) {
            this._network.setOptions({ physics: { enabled: false } });
            this._physicsEnabled = false;
          }
        }, 1500);
      });
    }

    update(devices, links) {
      const incomingIds = new Set();

      for (const dev of devices) {
        const id = dev.mac;
        const status = dev.status || 'offline';
        const col = nodeColour(status);
        const label = dev.hostname || dev.ip || dev.mac;

        incomingIds.add(id);

        const nodeData = {
          id,
          label,
          title: `${dev.ip} · ${dev.mac}`,
          color: { background: col.bg, border: col.border, highlight: { background: col.bg, border: '#58a6ff' } },
          font: { color: col.text },
          size: status === 'online' ? 16 : 11,
          _dev: dev,
        };

        if (this._nodes.get(id)) {
          this._nodes.update(nodeData);
        } else {
          this._nodes.add(nodeData);
          this._network.setOptions({ physics: { enabled: true } });
          this._physicsEnabled = true;
          setTimeout(() => {
            this._network.setOptions({ physics: { enabled: false } });
            this._physicsEnabled = false;
          }, 2500);
        }
      }

      const existingIds = this._nodes.getIds();
      for (const id of existingIds) {
        if (!incomingIds.has(id)) this._nodes.remove(id);
      }

      const incomingEdgeIds = new Set();

      for (const link of links) {
        const edgeId = [link.src_mac, link.dst_mac].sort().join('--');
        incomingEdgeIds.add(edgeId);

        if (!this._nodes.get(link.src_mac) || !this._nodes.get(link.dst_mac)) continue;

        const edgeData = {
          id: edgeId,
          from: link.src_mac,
          to: link.dst_mac,
          width: edgeWidth(link.bytes),
          color: { color: edgeColour(link.bytes), highlight: '#58a6ff', hover: '#58a6ff' },
          title: `${link.name_a} ↔ ${link.name_b}\n${link.packets} pkts · ${_fmtBytes(link.bytes)}`,
        };

        if (this._edges.get(edgeId)) {
          this._edges.update(edgeData);
        } else {
          this._edges.add(edgeData);
        }
      }

      for (const id of this._edges.getIds()) {
        if (!incomingEdgeIds.has(id)) this._edges.remove(id);
      }

      const badge = document.getElementById('graph-device-count');
      if (badge) badge.textContent = `${this._nodes.length} nodes · ${this._edges.length} links`;
    }

    selectNode(mac) {
      this._network.selectNodes([mac]);
      this._network.focus(mac, { scale: 1.4, animation: { duration: 500, easingFunction: 'easeInOutQuad' } });
    }

    fit() {
      this._network.fit({ animation: { duration: 600, easingFunction: 'easeInOutQuad' } });
    }

    togglePhysics() {
      this._physicsEnabled = !this._physicsEnabled;
      this._network.setOptions({ physics: { enabled: this._physicsEnabled } });
      return this._physicsEnabled;
    }

    onSelect(cb) { this._onSelectCb = cb; }

    getNodeDevice(mac) {
      const n = this._nodes.get(mac);
      return n ? n._dev : null;
    }
  }

  function _fmtBytes(b) {
    if (!b) return '0 B';
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    return `${(b / 1024 / 1024).toFixed(2)} MB`;
  }

  window.GraphManager = GraphManager;
})();
