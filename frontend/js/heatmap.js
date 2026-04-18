(function () {
  'use strict';

  const HISTORY_BUCKETS = 60;
  const CELL_W = 10;
  const CELL_H = 22;
  const MARGIN = { top: 6, right: 12, bottom: 18, left: 110 };

  const colourScale = d3.scaleSequential()
    .domain([0, 300])
    .interpolator(d3.interpolateRgbBasis([
      '#1a3a5c',
      '#39d0d8',
      '#d29922',
      '#f85149',
    ]));

  const TIMEOUT_COLOUR = '#1c1c26';

  class HeatmapManager {
    constructor(containerId) {
      this._containerId = containerId;
      this._container = document.getElementById(containerId);
      this._history = {};
      this._svg     = null;
      this._g       = null;
      this._tooltip = null;
      this._devOrder = [];
      this._init();
    }

    _init() {
      this._tooltip = d3.select('body')
        .append('div')
        .attr('class', 'heatmap-tooltip')
        .style('position', 'fixed')
        .style('pointer-events', 'none')
        .style('padding', '6px 10px')
        .style('background', 'rgba(13,21,36,0.95)')
        .style('border', '1px solid rgba(56,139,253,0.4)')
        .style('border-radius', '6px')
        .style('font-size', '11px')
        .style('font-family', '"JetBrains Mono", monospace')
        .style('color', '#e6edf3')
        .style('display', 'none')
        .style('z-index', '999');
    }

    update(devices) {
      for (const dev of devices) {
        if (!this._history[dev.mac]) {
          this._history[dev.mac] = Array(HISTORY_BUCKETS).fill(null);
          this._devOrder.push(dev.mac);
        }
        this._history[dev.mac].shift();
        this._history[dev.mac].push(
          (dev.latency_ms != null && dev.status === 'online') ? dev.latency_ms : null
        );
      }

      const liveMacs = new Set(devices.map(d => d.mac));
      this._devOrder = this._devOrder.filter(mac => liveMacs.has(mac));
      for (const mac of Object.keys(this._history)) {
        if (!liveMacs.has(mac)) delete this._history[mac];
      }

      this._render(devices);
    }

    _render(devices) {
      const devMap = Object.fromEntries(devices.map(d => [d.mac, d]));
      const macs = this._devOrder.filter(mac => this._history[mac]);

      const nRows = macs.length;
      const nCols = HISTORY_BUCKETS;

      const width = MARGIN.left + nCols * CELL_W + MARGIN.right;
      const height = MARGIN.top + nRows * CELL_H + MARGIN.bottom;

      const container = this._container;
      if (!container) return;

      d3.select(container).selectAll('svg').remove();

      const svg = d3.select(container)
        .append('svg')
        .attr('width', width)
        .attr('height', height);

      this._svg = svg;

      const g = svg.append('g')
        .attr('transform', `translate(${MARGIN.left},${MARGIN.top})`);

      g.selectAll('.y-label')
        .data(macs)
        .join('text')
        .attr('class', 'y-label')
        .attr('x', -6)
        .attr('y', (_, i) => i * CELL_H + CELL_H / 2 + 1)
        .attr('dy', '0.35em')
        .attr('text-anchor', 'end')
        .attr('font-size', 10)
        .attr('font-family', '"JetBrains Mono", monospace')
        .attr('fill', '#8b949e')
        .text(mac => {
          const dev = devMap[mac];
          return dev ? (dev.hostname || dev.ip || mac.slice(-8)) : mac.slice(-8);
        });

      const timeLabels = ['-5m', '-4m', '-3m', '-2m', '-1m', 'now'];
      const labelPositions = [0, 12, 24, 36, 48, 59];
      g.selectAll('.x-label')
        .data(labelPositions)
        .join('text')
        .attr('class', 'x-label')
        .attr('x', i => i * CELL_W + CELL_W / 2)
        .attr('y', nRows * CELL_H + 14)
        .attr('text-anchor', 'middle')
        .attr('font-size', 9)
        .attr('font-family', 'Inter, sans-serif')
        .attr('fill', '#484f58')
        .text((_, i) => timeLabels[i]);

      const self = this;

      for (let ri = 0; ri < macs.length; ri++) {
        const mac = macs[ri];
        const history = this._history[mac];
        const dev     = devMap[mac];

        g.selectAll(`.row-${ri}`)
          .data(history)
          .join('rect')
          .attr('x', (_, ci) => ci * CELL_W + 1)
          .attr('y', ri * CELL_H + 1)
          .attr('width', CELL_W - 2)
          .attr('height', CELL_H - 4)
          .attr('rx', 2)
          .attr('fill', val => val === null ? TIMEOUT_COLOUR : colourScale(val))
          .attr('opacity', val => val === null ? 0.4 : 0.85)
          .on('mouseover', function(event, val) {
            const label = dev ? (dev.hostname || dev.ip || mac) : mac;
            const latStr = val === null ? 'timeout / no data' : `${val.toFixed(1)} ms`;
            self._tooltip
              .style('display', 'block')
              .html(`<strong>${label}</strong><br/>${latStr}`);
          })
          .on('mousemove', function(event) {
            self._tooltip
              .style('left', (event.clientX + 12) + 'px')
              .style('top', (event.clientY - 28) + 'px');
          })
          .on('mouseout', function() {
            self._tooltip.style('display', 'none');
          });
      }

      if (nRows === 0) {
        g.append('text')
          .attr('x', nCols * CELL_W / 2)
          .attr('y', 30)
          .attr('text-anchor', 'middle')
          .attr('fill', '#484f58')
          .attr('font-size', 12)
          .text('Waiting for device data…');
      }
    }
  }

  window.HeatmapManager = HeatmapManager;
})();
