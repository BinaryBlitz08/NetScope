(function () {
  'use strict';

  const MAX_ALERTS = 50;

  const SEVERITY_ICONS = {
    info: 'ℹ',
    warning: '⚠',
    critical: '🚨',
    new_device: '🆕',
  };

  const SEVERITY_LABELS = {
    info: 'Info',
    warning: 'Warning',
    critical: 'Critical',
    new_device: 'New Device',
  };

  class AlertManager {
    constructor(listId, countBadgeId) {
      this._list = document.getElementById(listId);
      this._badge = document.getElementById(countBadgeId);
      this._count = 0;
      this._cards = [];
    }

    addAlert({ severity = 'info', title, description, device_ip, ts }) {
      this._append(severity, title, description, device_ip, ts);
    }

    addNewDevice({ ip, mac, hostname, vendor, ts }) {
      const label = hostname || ip || mac;
      this._append(
        'new_device',
        `New device joined`,
        `${label}  ·  ${mac}${vendor ? '  ·  ' + vendor : ''}`,
        ip,
        ts
      );
    }

    clear() {
      this._cards = [];
      this._count = 0;
      this._list.innerHTML = '<p class="empty-msg">No alerts yet.</p>';
      this._updateBadge();
    }

    _append(severity, title, description, deviceIp, ts) {
      if (this._cards.length >= MAX_ALERTS) {
        const oldest = this._cards.shift();
        if (oldest && oldest.el && oldest.el.parentNode) {
          oldest.el.parentNode.removeChild(oldest.el);
        }
      }

      const empty = this._list.querySelector('.empty-msg');
      if (empty) empty.remove();

      const id = `alert-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      const card = document.createElement('div');
      card.className = `alert-card ${severity}`;
      card.id = id;

      const icon = SEVERITY_ICONS[severity] || 'ℹ';
      const label = SEVERITY_LABELS[severity] || severity;
      const time  = ts ? _fmtTime(ts) : _fmtTime(Date.now() / 1000);

      card.innerHTML = `
        <button class="alert-dismiss" title="Dismiss">✕</button>
        <div class="alert-title">${icon} ${_esc(title)}</div>
        <div class="alert-desc">${_esc(description)}</div>
        <div class="alert-time">${label} · ${time}</div>
      `;

      card.querySelector('.alert-dismiss').addEventListener('click', () => {
        card.style.opacity = '0';
        card.style.transform = 'translateX(20px)';
        card.style.transition = 'all 0.2s';
        setTimeout(() => {
          if (card.parentNode) card.parentNode.removeChild(card);
          this._cards = this._cards.filter(c => c.id !== id);
          this._count = Math.max(0, this._count - 1);
          this._updateBadge();
          if (this._cards.length === 0) {
            this._list.innerHTML = '<p class="empty-msg">No alerts yet.</p>';
          }
        }, 200);
      });

      this._list.insertBefore(card, this._list.firstChild);
      this._cards.push({ id, el: card });
      this._count++;
      this._updateBadge();

      if (severity === 'critical') {
        _flashScreen();
      }
    }

    _updateBadge() {
      if (this._badge) {
        this._badge.textContent = this._count;
      }
    }
  }

  function _esc(str) {
    return String(str || '—')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  function _fmtTime(unixTs) {
    const d = new Date(unixTs * 1000);
    const p = v => String(v).padStart(2, '0');
    return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  function _flashScreen() {
    const flash = document.createElement('div');
    flash.style.cssText = [
      'position:fixed', 'inset:0', 'pointer-events:none', 'z-index:9999',
      'background:rgba(248,81,73,0.12)', 'animation:fadeIn 0.1s ease reverse',
    ].join(';');
    document.body.appendChild(flash);
    setTimeout(() => flash.remove(), 400);
  }

  window.AlertManager = AlertManager;
})();
