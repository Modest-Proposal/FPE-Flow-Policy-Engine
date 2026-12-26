// SPDX-License-Identifier: Apache-2.0
// Minimal LuCI runtime compatibility shim for fpe-web.
// Loads unmodified FPE vanilla-JS views and modules from /luci-static/resources/.
(function () {
  'use strict';

  if (!String.prototype.format) {
    String.prototype.format = function (...args) {
      let idx = 0;
      return this.replace(/%(%|(?:\.(\d+))?([sdif]))/g, (match, token, prec, spec) => {
        if (token === '%') return '%';
        const val = args[idx++];
        if (spec === 's') return val == null ? '' : String(val);
        if (spec === 'd' || spec === 'i') return String(Number.isFinite(Number(val)) ? Math.trunc(Number(val)) : 0);
        if (spec === 'f') {
          const num = Number(val);
          if (!Number.isFinite(num)) return '0';
          return prec != null ? num.toFixed(Number(prec)) : String(num);
        }
        return match;
      });
    };
  }

  window._ = function (text) {
    return text == null ? '' : String(text);
  };

  const BOOL_ATTRS = new Set([
    'disabled', 'hidden', 'checked', 'selected', 'required', 'open', 'readonly', 'readOnly', 'multiple'
  ]);

  function appendChildren(el, children) {
    if (children == null || children === false) return;
    if (Array.isArray(children)) {
      for (const child of children) appendChildren(el, child);
      return;
    }
    if (children instanceof Node) {
      el.appendChild(children);
      return;
    }
    el.appendChild(document.createTextNode(String(children)));
  }

  window.E = function (tag, attrs, children) {
    if (typeof tag !== 'string') return tag;
    const el = document.createElement(tag);
    if (attrs != null && (typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs))) {
      children = attrs;
      attrs = null;
    }
    if (attrs && typeof attrs === 'object') {
      for (const [key, val] of Object.entries(attrs)) {
        if (val == null || val === false) continue;
        if (typeof val === 'function') {
          el.addEventListener(key, val);
        } else if (key === 'style' && typeof val === 'object') {
          Object.assign(el.style, val);
        } else if (BOOL_ATTRS.has(key)) {
          const prop = key === 'readonly' ? 'readOnly' : key;
          el[prop] = Boolean(val);
          if (val) el.setAttribute(key.toLowerCase(), '');
        } else if (key === 'className') {
          el.className = String(val);
        } else {
          el.setAttribute(key, String(val));
        }
      }
    }
    appendChildren(el, children);
    return el;
  };

  const ROUTE_MAP = {
    '': '/',
    liveflows: '/',
    rules: '/rules',
    queues: '/queues',
    settings: '/settings'
  };

  window.L = {
    url(...parts) {
      const cleaned = parts.filter(p => p != null && p !== '').map(String);
      if (cleaned[0] === 'admin' && cleaned[1] === 'network' && cleaned[2] === 'fpe') {
        const page = cleaned[3] || '';
        return ROUTE_MAP[page] || ('/' + page);
      }
      if (cleaned[0] === 'admin' && cleaned[1] === 'status' && (cleaned[2] === 'fpe' || cleaned[2] === 'fpe-queues')) {
        return '/queues';
      }
      return '/' + cleaned.join('/');
    },
    resource(...parts) {
      let path = '/luci-static/resources';
      for (const part of parts) {
        if (part == null || part === '') continue;
        const s = String(part);
        if (s.startsWith('?') || s.startsWith('#')) {
          path += s;
        } else {
          path += '/' + s.replace(/^\/+/, '');
        }
      }
      return path;
    }
  };

  function makeClass(proto) {
    const obj = Object.create(null);
    Object.assign(obj, proto);
    obj.extend = function (sub) {
      const next = Object.create(obj);
      Object.assign(next, sub);
      next.extend = obj.extend;
      return next;
    };
    return obj;
  }

  const baseclass = makeClass({});
  const view = makeClass({
    load() { return Promise.resolve(); },
    render() { return E('div'); }
  });

  const rpc = {
    declare(opts) {
      const object = opts.object;
      const method = opts.method;
      const paramNames = Array.isArray(opts.params) ? opts.params : [];
      return async function (...args) {
        const params = {};
        for (let i = 0; i < paramNames.length; i++) {
          if (args[i] !== undefined) {
            params[paramNames[i]] = args[i];
          }
        }
        const resp = await fetch('/api/rpc', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-FPE-RPC': '1'
          },
          body: JSON.stringify({ object, method, params })
        });
        if (!resp.ok) {
          const text = await resp.text().catch(() => resp.statusText);
          throw new Error(text || ('RPC HTTP ' + resp.status));
        }
        const data = await resp.json();
        return data;
      };
    }
  };

  const pollTimers = new Map();
  const poll = {
    add(fn, intervalSec) {
      if (typeof fn !== 'function') return;
      poll.remove(fn);
      const ms = Math.max(500, (Number(intervalSec) || 5) * 1000);
      let inflight = false;
      const id = setInterval(async () => {
        if (inflight || document.hidden) return;
        inflight = true;
        try {
          await fn();
        } catch (err) {
          console.error('FPE poll error:', err);
        } finally {
          inflight = false;
        }
      }, ms);
      pollTimers.set(fn, id);
    },
    remove(fn) {
      const id = pollTimers.get(fn);
      if (id != null) {
        clearInterval(id);
        pollTimers.delete(fn);
      }
    }
  };

  const ui = {
    addNotification(title, content, type) {
      const host = document.getElementById('fpe-notifications');
      if (!host) return;
      const body = E('div', {});
      if (title) body.appendChild(E('strong', {}, title));
      if (content) appendChildren(body, content);
      const close = E('button', {
        type: 'button',
        class: 'cbi-button',
        'aria-label': 'Dismiss',
        click() { box.remove(); }
      }, '×');
      const box = E('div', { class: 'fpe-shell-notice ' + (type || 'info'), role: 'status' }, [body, close]);
      host.appendChild(box);
      if (type !== 'error') {
        setTimeout(() => { if (box.isConnected) box.remove(); }, 6000);
      }
    }
  };

  const BUILTINS = { baseclass, view, rpc, poll, ui };
  const moduleCache = new Map();

  async function loadModule(name) {
    if (BUILTINS[name]) return BUILTINS[name];
    if (moduleCache.has(name)) return moduleCache.get(name);

    const promise = (async () => {
      const relPath = name.replace(/\./g, '/') + '.js';
      const resp = await fetch('/luci-static/resources/' + relPath);
      if (!resp.ok) {
        throw new Error('Failed to load module ' + name + ' (HTTP ' + resp.status + ')');
      }
      const source = await resp.text();
      const deps = [];
      const reqRegex = /['"]require\s+([a-zA-Z0-9_.-]+)(?:\s+as\s+([a-zA-Z0-9_$]+))?['"]\s*;/g;
      let m;
      while ((m = reqRegex.exec(source)) !== null) {
        const modName = m[1];
        const alias = m[2] || modName.split('.').pop();
        deps.push({ modName, alias });
      }
      const resolved = await Promise.all(deps.map(d => loadModule(d.modName)));
      const argNames = deps.map(d => d.alias);
      const factory = new Function(...argNames, source + '\n//# sourceURL=/luci-static/resources/' + relPath);
      return factory(...resolved);
    })();

    moduleCache.set(name, promise);
    return promise;
  }

  function resolveViewName(pathname) {
    const clean = pathname.replace(/\/+$/, '') || '/';
    switch (clean) {
      case '/':
      case '/liveflows':
        return { route: 'liveflows', mod: 'view.fpe.liveflows' };
      case '/rules':
        return { route: 'rules', mod: 'view.fpe.rules' };
      case '/queues':
        return { route: 'queues', mod: 'view.fpe.queues' };
      case '/settings':
        return { route: 'settings', mod: 'view.fpe.settings' };
      default:
        return { route: 'liveflows', mod: 'view.fpe.liveflows' };
    }
  }

  async function boot() {
    const main = document.getElementById('maincontent');
    const { route, mod } = resolveViewName(window.location.pathname);
    for (const a of document.querySelectorAll('.fpe-shell-nav a')) {
      a.classList.toggle('active', a.dataset.route === route);
    }
    try {
      const viewObj = await loadModule(mod);
      const instance = Object.create(viewObj);
      const loaded = typeof instance.load === 'function' ? await instance.load() : undefined;
      const rendered = typeof instance.render === 'function' ? await instance.render(loaded) : null;
      main.replaceChildren();
      if (rendered) appendChildren(main, rendered);
    } catch (err) {
      console.error('FPE boot error:', err);
      main.replaceChildren(
        E('div', { class: 'cbi-section' }, [
          E('h3', {}, 'Unable to load FPE view'),
          E('p', {}, err.message || String(err))
        ])
      );
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
