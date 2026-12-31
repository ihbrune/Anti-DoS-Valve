/**
 * HTMX-Lite: Autonomous fallback engine for hx-get, hx-trigger, hx-target, and hx-swap.
 * Enables zero-dependency, 100% offline execution of reactive dashboard updates.
 */
(function() {
    function initHtmxElements(root) {
        if (window.htmx && window.htmx.version) {
            // Full HTMX already loaded from CDN
            return;
        }

        const scope = root || document;
        scope.querySelectorAll('[hx-get]').forEach(el => {
            if (el.__htmx_bound) return;
            el.__htmx_bound = true;

            const url = el.getAttribute('hx-get');
            const targetSel = el.getAttribute('hx-target');
            const trigger = el.getAttribute('hx-trigger') || 'click';
            const swap = el.getAttribute('hx-swap') || 'innerHTML';

            function executeSwap() {
                const targetEl = targetSel ? document.querySelector(targetSel) : el;
                if (!targetEl) return;

                el.classList.add('htmx-request');
                fetch(url, { headers: { 'HX-Request': 'true' } })
                    .then(res => {
                        if (!res.ok) throw new Error('HTTP ' + res.status);
                        return res.text();
                    })
                    .then(html => {
                        if (swap === 'outerHTML') {
                            const parent = targetEl.parentNode;
                            targetEl.outerHTML = html;
                            initHtmxElements(parent || document);
                        } else {
                            targetEl.innerHTML = html;
                            initHtmxElements(targetEl);
                        }
                        el.classList.remove('htmx-request');
                    })
                    .catch(err => {
                        console.warn('HTMX update error:', err);
                        el.classList.remove('htmx-request');
                    });
            }

            if (trigger.startsWith('every ')) {
                const intervalSec = parseInt(trigger.replace('every ', '').replace('s', ''), 10) || 10;
                setInterval(executeSwap, intervalSec * 1000);
            } else if (trigger === 'load') {
                executeSwap();
            } else {
                el.addEventListener(trigger, e => {
                    e.preventDefault();
                    executeSwap();
                });
            }
        });
    }

    document.addEventListener('DOMContentLoaded', () => initHtmxElements(document));
    window.initHtmxElements = initHtmxElements;

    /**
     * CSP-friendly replacement for hx-on::after-request="htmx.ajax(...)".
     * An element with data-refresh-after="<url>" and data-refresh-target="<selector>" reloads the target
     * from the given URL once its own HTMX request has finished. No attribute-defined JavaScript is
     * evaluated, so the page does not need 'unsafe-eval'.
     */
    document.addEventListener('htmx:finally:request', function(e) {
        const el = e.target;
        if (!el || !el.getAttribute || !window.htmx || !window.htmx.ajax) return;
        const url = el.getAttribute('data-refresh-after');
        const target = el.getAttribute('data-refresh-target');
        if (url && target && url.startsWith('/')) {
            window.htmx.ajax('GET', url, target);
        }
    });

    /**
     * CSRF token propagation for HTMX 4 (X-CSRF-Token header) and standard HTML POST forms (_csrf input).
     * Reads the session-bound _adc_csrf cookie issued alongside the HttpOnly _adc_session cookie.
     */
    function readCsrfCookie() {
        const prefix = '_adc_csrf=';
        const parts = document.cookie ? document.cookie.split(';') : [];
        for (let i = 0; i < parts.length; i++) {
            const c = parts[i].trim();
            if (c.startsWith(prefix)) {
                return decodeURIComponent(c.substring(prefix.length));
            }
        }
        return '';
    }

    document.addEventListener('htmx:config:request', function(e) {
        const req = e && e.detail && e.detail.ctx && e.detail.ctx.request;
        if (!req) return;
        const method = (req.method || 'GET').toUpperCase();
        if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
            const token = readCsrfCookie();
            if (token) {
                req.headers = req.headers || {};
                req.headers['X-CSRF-Token'] = token;
            }
        }
    });

    document.addEventListener('submit', function(e) {
        const form = e.target;
        if (!form || form.tagName !== 'FORM') return;
        const method = (form.getAttribute('method') || 'GET').toUpperCase();
        if (method === 'GET' || method === 'HEAD') return;
        const token = readCsrfCookie();
        if (!token) return;
        let input = form.querySelector('input[name="_csrf"]');
        if (!input) {
            input = document.createElement('input');
            input.type = 'hidden';
            input.name = '_csrf';
            form.appendChild(input);
        }
        input.value = token;
    }, true);
    document.addEventListener('formdata', function(e) {
        const form = e.target;
        if (!form || form.tagName !== 'FORM') return;
        const method = (form.getAttribute('method') || 'GET').toUpperCase();
        if (method === 'GET' || method === 'HEAD') return;
        const token = readCsrfCookie();
        if (token && e.formData && !e.formData.get('_csrf')) {
            e.formData.set('_csrf', token);
        }
    });
})();
