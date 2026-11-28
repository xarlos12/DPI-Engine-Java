// Typed API client — all requests go to /api (proxied in dev, same origin in prod)

const BASE = '/api';

async function request(method, path, body) {
  const opts = { method, headers: {} };
  if (body instanceof FormData) {
    opts.body = body;
  } else if (body) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(BASE + path, opts);
  const json = await res.json().catch(() => ({ error: 'Invalid response' }));
  if (!res.ok) throw Object.assign(new Error(json.error || res.statusText), { status: res.status, json });
  return json;
}

export const api = {
  health:    ()                   => request('GET',  '/health'),
  apps:      ()                   => request('GET',  '/apps'),
  presets:   ()                   => request('GET',  '/presets'),
  samples:   ()                   => request('GET',  '/samples'),

  /** @param {FormData} form */
  analyze:   (form)               => request('POST', '/analyze', form),

  downloadUrl: (id)               => `${BASE}/download/${id}`,
};
