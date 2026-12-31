/**
 * Parsa VPN — Cloudflare Edge Guard & Subscription Cache Worker
 *
 * - Caches ?sub= and ?qr= for 3 minutes (strips no-store inside Worker cache + 1 retry)
 * - Blocks scanners, bots, and sensitive files (.json/.log/.env/wp-*) at the edge
 * - Relays proxy.php with ZERO retries and intact Referer (x_padding) headers
 * - Allows HEAD on health.php / NoRoot-Panel.php for free UptimeRobot checks
 */

const SUB_CACHE_TTL_SEC = 180;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const basePrefix = (env.BASE_PREFIX || '').replace(/\/+$/, '');
    const originHost = env.ORIGIN_HOST || '';

    const cleanPath = url.pathname.replace(/\/{2,}/g, '/');

    const proxyPath = `${basePrefix}/proxy.php`;
    const panelPath = `${basePrefix}/NoRoot-Panel.php`;
    const healthPath = `${basePrefix}/health.php`;
    const cronPath = `${basePrefix}/cron.php`;

    const isProxy = cleanPath === proxyPath || cleanPath.startsWith(`${proxyPath}/`);
    const isPanel = cleanPath === panelPath;
    const isHealth = cleanPath === healthPath;
    const isCron = cleanPath === cronPath && url.searchParams.has('token');

    if (!isProxy && !isPanel && !isHealth && !isCron) {
      return new Response('Not Found', { status: 404 });
    }

    const allowedMethods = isHealth || isPanel ? ['GET', 'POST', 'HEAD'] : ['GET', 'POST'];
    if (!allowedMethods.includes(method)) {
      return new Response('Method Not Allowed', { status: 405 });
    }

    if (isProxy) {
      let sid = url.searchParams.get('x_session') || '';
      if (!sid && cleanPath.length > proxyPath.length) {
        const rest = cleanPath.slice(proxyPath.length).replace(/^\/+|\/+$/g, '');
        if (rest) {
          const parts = rest.split('/');
          if (parts[0] === 'warp') parts.shift();
          if (parts[0]) {
            try { sid = decodeURIComponent(parts[0]); } catch { return new Response('Bad Request', { status: 400 }); }
          }
        }
      }
      if (sid && !/^[a-zA-Z0-9_-]{8,64}$/.test(sid)) {
        return new Response('Bad Request', { status: 400 });
      }
    }

    const originUrl = new URL(url.toString());
    originUrl.pathname = cleanPath;
    if (originHost) originUrl.hostname = originHost;

    // Cache ?sub= and ?qr= (GET only)
    const subToken = url.searchParams.get('sub') || url.searchParams.get('qr') || '';
    if (isPanel && method === 'GET' && subToken !== '') {
      if (!/^[a-f0-9]{16,64}$/i.test(subToken)) {
        return new Response('Not Found', { status: 404 });
      }

      const cache = caches.default;
      const cacheKey = new Request(url.toString(), { method: 'GET' });
      const cached = await cache.match(cacheKey);
      if (cached) {
        const hitHeaders = new Headers(cached.headers);
        hitHeaders.set('Cache-Control', 'no-store');
        hitHeaders.set('X-Parsa-Cache', 'HIT');
        return new Response(cached.body, { status: cached.status, headers: hitHeaders });
      }

      const resp = await safeOriginFetch(originUrl, request, 1);
      if (!resp) {
        return new Response('Origin Temporarily Unavailable', { status: 504 });
      }

      if (resp.status === 200) {
        const bodyBuf = await resp.arrayBuffer();
        const cacheHeaders = new Headers(resp.headers);
        cacheHeaders.delete('Set-Cookie');
        cacheHeaders.delete('Pragma');
        cacheHeaders.set('Cache-Control', `public, max-age=${SUB_CACHE_TTL_SEC}`);
        ctx.waitUntil(cache.put(cacheKey, new Response(bodyBuf, { status: 200, headers: cacheHeaders })));

        const outHeaders = new Headers(resp.headers);
        outHeaders.set('Cache-Control', 'no-store');
        outHeaders.set('X-Parsa-Cache', 'MISS');
        return new Response(bodyBuf, { status: 200, headers: outHeaders });
      }

      return resp;
    }

    // Direct pass-through for proxy.php / panel / health / cron (NO retry on proxy!)
    const headers = new Headers(request.headers);
    if (originHost) headers.set('Host', originHost);

    return fetch(originUrl.toString(), {
      method,
      headers,
      body: method === 'GET' || method === 'HEAD' ? undefined : request.body,
      redirect: 'manual',
    });
  },
};

async function safeOriginFetch(originUrl, originalRequest, retries = 1) {
  for (let i = 0; i <= retries; i++) {
    try {
      const resp = await fetch(originUrl.toString(), {
        method: 'GET',
        headers: originalRequest.headers,
        redirect: 'manual',
      });
      if (resp.status < 500 || i === retries) return resp;
    } catch {
      if (i === retries) return null;
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  return null;
}