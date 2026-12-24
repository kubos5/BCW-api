// Punto d'ingresso per Cloudflare Workers (vedi wrangler.toml).

import { createApp } from './app.js';
import { checkVoidedPurchases } from './plus.js';

const handle = createApp();

export default {
  fetch(request, env) {
    return handle(request, env);
  },
  /** Una volta al giorno (`crons` in wrangler.toml): rimborsi di BCW+ su Google Play. */
  async scheduled(event, env) {
    await checkVoidedPurchases({ env, now: Date.now(), fetch: (...args) => fetch(...args) });
  },
};
