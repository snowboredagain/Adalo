/**
 * server.js
 * Express API server for NetSuite RESTlet integration.
 *
 * NetSuite Account: XXXXXX
 *
 * Endpoints:
 *   GET /api/salesorders?customerId=###   — fetch sales orders for a customer
 *   GET /health                           — health check (no auth required)
 *
 * Authentication:
 *   All /api/* routes require an API key in the request header:
 *   X-API-Key: your_api_key
 *
 * Environment variables (set in Render dashboard):
 *   API_KEY             — your chosen API key for this server
 *   NS_ACCOUNT_ID       — your Netsuite Account ID
 *   NS_CONSUMER_KEY     — from NetSuite Integration record
 *   NS_CONSUMER_SECRET  — from NetSuite Integration record
 *   NS_TOKEN_ID         — from NetSuite Access Token record
 *   NS_TOKEN_SECRET     — from NetSuite Access Token record
 *   PORT                — (optional) defaults to 3000
 *
 * Run locally:
 *   npm install express
 *   node server.js
 */

'use strict';

const express      = require('express');
const { makeRequest } = require('./generate-jwt');

const app  = express();
const PORT = process.env.PORT || 3000;

// NetSuite RESTlet config
const NS_ACCOUNT_ID  = process.env.NS_ACCOUNT_ID || '4130572';
const NS_SCRIPT_ID   = process.env.NS_SCRIPT_ID  || '813';
const NS_DEPLOY_ID   = process.env.NS_DEPLOY_ID  || '1';
const NS_RESTLET_URL = `https://${NS_ACCOUNT_ID}.restlets.api.netsuite.com/app/site/hosting/restlet.nl`;

// Script IDs this server is permitted to invoke via the scriptId query param.
// Add to this set if you deploy additional RESTlets you want exposed here.
const ALLOWED_SCRIPT_IDS = new Set([
  process.env.NS_SALESORDER_SCRIPT_ID,
  process.env.NS_SALESORDER_LINES_SCRIPT_ID,
  process.env.NS_CUSTOMER_INFO_SCRIPT_ID,
  process.env.NS_VERIFY_SCRIPT_ID,
  process.env.NS_CLASSES_SCRIPT_ID,
  process.env.NS_ITEMS_SCRIPT_ID,
  process.env.NS_AVAILABILITY_SCRIPT_ID,
  process.env.NS_PRICE_SCRIPT_ID,
  process.env.NS_ORDER_SCRIPT_ID,
  process.env.NS_CART_SCRIPT_ID,
]);

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------
app.use(express.json({
  verify: (req, res, buf) => { req.rawBody = buf.toString('utf8'); },
}));

app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    console.error('Bad JSON body on', req.path, '| raw:', String(req.rawBody || '').slice(0, 600));
    return res.status(400).json({ error: 'Invalid JSON body', detail: err.message });
  }
  next(err);
});

// Use compression
const compression = require('compression');
app.use(compression());

// Request logger
app.use((req, res, next) => {
  console.log(`[${new Date().toISOString()}] ${req.method} ${req.path}`);
  next();
});

// API key authentication — applied to all /api/* routes
function requireApiKey(req, res, next) {
  const apiKey       = process.env.API_KEY;
  const providedKey  = req.headers['x-api-key'];

  if (!apiKey) {
    console.error('API_KEY environment variable is not set');
    return res.status(500).json({ error: 'Server misconfiguration: API_KEY not set' });
  }

  if (!providedKey || providedKey !== apiKey) {
    return res.status(401).json({ error: 'Unauthorized: invalid or missing X-API-Key header' });
  }

  next();
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

// Health check — no auth required, used by Render to verify the service is up
app.get('/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

const nodemailer = require('nodemailer');

// In-memory lockout store: { entityId: { attempts, lockedUntil } }
const verifyAttempts = {};
const MAX_ATTEMPTS   = 5;
const LOCKOUT_MS     = 60 * 60 * 1000; // 1 hour

const NS_VERIFY_SCRIPT_ID = process.env.NS_VERIFY_SCRIPT_ID;
const NS_VERIFY_DEPLOY_ID = process.env.NS_VERIFY_DEPLOY_ID || '1';

const mailer = nodemailer.createTransport({
  host:   'mail.iceguys.com',
  port:   465,
  secure: true,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

app.get('/api/customer/verify', requireApiKey, async (req, res) => {
  const { entityId, tranNumber, tranAmount } = req.query;
  if (!entityId || !tranNumber || !tranAmount) {
    return res.status(400).json({ error: 'entityId, tranNumber, and tranAmount are required' });
  }

  const key  = entityId.toLowerCase().trim();
  const now  = Date.now();
  const info = verifyAttempts[key] || { attempts: 0, lockedUntil: null };

  // Check lockout
  if (info.lockedUntil && now < info.lockedUntil) {
    const minutesLeft = Math.ceil((info.lockedUntil - now) / 60000);
    return res.status(429).json({
      error:       'Too many failed attempts. Account verification locked.',
      minutesLeft: minutesLeft,
    });
  }

  // Reset if lockout has expired
  if (info.lockedUntil && now >= info.lockedUntil) {
    verifyAttempts[key] = { attempts: 0, lockedUntil: null };
  }

  // Call NetSuite RESTlet
  const params = new URLSearchParams({
    script:    NS_VERIFY_SCRIPT_ID,
    deploy:    NS_VERIFY_DEPLOY_ID,
    entityId,
    tranNumber,
    tranAmount,
  });
  const endpoint = `${NS_RESTLET_URL}?${params.toString()}`;

  let data;
  try {
    data = await makeRequest('GET', endpoint);
  } catch (err) {
    console.error('NetSuite verify error:', err.message);
    return res.status(502).json({ error: 'NetSuite request failed', detail: err.message });
  }

  // Handle failed verification
  if (!data.success) {
    info.attempts += 1;

    if (info.attempts >= MAX_ATTEMPTS) {
      info.lockedUntil    = now + LOCKOUT_MS;
      verifyAttempts[key] = info;
      return res.status(429).json({
        error:       'Too many failed attempts. Account verification locked for 1 hour.',
        minutesLeft: 60,
      });
    }

    verifyAttempts[key] = info;
    return res.status(401).json({
      success:      false,
      reason:       data.reason,
      attemptsLeft: MAX_ATTEMPTS - info.attempts,
    });
  }

  // Success — reset attempts
  delete verifyAttempts[key];

  // Send notification email asynchronously — don't await
  mailer.sendMail({
    from:    process.env.SMTP_USER,
    to:      'sales@iceguys.com',
    subject: `New User Verified: ${data.companyName} (${data.entityId})`,
    text:    `A new user has successfully verified their account.\n\nCompany: ${data.companyName}\nCustomer #: ${data.entityId}\nNetSuite ID: ${data.customerId}\n\nThey have been granted access to the customer portal.`,
  }).catch(mailErr => console.error('Email notification failed:', mailErr.message));

  return res.json({
    verification: [ {
      success:     true,
      customerId:  parseFloat(data.customerId),    // define as a number
      companyName: data.companyName,
      hasTerms:    data.hasTerms,
      requiresPO:  data.requiresPO,
    } ]
  });
});

/**
 * GET /api/salesorders?customerId=123&scriptId=123&deployId=1
 *
 * Fetches sales orders for a given NetSuite customer ID.
 *
 * Headers:
 *   X-API-Key: your_api_key
 *
 * Query params:
 *   customerId (required) — NetSuite internal customer ID
 *   scriptId   (optional) — NetSuite RESTlet script ID, defaults to NS_SCRIPT_ID.
 *                            Must be in ALLOWED_SCRIPT_IDS.
 *   deployId   (optional) — NetSuite RESTlet deployment ID, defaults to NS_DEPLOY_ID
 *   soNumber   (optional) — restrict results to a single sales order number (tranid);
 *                            only honored by RESTlets that support it (e.g. open-sales-order-line-items.js)
 *   limit      (optional) — max number of orders to consider; only honored by RESTlets that support it
 *
 * Response:
 *   200 { ...sales order data from NetSuite }
 *   400 { error: 'customerId query parameter is required' }
 *   400 { error: 'scriptId <id> is not permitted' }
 *   401 { error: 'Unauthorized' }
 *   502 { error: 'NetSuite request failed', detail: '...' }
 */
app.get('/api/salesorders', requireApiKey, async (req, res) => {
  const { customerId: rawCustomerId, scriptId, deployId, soNumber, limit } = req.query;

  const customerId = rawCustomerId
    ? String(rawCustomerId)
      .replace(/%2C/g, '')   // URL-encoded comma
      .replace(/,/g, '')     // regular comma
      .replace(/\.00$/, '')  // trailing .00
      .replace('NSID', '')   // NSID prefix
      .trim()
    : rawCustomerId;

  if (!customerId) {
    return res.status(400).json({ error: 'customerId query parameter is required' });
  }

  const script = scriptId || NS_SCRIPT_ID;
  const deploy = deployId || NS_DEPLOY_ID;

  if (!ALLOWED_SCRIPT_IDS.has(script)) {
    return res.status(400).json({ error: `scriptId ${script} is not permitted` });
  }

  const params = new URLSearchParams({ script, deploy, customerId });
  if (soNumber) params.set('soNumber', soNumber);
  if (limit)    params.set('limit', limit);

  const endpoint = `${NS_RESTLET_URL}?${params.toString()}`;

  try {
    const data = await makeRequest('GET', endpoint);
    return res.json(data);
  } catch (err) {
    console.error('NetSuite error:', err.message);
    return res.status(502).json({
      error:  'NetSuite request failed',
      detail: err.message,
    });
  }
});
app.get('/api/customer', requireApiKey, async (req, res) => {
  const { customerId: rawCustomerId, scriptId, deployId } = req.query;
  const customerId = rawCustomerId
    ? String(rawCustomerId)
      .replace(/%2C/g, '')   // URL-encoded comma
      .replace(/,/g, '')     // regular comma
      .replace(/\.00$/, '')  // trailing .00
      .replace('NSID', '')   // NSID prefix
      .trim()
    : rawCustomerId;

  if (!customerId) {
    return res.status(400).json({ error: 'customerId query parameter is required' });
  }

  const script = scriptId || process.env.NS_CUSTOMER_SCRIPT_ID;
  const deploy = deployId || process.env.NS_CUSTOMER_DEPLOY_ID;

  const params = new URLSearchParams({ script, deploy, customerId });
  const endpoint = `${NS_RESTLET_URL}?${params.toString()}`;

  try {
    const data = await makeRequest('GET', endpoint);
    return res.json(data);
  } catch (err) {
    console.error('NetSuite error:', err.message);
    return res.status(502).json({ error: 'NetSuite request failed', detail: err.message });
  }
});
const NS_CLASSES_SCRIPT_ID = process.env.NS_CLASSES_SCRIPT_ID;
const NS_CLASSES_DEPLOY_ID = process.env.NS_CLASSES_DEPLOY_ID || '1';

const cache = new Map();
const getCached = (key) => {
  const hit = cache.get(key);
  if (hit && hit.exp > Date.now()) return hit.data;
  cache.delete(key);
  return null;
};
const setCached = (key, data, ttlMs) => {
  cache.set(key, { data, exp: Date.now() + ttlMs });
  if (cache.size > 500) cache.delete(cache.keys().next().value);
};

app.get('/api/classes', requireApiKey, async (req, res) => {
  const { scriptId, deployId, level, parentId } = req.query;

  const script = scriptId || NS_CLASSES_SCRIPT_ID;
  const deploy = deployId || NS_CLASSES_DEPLOY_ID;

  const params = new URLSearchParams({ script, deploy });
  if (level)    params.set('level',    level);
  if (parentId) params.set('parentId', parentId);

  const endpoint = `${NS_RESTLET_URL}?${params.toString()}`;
  const cacheKey = `classes:${level || ''}:${parentId || ''}`;
  const cached = getCached(cacheKey);
  if (cached) return res.json(cached);
  try {
    const data = await makeRequest('GET', endpoint);
    setCached(cacheKey, data, 60 * 60 * 1000); // 1 hour
    return res.json(data);
  } catch (err) {
    console.error('Classes error:', err.message);
    return res.status(502).json({ error: 'NetSuite request failed', detail: err.message });
  }
});

const NS_AVAILABILITY_SCRIPT_ID = process.env.NS_AVAILABILITY_SCRIPT_ID;
const NS_AVAILABILITY_DEPLOY_ID = process.env.NS_AVAILABILITY_DEPLOY_ID || '1';

app.get('/api/items/availability', requireApiKey, async (req, res) => {
  const { itemId, scriptId, deployId } = req.query;

  if (!itemId) {
    return res.status(400).json({ error: 'itemId is required' });
  }

  const script = scriptId || NS_AVAILABILITY_SCRIPT_ID;
  const deploy = deployId || NS_AVAILABILITY_DEPLOY_ID;

  const params = new URLSearchParams({ script, deploy, itemId });
  const endpoint = `${NS_RESTLET_URL}?${params.toString()}`;

  try {
    const data = await makeRequest('GET', endpoint);
    return res.json(data);
  } catch (err) {
    console.error('Availability error:', err.message);
    return res.status(502).json({ error: 'NetSuite request failed', detail: err.message });
  }
});

const NS_PRICE_SCRIPT_ID = process.env.NS_PRICE_SCRIPT_ID;
const NS_PRICE_DEPLOY_ID = process.env.NS_PRICE_DEPLOY_ID || '1';

app.get('/api/items/price', requireApiKey, async (req, res) => {
  const { customerId: rawCustomerId, itemId, scriptId, deployId } = req.query;
  const customerId = rawCustomerId
    ? String(rawCustomerId)
      .replace(/%2C/g, '')   // URL-encoded comma
      .replace(/,/g, '')     // regular comma
      .replace(/\.00$/, '')  // trailing .00
      .replace('NSID', '')   // NSID prefix
      .trim()
    : rawCustomerId;

  if (!customerId || !itemId) {
    return res.status(400).json({ error: 'customerId and itemId are required' });
  }

  const script = scriptId || NS_PRICE_SCRIPT_ID;
  const deploy = deployId || NS_PRICE_DEPLOY_ID;

  const params = new URLSearchParams({
    script,
    deploy,
    customerId,
    itemId,
  });

  const endpoint = `${NS_RESTLET_URL}?${params.toString()}`;

  try {
    const data = await makeRequest('GET', endpoint);
    return res.json(data);
  } catch (err) {
    console.error('Pricing error:', err.message);
    return res.status(502).json({ error: 'NetSuite request failed', detail: err.message });
  }
});

const NS_ITEMS_SCRIPT_ID = process.env.NS_ITEMS_SCRIPT_ID;
const NS_ITEMS_DEPLOY_ID = process.env.NS_ITEMS_DEPLOY_ID || '1';

app.get('/api/items', requireApiKey, async (req, res) => {
  const { classId, page, pageSize, search, scriptId, deployId } = req.query;

  if (!classId && !(search && search.trim().length >= 3)) {
    return res.status(400).json({ error: 'Provide a classId, or a search term of at least 3 characters' });
  }

  if (search && search.trim().length < 3) {
    return res.status(400).json({ error: 'Search term must be at least 3 characters' });
  }

  const script = scriptId || NS_ITEMS_SCRIPT_ID;
  const deploy = deployId || NS_ITEMS_DEPLOY_ID;

  const params = new URLSearchParams({
    script,
    deploy,
    page:     page     || '1',
    pageSize: pageSize || '25',
  });
  if (classId) params.set('classId', classId);
  if (search)  params.set('search', search);

  const cacheKey = `items:${classId || ''}:${page || 1}:${pageSize || 25}:${(search || '').trim().toLowerCase()}`;
  const cached = getCached(cacheKey);
  if (cached) return res.json(cached);

  try {
    // Reuse a cached result count for this category/search; otherwise ask NetSuite for it once
    const countKey    = `count:${classId || ''}:${(search || '').trim().toLowerCase()}`;
    const cachedCount = getCached(countKey);
    if (cachedCount === null) params.set('withCount', 'T');

    const data = await makeRequest('GET', `${NS_RESTLET_URL}?${params.toString()}`);

    const pg   = data.pagination || {};
    const size = parseInt(pg.pageSize || pageSize || 25, 10);
    const cur  = pg.page || 1;

    let total = pg.total;
    if (total === null || total === undefined) total = cachedCount;
    else setCached(countKey, total, 10 * 60 * 1000);

    const totalPages = total != null
      ? Math.max(1, Math.ceil(total / size))
      : (pg.hasMore ? cur + 1 : cur);

    const out = {
      items: (data.items || []).map((it) => ({ ...it, hasMore: !!pg.hasMore })),
      pagination: [{
        id:         1,
        page:       cur,
        pageSize:   size,
        total:      total != null ? total : 0,
        totalPages: totalPages,
        hasMore:    !!pg.hasMore,
        count:      (data.items || []).length,
        prevPage:   Math.max(1, cur - 1),
        nextPage:   cur + 1,
      }],
    };

    setCached(cacheKey, out, 10 * 60 * 1000); // 10 minutes
    return res.json(out);
  } catch (err) {
    console.error('Items error:', err.message);
    return res.status(502).json({ error: 'NetSuite request failed', detail: err.message });
  }
});
// ---------------------------------------------------------------------------
// Cart (NetSuite Estimate-based) — do not cache these routes
// ---------------------------------------------------------------------------
const NS_CART_SCRIPT_ID = process.env.NS_CART_SCRIPT_ID;
const NS_CART_DEPLOY_ID = process.env.NS_CART_DEPLOY_ID || '1';

const cleanId = (v) => v
  ? String(v).replace(/%2C/g, '').replace(/,/g, '').replace(/\.00$/, '').replace('NSID', '').trim()
  : v;

app.get('/api/cart', requireApiKey, async (req, res) => {
  const customerId = cleanId(req.query.customerId);
  if (!/^\d+$/.test(String(customerId || ''))) {
    return res.status(400).json({
      error: 'customerId must be numeric',
      received: req.query.customerId,
    });
  }

  const params = new URLSearchParams({ script: NS_CART_SCRIPT_ID, deploy: NS_CART_DEPLOY_ID, customerId });
  try {
    // return res.json(await makeRequest('GET', `${NS_RESTLET_URL}?${params.toString()}`));                      *** OLD CODE
    const data = await makeRequest('GET', `${NS_RESTLET_URL}?${params.toString()}`);
    const lines = (Array.isArray(data.lines) ? data.lines : []).map((l) => ({
      ...l,
      id: Number(l.cartId) * 100 + Number(l.lineNumber),   // unique per line, e.g. 70868301
    }));
    const first = lines[0] || {};
    return res.json({
      ...data,
      lines,
      summary: [{
        lineCount:    lines.length,
        cartSubtotal: first.cartSubtotal || 0,
        shippingCost: first.shippingCost || 0,
        taxTotal:     first.taxTotal || 0,
        cartTotal:    first.cartTotal || 0,
      }],
    });
  } catch (err) {
    console.error('Cart view error:', err.message);
    return res.status(502).json({ error: 'NetSuite request failed', detail: err.message });
  }
});

['add', 'update', 'remove', 'checkout'].forEach((action) => {
  app.post(`/api/cart/${action}`, requireApiKey, async (req, res) => {
    const customerId = cleanId(req.body.customerId);
    if (action === 'checkout') {
      console.log('Checkout body:', JSON.stringify({
        otherrefnum: req.body.otherrefnum,
        memo:        req.body.memo,
        isWarranty:  req.body.isWarranty,
        model:       req.body.model,
        serial:      req.body.serial,
        keys:        Object.keys(req.body || {}),
      }));
    }
    if (!/^\d+$/.test(String(customerId || ''))) {
      return res.status(400).json({
        error: 'customerId must be numeric',
        received: req.body.customerId,
        bodyKeys: Object.keys(req.body || {}),
      });
    }

    const params = new URLSearchParams({ script: NS_CART_SCRIPT_ID, deploy: NS_CART_DEPLOY_ID });
    try {
      const data = await makeRequest('POST', `${NS_RESTLET_URL}?${params.toString()}`,
        { ...req.body, customerId, action });
      return res.json(data);
    } catch (err) {
      console.error(`Cart ${action} error:`, err.message);
      return res.status(502).json({ error: 'NetSuite request failed', detail: err.message });
    }
  });
});
// Adjust a line's quantity by a delta (+1 / -1). Qty reaching 0 removes the line.
app.post('/api/cart/adjust', requireApiKey, async (req, res) => {
  const customerId = cleanId(req.body.customerId);
  const lineNumber = parseInt(cleanId(req.body.lineNumber), 10);
  const delta      = parseInt(req.body.delta, 10);

  if (!/^\d+$/.test(String(customerId || '')) || !lineNumber || !delta) {
    return res.status(400).json({
      error: 'customerId, lineNumber and delta are required numbers',
      bodyKeys: Object.keys(req.body || {}),
    });
  }

  try {
    const getParams = new URLSearchParams({ script: NS_CART_SCRIPT_ID, deploy: NS_CART_DEPLOY_ID, customerId });
    const cart = await makeRequest('GET', `${NS_RESTLET_URL}?${getParams.toString()}`);
    const line = (cart.lines || []).find((l) => Number(l.lineNumber) === lineNumber);
    if (!line) return res.status(404).json({ error: 'Line not found', lineNumber });

    const quantity = Math.max(0, Number(line.quantity) + delta);
    const postParams = new URLSearchParams({ script: NS_CART_SCRIPT_ID, deploy: NS_CART_DEPLOY_ID });
    const data = await makeRequest('POST', `${NS_RESTLET_URL}?${postParams.toString()}`,
      { customerId, action: 'update', lineNumber, quantity });
    return res.json(data);
  } catch (err) {
    console.error('Cart adjust error:', err.message);
    return res.status(502).json({ error: 'NetSuite request failed', detail: err.message });
  }
});

// NOTE: /api/order/create (old single-call order route) has been removed.
// Orders are now placed through POST /api/cart/checkout.

// Catch-all for undefined routes
app.use((req, res) => {
  res.status(404).json({ error: `Route not found: ${req.method} ${req.path}` });
});

// ---------------------------------------------------------------------------
// Start server
// ---------------------------------------------------------------------------
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  console.log(`Health check: http://localhost:${PORT}/health`);
  console.log(`Sales orders: http://localhost:${PORT}/api/salesorders?customerId=123`);
});

module.exports = app;
