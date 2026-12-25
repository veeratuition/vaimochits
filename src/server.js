'use strict';
require('dotenv').config();
const crypto = require('node:crypto');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { initializeFirebase, admin } = require('./firebase');
const routes = require('./routes');

initializeFirebase();
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
const allowedOrigins = new Set((process.env.CORS_ORIGINS || '').split(',').map(x => x.trim()).filter(Boolean));
app.use(cors({
  origin(origin, callback) {
    // Native Android/iOS apps normally omit Origin. Browser origins must be explicitly allow-listed when configured.
    if (!origin || allowedOrigins.has(origin) || (allowedOrigins.size === 0 && process.env.NODE_ENV !== 'production')) return callback(null, true);
    return callback(new Error('Origin is not allowed by CORS'));
  },
  methods: ['GET','POST','PUT','PATCH','DELETE','OPTIONS'],
  allowedHeaders: ['Content-Type','Authorization','X-Request-Id','Idempotency-Key'],
  maxAge: 86400
}));
app.use((req, res, next) => {
  req.requestId = req.header('x-request-id')?.slice(0, 100) || crypto.randomUUID();
  res.setHeader('X-Request-Id', req.requestId);
  res.setHeader('Cache-Control', 'no-store');
  next();
});
app.use(express.json({ limit: '1mb', verify: (req, _res, buf) => { req.rawBody = buf.toString('utf8'); } }));
app.use(express.urlencoded({ extended: false, limit: '100kb' }));
app.use('/api', rateLimit({ windowMs: 60 * 1000, limit: 300, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: 'draft-7', legacyHeaders: false }));
// Deployment fingerprint: use this endpoint to verify which backend build Render is serving.
app.get('/api/version', (_req, res) => res.json({
  ok: true,
  service: 'vaimo-chits-api',
  build: 'chit-overview-route-2026-12-25',
  routes: ['/api/admin/chits/:chitId/overview'],
  functions: false
}));
app.get('/api/ready', async (_req, res) => {
  try {
    await admin.firestore().collection('_health').doc('probe').get();
    res.json({ ok: true, service: 'vaimo-chits-api', firestore: 'reachable', functions: false });
  } catch (_error) {
    res.status(503).json({ ok: false, service: 'vaimo-chits-api', firestore: 'unavailable', functions: false });
  }
});
app.use('/api', routes);
app.use((req, res) => res.status(404).json({ error: 'API route not found', requestId: req.requestId }));
app.use((err, req, res, _next) => {
  if (err instanceof require('zod').ZodError) {
    return res.status(400).json({ error: err.issues[0]?.message || 'Invalid request', requestId: req.requestId });
  }
  if (err.message === 'Origin is not allowed by CORS') return res.status(403).json({ error: 'Origin not allowed', requestId: req.requestId });
  const status = Number.isInteger(err.status) ? err.status : 500;
  if (status >= 500) console.error(JSON.stringify({ level:'error', requestId:req.requestId, message:err.message, code:err.code || null }));
  res.status(status).json({ error: status >= 500 ? 'Internal server error' : err.message, requestId: req.requestId });
});
const port = Number(process.env.PORT || 10000);
const server = app.listen(port, '0.0.0.0', () => console.log(`VAIMO CHITS API listening on ${port}`));
function shutdown(signal) {
  console.log(`${signal} received; shutting down VAIMO CHITS API`);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
