require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { initializeFirebase } = require('./firebase');
const routes = require('./routes');

initializeFirebase();
const app = express();
app.set('trust proxy', 1);
app.use(helmet());
app.use(cors({ origin: true, methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'], allowedHeaders: ['Content-Type', 'Authorization'] }));
app.use(express.json({ limit: '2mb', verify: (req, _res, buf) => { req.rawBody = buf.toString('utf8'); } }));
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use('/api', routes);
app.use((err, _req, res, _next) => {
  if (err instanceof require('zod').ZodError) {
    return res.status(400).json({ error: err.issues[0]?.message || 'Invalid request' });
  }
  const status = Number.isInteger(err.status) ? err.status : 500;
  if (status >= 500) console.error('unhandled request error', err.message);
  res.status(status).json({ error: status >= 500 ? 'Internal server error' : err.message });
});
const port = Number(process.env.PORT || 10000);
app.listen(port, '0.0.0.0', () => console.log(`VAIMO CHITS API listening on ${port}`));
