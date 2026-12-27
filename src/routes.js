const express = require('express');
const crypto = require('crypto');
const multer = require('multer');
const { z } = require('zod');
const { admin } = require('./firebase');
const { toFirebaseLoginEmail, calculateMemberLedger } = require('./domain');
const router = express.Router();

const usernameSchema = z.string().trim().min(4).max(32).regex(/^[a-zA-Z0-9._-]+$/);
const passwordSchema = z.string().min(8).max(72);
const idSchema = z.string().trim().min(1).max(100);
const moneySchema = z.number().int().positive().max(1000000000);
const authEmail = username => `${username.toLowerCase()}@users.vaimochits.com`;
const db = () => admin.firestore();
const ts = () => admin.firestore.FieldValue.serverTimestamp();
const clean = value => JSON.parse(JSON.stringify(value, (_k, v) => v && typeof v.toDate === 'function' ? v.toDate().toISOString() : v));

async function authenticate(req, res, next) {
  try {
    const match = String(req.headers.authorization || '').match(/^Bearer (.+)$/i);
    if (!match) return res.status(401).json({ error: 'Authentication required' });
    const decoded = await admin.auth().verifyIdToken(match[1], true);
    const snap = await db().collection('users').doc(decoded.uid).get();
    if (!snap.exists || snap.data().status !== 'active') return res.status(403).json({ error: 'Account is not active' });
    req.auth = decoded;
    req.profile = snap.data();
    next();
  } catch (_) { return res.status(401).json({ error: 'Invalid or expired session' }); }
}
function requireAdmin(req, res, next) {
  if (req.auth?.admin !== true && req.profile?.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
}
function asyncRoute(fn) { return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next); }
function memberOf(chit, uid) { return Array.isArray(chit.memberUids) && chit.memberUids.includes(uid); }

router.get('/health', (_req, res) => res.json({ ok: true, service: 'vaimo-chits-api', functions: false }));

// Username is mapped to an internal Firebase Auth alias. Customers never register themselves.
router.post('/auth/login', asyncRoute(async (req, res) => {
  const identifier = z.string().trim().min(4).max(254).parse(req.body?.username);
  const password = passwordSchema.parse(req.body?.password);
  const apiKey = process.env.FIREBASE_WEB_API_KEY;
  if (!apiKey) return res.status(503).json({ error: 'Login service is not configured' });
  const response = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${encodeURIComponent(apiKey)}`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: toFirebaseLoginEmail(identifier), password, returnSecureToken: true }),
    signal: AbortSignal.timeout(15000)
  });
  const data = await response.json();
  if (!response.ok) return res.status(401).json({ error: 'Invalid username or password' });
  const decoded = await admin.auth().verifyIdToken(data.idToken, true);
  const userDoc = await db().collection('users').doc(decoded.uid).get();
  if (!userDoc.exists || userDoc.data().status !== 'active') {
    await admin.auth().revokeRefreshTokens(decoded.uid);
    return res.status(403).json({ error: 'Account is not active. Contact your administrator.' });
  }
  const profile = userDoc.data();
  const tokenRole = decoded.role || (decoded.admin === true ? 'admin' : null);
  if (tokenRole && tokenRole !== profile.role) return res.status(403).json({ error: 'Account role configuration mismatch. Contact administrator.' });
  res.json({ idToken: data.idToken, refreshToken: data.refreshToken, expiresIn: data.expiresIn, user: { uid: decoded.uid, ...clean(profile) } });
}));

router.get('/me', authenticate, (req, res) => res.json({ user: { uid: req.auth.uid, ...clean(req.profile) } }));

router.post('/admin/chits', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const input = z.object({ chitId: z.string().trim().min(2).max(80).regex(/^[a-zA-Z0-9_-]+$/), title: z.string().trim().min(2).max(100), amount: moneySchema, memberLimit: z.number().int().min(2).max(1000), durationMonths: z.number().int().min(2).max(120), monthlyInstallment: moneySchema, startDate: z.string().datetime().optional() }).parse(req.body);
  const ref = db().collection('chits').doc(input.chitId);
  await db().runTransaction(async tx => {
    const existing = await tx.get(ref);
    if (existing.exists) throw Object.assign(new Error('Chit ID already exists'), { status: 409 });
    tx.create(ref, { ...input, status: 'upcoming', memberCount: 0, memberUids: [], createdBy: req.auth.uid, createdAt: ts(), updatedAt: ts() });
  });
  res.status(201).json({ ok: true, chit: { id: input.chitId, ...input, status: 'upcoming' } });
}));

// Delete a chit and its nested data. Admin-only; remove the chit reference from every linked user.
router.delete('/admin/chits/:chitId', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const chitId = idSchema.parse(req.params.chitId);
  const ref = db().collection('chits').doc(chitId);
  const snap = await ref.get();
  if (!snap.exists) return res.status(404).json({ error: 'Chit not found' });
  const memberSnap = await ref.collection('members').get();
  const uids = new Set([...(Array.isArray(snap.data().memberUids) ? snap.data().memberUids : []), ...memberSnap.docs.map(d => d.id)]);
  const uidList = [...uids];
  for (let offset = 0; offset < uidList.length; offset += 400) {
    const batch = db().batch();
    const refs = uidList.slice(offset, offset + 400).map(uid => db().collection('users').doc(uid));
    const userDocs = refs.length ? await db().getAll(...refs) : [];
    userDocs.forEach(userDoc => {
      if (userDoc.exists) batch.update(userDoc.ref, { chitIds: admin.firestore.FieldValue.arrayRemove(chitId), updatedAt: ts() });
    });
    if (userDocs.some(userDoc => userDoc.exists)) await batch.commit();
  }
  // recursiveDelete removes members, auctions, bids, installments, documents and other subcollections.
  await db().recursiveDelete(ref);
  res.json({ ok: true, deletedChitId: chitId });
}));

router.get('/chits', authenticate, asyncRoute(async (req, res) => {
  let snap;
  if (req.profile.role === 'admin' || req.auth.admin === true) snap = await db().collection('chits').orderBy('createdAt', 'desc').get();
  else {
    const ids = Array.isArray(req.profile.chitIds) ? req.profile.chitIds : [];
    if (!ids.length) return res.json({ chits: [] });
    const refs = ids.slice(0, 30).map(id => db().collection('chits').doc(id));
    const docs = await db().getAll(...refs);
    return res.json({ chits: docs.filter(d => d.exists).map(d => ({ id: d.id, ...clean(d.data()) })) });
  }
  res.json({ chits: snap.docs.map(d => ({ id: d.id, ...clean(d.data()) })) });
}));

router.get('/chits/:chitId', authenticate, asyncRoute(async (req, res) => {
  const snap = await db().collection('chits').doc(idSchema.parse(req.params.chitId)).get();
  if (!snap.exists) return res.status(404).json({ error: 'Chit not found' });
  if (!(req.profile.role === 'admin' || req.auth.admin === true || memberOf(snap.data(), req.auth.uid))) return res.status(403).json({ error: 'Not a member of this chit' });
  res.json({ chit: { id: snap.id, ...clean(snap.data()) } });
}));

router.post('/admin/chits/:chitId/status', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const status = z.enum(['upcoming', 'running', 'completed', 'cancelled']).parse(req.body?.status);
  const ref = db().collection('chits').doc(idSchema.parse(req.params.chitId));
  const snap = await ref.get();
  if (!snap.exists) return res.status(404).json({ error: 'Chit not found' });
  await ref.update({ status, updatedAt: ts() });
  res.json({ ok: true, status });
}));

router.post('/admin/customers', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const input = z.object({ chitId: idSchema, name: z.string().trim().min(2).max(100), fatherName: z.string().trim().min(2).max(100), phoneNumber: z.string().trim().regex(/^\+?[0-9]{10,15}$/), whatsappNumber: z.string().trim().regex(/^\+?[0-9]{10,15}$/), address: z.string().trim().min(5).max(500), totalAmount: z.number().int().nonnegative().max(1000000000).optional(), chitAmount: z.number().int().nonnegative().max(1000000000).optional(), seatNumber: z.number().int().min(1).max(1000).optional(), username: usernameSchema, password: passwordSchema }).parse(req.body);
  const chitRef = db().collection('chits').doc(input.chitId);
  const chitSnap = await chitRef.get();
  if (!chitSnap.exists || ['completed', 'cancelled'].includes(chitSnap.data().status)) return res.status(404).json({ error: 'Chit not found or not accepting members' });
  const chit = chitSnap.data();
  if (Number(chit.memberCount || 0) >= Number(chit.memberLimit || 100000)) return res.status(409).json({ error: 'This chit has reached its member limit' });
  let created;
  try {
    created = await admin.auth().createUser({ email: authEmail(input.username), password: input.password, displayName: input.name, disabled: false });
    await admin.auth().setCustomUserClaims(created.uid, { role: 'customer' });
    const userRef = db().collection('users').doc(created.uid);
    const memberRef = chitRef.collection('members').doc(created.uid);
    await db().runTransaction(async tx => {
      const [userSnap, memberSnap, currentChit] = await Promise.all([tx.get(userRef), tx.get(memberRef), tx.get(chitRef)]);
      if (userSnap.exists || memberSnap.exists) throw Object.assign(new Error('Customer already exists'), { status: 409 });
      if (!currentChit.exists || ['completed', 'cancelled'].includes(currentChit.data().status)) throw Object.assign(new Error('Chit is not accepting members'), { status: 409 });
      const current = currentChit.data();
      if (Number(current.memberCount || 0) >= Number(current.memberLimit || 100000)) throw Object.assign(new Error('This chit has reached its member limit'), { status: 409 });
      tx.create(userRef, { uid: created.uid, role: 'customer', status: 'active', name: input.name, fatherName: input.fatherName, phoneNumber: input.phoneNumber, whatsappNumber: input.whatsappNumber, address: input.address, totalAmount: input.totalAmount ?? null, chitAmount: input.chitAmount ?? null, seatNumber: input.seatNumber ?? (Number(current.memberCount || 0) + 1), username: input.username.toLowerCase(), chitIds: [input.chitId], createdAt: ts(), createdBy: req.auth.uid });
      tx.create(memberRef, { uid: created.uid, memberNo: Number(current.memberCount || 0) + 1, name: input.name, totalAmount: input.totalAmount ?? null, chitAmount: input.chitAmount ?? null, seatNumber: input.seatNumber ?? (Number(current.memberCount || 0) + 1), username: input.username.toLowerCase(), status: 'active', joinedAt: ts() });
      tx.update(chitRef, { memberUids: admin.firestore.FieldValue.arrayUnion(created.uid), memberCount: Number(current.memberCount || 0) + 1, updatedAt: ts() });
    });
    res.status(201).json({ ok: true, customer: { uid: created.uid, name: input.name, username: input.username.toLowerCase(), chitId: input.chitId } });
  } catch (err) {
    if (created?.uid) { try { await admin.auth().deleteUser(created.uid); } catch (rollbackErr) { console.error('auth rollback failed', rollbackErr.message); } }
    if (err.code === 'auth/email-already-exists') return res.status(409).json({ error: 'Username already exists' });
    if (err.status) return res.status(err.status).json({ error: err.message });
    throw err;
  }
}));

router.get('/admin/customers', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const chitId = idSchema.parse(String(req.query.chitId || ''));
  const snap = await db().collection('chits').doc(chitId).collection('members').get();
  const users = await Promise.all(snap.docs.map(async d => { const u = await db().collection('users').doc(d.id).get(); return u.exists ? { uid: d.id, ...clean(u.data()) } : null; }));
  res.json({ customers: users.filter(Boolean) });
}));

router.get('/chits/:chitId/members', authenticate, asyncRoute(async (req, res) => {
  const chitId = idSchema.parse(req.params.chitId);
  const chit = await db().collection('chits').doc(chitId).get();
  if (!chit.exists) return res.status(404).json({ error: 'Chit not found' });
  if (!(req.profile.role === 'admin' || req.auth.admin === true || memberOf(chit.data(), req.auth.uid))) return res.status(403).json({ error: 'Not a member of this chit' });
  const snap = await db().collection('chits').doc(chitId).collection('members').orderBy('joinedAt').get();
  res.json({ members: snap.docs.map(d => ({ uid: d.id, ...clean(d.data()) })) });
}));

router.patch('/admin/chits/:chitId/members/:uid', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const chitId = idSchema.parse(req.params.chitId), uid = idSchema.parse(req.params.uid);
  const input = z.object({ chitAmount: z.number().int().nonnegative().max(1000000000) }).strict().parse(req.body);
  const chitRef = db().collection('chits').doc(chitId);
  const memberRef = chitRef.collection('members').doc(uid);
  const userRef = db().collection('users').doc(uid);
  await db().runTransaction(async tx => {
    const [chitSnap, memberSnap, userSnap] = await Promise.all([tx.get(chitRef), tx.get(memberRef), tx.get(userRef)]);
    if (!chitSnap.exists || !memberSnap.exists) throw Object.assign(new Error('Member or chit not found'), { status: 404 });
    tx.update(memberRef, { chitAmount: input.chitAmount, seatAmount: input.chitAmount, updatedAt: ts() });
    if (userSnap.exists) tx.update(userRef, { chitAmount: input.chitAmount, seatAmount: input.chitAmount, updatedAt: ts() });
    tx.update(chitRef, { updatedAt: ts() });
  });
  res.json({ ok: true, uid, chitAmount: input.chitAmount });
}));

router.post('/admin/chits/:chitId/auctions', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const input = z.object({ month: z.number().int().min(1).max(120), startsAt: z.string().datetime(), endsAt: z.string().datetime() }).parse(req.body);
  if (Date.parse(input.endsAt) <= Date.parse(input.startsAt)) return res.status(400).json({ error: 'Auction end must be after start' });
  const chitRef = db().collection('chits').doc(idSchema.parse(req.params.chitId));
  const chit = await chitRef.get();
  if (!chit.exists) return res.status(404).json({ error: 'Chit not found' });
  const ref = chitRef.collection('auctions').doc(`month-${input.month}`);
  await db().runTransaction(async tx => {
    const existing = await tx.get(ref);
    if (existing.exists) throw Object.assign(new Error('Auction already exists for this month'), { status: 409 });
    tx.create(ref, { ...input, status: 'scheduled', highestDiscount: 0, highestBidderUid: null, createdBy: req.auth.uid, createdAt: ts(), updatedAt: ts() });
  });
  res.status(201).json({ ok: true, auctionId: ref.id });
}));


router.post('/admin/chits/:chitId/manual-auction', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const input = z.object({
    winnerName: z.string().trim().min(2).max(120),
    auctionAmount: z.number().int().min(0).max(1000000000),
    totalAmount: z.number().int().min(0).max(1000000000).optional(),
    netAmount: z.number().int().min(0).max(1000000000),
    seatNumber: z.number().int().min(1).max(1000)
  }).parse(req.body);
  const chitRef = db().collection('chits').doc(idSchema.parse(req.params.chitId));
  const recordRef = chitRef.collection('manualAuctions').doc();
  const result = await db().runTransaction(async tx => {
    const chitSnap = await tx.get(chitRef);
    if (!chitSnap.exists) throw Object.assign(new Error('Chit not found'), { status: 404 });
    const total = Number(input.totalAmount ?? chitSnap.data().amount ?? 0);
    if (input.auctionAmount > total) throw Object.assign(new Error('Auction amount cannot exceed this seat total'), { status: 400 });
    const net = total - input.auctionAmount;
    if (input.netAmount !== net) throw Object.assign(new Error('Net amount does not match seat total minus auction amount'), { status: 400 });
    const record = { ...input, totalAmount: total, netAmount: net, createdBy: req.auth.uid, createdAt: ts() };
    tx.create(recordRef, record);
    tx.update(chitRef, { latestAuctionWinner: input.winnerName, latestAuctionAmount: input.auctionAmount, latestAuctionNetAmount: net, latestAuctionSeat: input.seatNumber, latestAuctionAt: ts(), updatedAt: ts() });
    return { auctionId: recordRef.id, totalAmount: total, auctionAmount: input.auctionAmount, netAmount: net };
  });
  res.status(201).json({ ok: true, ...result });
}));

router.get('/admin/chits/:chitId/manual-auctions', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const ref = db().collection('chits').doc(idSchema.parse(req.params.chitId));
  const snap = await ref.collection('manualAuctions').orderBy('createdAt', 'desc').limit(100).get();
  res.json({ auctions: snap.docs.map(d => ({ id: d.id, ...clean(d.data()) })) });
}));

router.get('/chits/:chitId/auctions', authenticate, asyncRoute(async (req, res) => {
  const chitRef = db().collection('chits').doc(idSchema.parse(req.params.chitId));
  const chit = await chitRef.get();
  if (!chit.exists) return res.status(404).json({ error: 'Chit not found' });
  if (!(req.profile.role === 'admin' || req.auth.admin === true || memberOf(chit.data(), req.auth.uid))) return res.status(403).json({ error: 'Not a member of this chit' });
  const snap = await chitRef.collection('auctions').orderBy('month').get();
  res.json({ auctions: snap.docs.map(d => ({ id: d.id, ...clean(d.data()) })) });
}));

router.post('/chits/:chitId/auctions/:auctionId/bids', authenticate, asyncRoute(async (req, res) => {
  const discount = moneySchema.parse(req.body?.discountAmount);
  const chitRef = db().collection('chits').doc(idSchema.parse(req.params.chitId));
  const auctionRef = chitRef.collection('auctions').doc(idSchema.parse(req.params.auctionId));
  const result = await db().runTransaction(async tx => {
    const [chitSnap, auctionSnap] = await Promise.all([tx.get(chitRef), tx.get(auctionRef)]);
    if (!chitSnap.exists || !auctionSnap.exists) throw Object.assign(new Error('Chit or auction not found'), { status: 404 });
    const chit = chitSnap.data(), auction = auctionSnap.data();
    if (!(req.profile.role === 'admin' || req.auth.admin === true || memberOf(chit, req.auth.uid))) throw Object.assign(new Error('Only chit members can bid'), { status: 403 });
    const now = Date.now();
    if (auction.status !== 'live' || now < Date.parse(auction.startsAt) || now > Date.parse(auction.endsAt)) throw Object.assign(new Error('Auction is not open'), { status: 409 });
    if (discount >= Number(chit.amount || 0)) throw Object.assign(new Error('Bid must be less than chit amount'), { status: 400 });
    if (discount <= Number(auction.highestDiscount || 0)) throw Object.assign(new Error('Bid must be higher than the current highest discount'), { status: 409 });
    const bidRef = auctionRef.collection('bids').doc();
    tx.create(bidRef, { uid: req.auth.uid, name: req.profile.name || '', discountAmount: discount, createdAt: ts() });
    tx.update(auctionRef, { highestDiscount: discount, highestBidderUid: req.auth.uid, updatedAt: ts() });
    return { bidId: bidRef.id, highestDiscount: discount };
  });
  res.status(201).json({ ok: true, ...result });
}));

router.get('/chits/:chitId/auctions/:auctionId/bids', authenticate, asyncRoute(async (req, res) => {
  const chitId = idSchema.parse(req.params.chitId), auctionId = idSchema.parse(req.params.auctionId);
  const chitRef = db().collection('chits').doc(chitId);
  const chit = await chitRef.get();
  if (!chit.exists) return res.status(404).json({ error: 'Chit not found' });
  if (!requireMemberOrAdmin(chit.data(), req)) return res.status(403).json({ error: 'Not a chit member' });
  const auctionRef = chitRef.collection('auctions').doc(auctionId);
  const auction = await auctionRef.get();
  if (!auction.exists) return res.status(404).json({ error: 'Auction not found' });
  const snap = await auctionRef.collection('bids').orderBy('createdAt', 'desc').limit(100).get();
  res.json({ bids: snap.docs.map(d => ({ id: d.id, ...clean(d.data()) })) });
}));

router.post('/admin/auctions/:auctionId/status', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const input = z.object({ chitId: idSchema, status: z.enum(['scheduled', 'live', 'closed', 'cancelled']) }).parse(req.body);
  const ref = db().collection('chits').doc(input.chitId).collection('auctions').doc(idSchema.parse(req.params.auctionId));
  await db().runTransaction(async tx => {
    const snap = await tx.get(ref);
    if (!snap.exists) throw Object.assign(new Error('Auction not found'), { status: 404 });
    const current = snap.data().status;
    const allowed = { scheduled:['live','cancelled'], live:['closed','cancelled'], closed:[], cancelled:[] };
    if (current !== input.status && !(allowed[current] || []).includes(input.status)) throw Object.assign(new Error(`Cannot change auction from ${current} to ${input.status}`), { status: 409 });
    if (input.status === 'live' && Date.now() < Date.parse(snap.data().startsAt)) throw Object.assign(new Error('Auction start time has not arrived'), { status: 409 });
    tx.update(ref, { status: input.status, updatedAt: ts(), ...(input.status === 'closed' ? { closedAt: ts() } : {}) });
  });
  res.json({ ok: true, status: input.status });
}));

router.get('/transactions', authenticate, asyncRoute(async (req, res) => {
  const limit = Math.min(Math.max(Number(req.query.limit || 50), 1), 100);
  let query = db().collection('transactions');
  if (req.profile.role !== 'admin' && req.auth.admin !== true) query = query.where('uid', '==', req.auth.uid);
  if (req.query.chitId) query = query.where('chitId', '==', String(req.query.chitId));
  const snap = await query.orderBy('createdAt', 'desc').limit(limit).get();
  res.json({ transactions: snap.docs.map(d => ({ id: d.id, ...clean(d.data()) })) });
}));

router.get('/admin/reports/summary', authenticate, requireAdmin, asyncRoute(async (_req, res) => {
  const [chits, users, transactions] = await Promise.all([db().collection('chits').get(), db().collection('users').where('role', '==', 'customer').get(), db().collection('transactions').get()]);
  let collected = 0, pending = 0;
  for (const doc of transactions.docs) { const d = doc.data(); if (d.status === 'paid') collected += Number(d.amount || 0); else if (d.status === 'pending') pending += Number(d.amount || 0); }
  res.json({ summary: { totalChits: chits.size, activeChits: chits.docs.filter(d => d.data().status === 'running').length, totalMembers: users.size, totalTransactions: transactions.size, collectedAmount: collected, pendingAmount: pending } });
}));

router.get('/chits/:chitId/documents', authenticate, asyncRoute(async (req, res) => {
  const chitRef = db().collection('chits').doc(idSchema.parse(req.params.chitId));
  const chit = await chitRef.get();
  if (!chit.exists) return res.status(404).json({ error: 'Chit not found' });
  if (!(req.profile.role === 'admin' || req.auth.admin === true || memberOf(chit.data(), req.auth.uid))) return res.status(403).json({ error: 'Not a member of this chit' });
  const snap = await chitRef.collection('documents').orderBy('createdAt', 'desc').get();
  res.json({ documents: snap.docs.map(d => ({ id: d.id, ...clean(d.data()) })) });
}));

router.post('/admin/chits/:chitId/documents', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const input = z.object({ title: z.string().trim().min(2).max(120), type: z.enum(['agreement', 'rules', 'receipt', 'other']), storagePath: z.string().trim().min(1).max(500) }).parse(req.body);
  if (input.storagePath.startsWith('/') || input.storagePath.includes('..')) return res.status(400).json({ error: 'Invalid storage path' });
  const ref = db().collection('chits').doc(idSchema.parse(req.params.chitId)).collection('documents').doc();
  await ref.set({ ...input, createdBy: req.auth.uid, createdAt: ts() });
  res.status(201).json({ ok: true, documentId: ref.id });
}));

router.post('/devices/fcm-token', authenticate, asyncRoute(async (req, res) => {
  const token = z.string().min(20).max(4096).parse(req.body?.token);
  const tokenId = crypto.createHash('sha256').update(token).digest('hex');
  await db().collection('users').doc(req.auth.uid).collection('devices').doc(tokenId).set({ token, platform: 'android', updatedAt: ts() }, { merge: true });
  res.json({ ok: true });
}));

router.get('/notifications', authenticate, asyncRoute(async (req, res) => {
  const snap = await db().collection('notifications')
    .where('recipientUids', 'array-contains', req.auth.uid)
    .orderBy('createdAt', 'desc').limit(100).get();
  res.json({ notifications: snap.docs.map(d => ({ id: d.id, ...clean(d.data()) })) });
}));

router.post('/admin/notifications', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const input = z.object({ title: z.string().trim().min(1).max(100), body: z.string().trim().min(1).max(500), chitId: z.string().optional() }).parse(req.body);
  let uidList;
  if (input.chitId) {
    const members = await db().collection('chits').doc(input.chitId).collection('members').get();
    uidList = members.docs.map(d => d.id);
  } else {
    const users = await db().collection('users').where('status', '==', 'active').get();
    uidList = users.docs.map(d => d.id);
  }
  const tokens = [];
  for (const uid of uidList) { const ds = await db().collection('users').doc(uid).collection('devices').get(); ds.docs.forEach(d => { if (d.data().token) tokens.push(d.data().token); }); }
  let sent = 0;
  for (let i = 0; i < tokens.length; i += 500) {
    const batch = tokens.slice(i, i + 500);
    const result = await admin.messaging().sendEachForMulticast({ tokens: batch, notification: { title: input.title, body: input.body }, data: { type: 'admin_notice', chitId: input.chitId || '' } });
    sent += result.successCount;
  }
  await db().collection('notifications').add({ ...input, recipientUids: uidList, sentCount: sent, createdBy: req.auth.uid, createdAt: ts() });
  res.json({ ok: true, targeted: tokens.length, sent });
}));


// ---- Production data workflows (no Cloud Functions) -------------------------
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1 }, fileFilter: (_req, file, cb) => { const allowed = new Set(['application/pdf','image/jpeg','image/png']); if (!allowed.has(file.mimetype)) return cb(Object.assign(new Error('Only PDF, JPG or PNG documents are allowed'), { status: 400 })); cb(null, true); } });
function isAdmin(req) { return req.profile?.role === 'admin' || req.auth?.admin === true; }
function requireMemberOrAdmin(chit, req) {
  return isAdmin(req) || memberOf(chit, req.auth.uid);
}
function cashfreeConfig() {
  const id = process.env.CASHFREE_CLIENT_ID, secret = process.env.CASHFREE_CLIENT_SECRET;
  if (!id || !secret) throw Object.assign(new Error('Cashfree is not configured on the server'), { status: 503 });
  const base = process.env.CASHFREE_ENV === 'production' ? 'https://api.cashfree.com/pg' : 'https://sandbox.cashfree.com/pg';
  return { id, secret, base, version: process.env.CASHFREE_API_VERSION || '2026-01-01' };
}
async function cashfreeRequest(path, method, body, idempotencyKey) {
  const c = cashfreeConfig();
  const response = await fetch(`${c.base}${path}`, { method, headers: {
    'content-type': 'application/json', 'x-client-id': c.id, 'x-client-secret': c.secret,
    'x-api-version': c.version, ...(idempotencyKey ? { 'x-idempotency-key': idempotencyKey } : {})
  }, ...(body ? { body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(15000) });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw Object.assign(new Error(data.message || data.type || 'Cashfree request failed'), { status: 502 });
  return data;
}

// Create an installment schedule once. Existing schedule rows are never overwritten.
router.post('/admin/chits/:chitId/installments/generate', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const chitId = idSchema.parse(req.params.chitId);
  const chitRef = db().collection('chits').doc(chitId);
  const chitSnap = await chitRef.get();
  if (!chitSnap.exists) return res.status(404).json({ error: 'Chit not found' });
  const chit = chitSnap.data();
  const start = new Date(chit.startDate || new Date().toISOString());
  const batch = db().batch();
  for (let month = 1; month <= Number(chit.durationMonths); month++) {
    const due = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth() + month - 1, Math.min(start.getUTCDate(), 28)));
    const ref = chitRef.collection('installments').doc(`month-${month}`);
    const old = await ref.get();
    if (!old.exists) batch.create(ref, { month, amount: Number(chit.monthlyInstallment), dueDate: due.toISOString(), status: 'scheduled', createdAt: ts() });
  }
  await batch.commit();
  res.json({ ok: true, generatedMonths: Number(chit.durationMonths) });
}));

router.get('/chits/:chitId/installments', authenticate, asyncRoute(async (req, res) => {
  const chitId = idSchema.parse(req.params.chitId), chitRef = db().collection('chits').doc(chitId);
  const chit = await chitRef.get();
  if (!chit.exists) return res.status(404).json({ error: 'Chit not found' });
  if (!requireMemberOrAdmin(chit.data(), req)) return res.status(403).json({ error: 'Not a chit member' });
  const snap = await chitRef.collection('installments').orderBy('month').get();
  res.json({ installments: snap.docs.map(d => ({ id: d.id, ...clean(d.data()) })) });
}));

router.post('/payments/cashfree/orders', authenticate, asyncRoute(async (req, res) => {
  const input = z.object({ chitId: idSchema, month: z.number().int().min(1).max(120) }).parse(req.body);
  const chitRef = db().collection('chits').doc(input.chitId);
  const chitSnap = await chitRef.get();
  if (!chitSnap.exists) return res.status(404).json({ error: 'Chit not found' });
  const chit = chitSnap.data();
  if (!memberOf(chit, req.auth.uid)) return res.status(403).json({ error: 'Not a chit member' });
  const installmentRef = chitRef.collection('installments').doc(`month-${input.month}`);
  const installment = await installmentRef.get();
  if (!installment.exists) return res.status(404).json({ error: 'Installment schedule not found. Ask admin to generate it.' });
  const user = req.profile;
  const phone = String(user.phoneNumber || '').replace(/\D/g, '').slice(-10);
  if (phone.length !== 10) return res.status(400).json({ error: 'A valid 10-digit customer phone number is required for Cashfree' });
  const memberPaymentRef = chitRef.collection('memberPayments').doc(`${req.auth.uid}_month-${input.month}`);
  const lockRef = db().collection('paymentLocks').doc(`${req.auth.uid}_${input.chitId}_${input.month}`);
  const orderId = `vc_${input.chitId}_${input.month}_${req.auth.uid.slice(0,8)}_${crypto.randomUUID().replace(/-/g,'').slice(0,10)}`.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 45);
  const orderRef = db().collection('paymentOrders').doc(orderId);
  let amount = 0;
  await db().runTransaction(async tx => {
    const [memberPaymentSnap, lockSnap] = await Promise.all([tx.get(memberPaymentRef), tx.get(lockRef)]);
    const dueAmount = Number(installment.data().amount || chit.monthlyInstallment);
    const alreadyPaid = Number(memberPaymentSnap.exists ? memberPaymentSnap.data().amount || 0 : 0);
    amount = Math.max(0, dueAmount - alreadyPaid);
    if (amount <= 0) throw Object.assign(new Error('This member installment is already paid'), { status: 409 });
    if (lockSnap.exists && (lockSnap.data().status === 'created' || (lockSnap.data().status === 'creating' && Number(lockSnap.data().expiresAtMs || 0) > Date.now()) || lockSnap.data().status === 'reconciliation_required')) {
      throw Object.assign(new Error('A payment order is already active or awaiting reconciliation for this installment. Do not create another order until its provider status is confirmed.'), { status: 409 });
    }
    tx.create(orderRef, { orderId, uid:req.auth.uid, chitId:input.chitId, month:input.month, amount, currency:'INR', status:'creating', createdAt:ts() });
    tx.set(lockRef, { orderId, status:'creating', expiresAtMs:Date.now()+15*60*1000, updatedAt:ts() });
  });
  let order;
  try {
    order = await cashfreeRequest('/orders', 'POST', {
      order_id: orderId, order_amount: amount, order_currency: 'INR',
      customer_details: { customer_id: req.auth.uid, customer_name: user.name || 'VAIMO Customer', customer_phone: phone, customer_email: `${String(user.username || 'customer').toLowerCase()}@users.vaimochits.com` },
      order_meta: { return_url: process.env.CASHFREE_RETURN_URL || 'https://vaimochits.onrender.com/payment-return?order_id={order_id}', notify_url: process.env.CASHFREE_WEBHOOK_URL || 'https://vaimochits.onrender.com/api/payments/cashfree/webhook' },
      order_note: `Chit ${input.chitId} installment month ${input.month}`
    }, orderId);
    await db().runTransaction(async tx => { const current = await tx.get(orderRef); if (current.exists && current.data().status !== 'paid') { tx.set(orderRef, { status: 'created', cashfreePaymentSessionId: order.payment_session_id, updatedAt: ts() }, { merge: true }); tx.set(lockRef, { status: 'created', updatedAt: ts() }, { merge: true }); } });
  } catch (error) {
    await Promise.all([orderRef.set({ status: 'creation_failed', errorCode: 'CASHFREE_ORDER_CREATE_FAILED', updatedAt: ts() }, { merge: true }), lockRef.set({ status: 'failed', updatedAt: ts() }, { merge: true })]);
    throw error;
  }
  res.status(201).json({ orderId, paymentSessionId: order.payment_session_id, paymentLink: order.payment_link || null, amount, currency: 'INR', environment: process.env.CASHFREE_ENV === 'production' ? 'production' : 'sandbox' });
}));

// Webhook signature is checked against the exact raw body, never parsed/re-serialized JSON.
router.post('/payments/cashfree/webhook', asyncRoute(async (req, res) => {
  const secret = process.env.CASHFREE_CLIENT_SECRET;
  if (!secret) return res.status(503).json({ error: 'Cashfree webhook is not configured' });
  const signature = req.header('x-webhook-signature');
  const timestamp = req.header('x-webhook-timestamp');
  if (!signature || !timestamp || typeof req.rawBody !== 'string') return res.status(400).json({ error: 'Missing Cashfree signature headers or raw body' });
  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}${req.rawBody}`).digest('base64');
  const a = Buffer.from(signature), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(401).json({ error: 'Invalid Cashfree signature' });
  let payload;
  try { payload = JSON.parse(req.rawBody); } catch (_) { return res.status(400).json({ error: 'Invalid webhook JSON' }); }
  const data = payload.data || {};
  const orderId = data.order?.order_id || data.order_id;
  const paymentStatus = data.payment?.payment_status || data.payment_status;
  if (!orderId) return res.status(200).json({ received: true, ignored: true });
  const orderRef = db().collection('paymentOrders').doc(String(orderId));
  const orderSnap = await orderRef.get();
  if (!orderSnap.exists) return res.status(200).json({ received: true, ignored: true });
  const orderData = orderSnap.data();
  if (paymentStatus === 'SUCCESS') {
    const paidAmount = Number(data.payment?.payment_amount ?? data.order?.order_amount ?? data.order_amount);
    const paidCurrency = String(data.payment?.payment_currency || data.order?.order_currency || 'INR');
    if (!Number.isFinite(paidAmount) || Math.abs(paidAmount - Number(orderData.amount)) > 0.001 || paidCurrency !== 'INR') {
      await orderRef.set({ status: 'reconciliation_required', reconciliationReason: 'Webhook amount/currency mismatch', updatedAt: ts() }, { merge: true });
      return res.status(409).json({ error: 'Payment amount or currency mismatch; manual reconciliation required' });
    }
    const cfPaymentId = String(data.payment?.cf_payment_id || '');
    if (!cfPaymentId) return res.status(400).json({ error: 'Cashfree payment ID missing' });
    const chitRef = db().collection('chits').doc(orderData.chitId);
    const installmentRef = chitRef.collection('installments').doc(`month-${orderData.month}`);
    const memberPaymentRef = chitRef.collection('memberPayments').doc(`${orderData.uid}_month-${orderData.month}`);
    const eventRef = chitRef.collection('paymentEvents').doc(`cashfree_${cfPaymentId}`);
    const txRef = db().collection('transactions').doc(`cashfree_${cfPaymentId}`);
    const lockRef = db().collection('paymentLocks').doc(`${orderData.uid}_${orderData.chitId}_${orderData.month}`);
    await db().runTransaction(async tx => {
      const [freshOrder, installmentSnap, memberPaymentSnap, eventSnap] = await Promise.all([
        tx.get(orderRef), tx.get(installmentRef), tx.get(memberPaymentRef), tx.get(eventRef)
      ]);
      if (!freshOrder.exists || freshOrder.data().status === 'paid' || eventSnap.exists) return;
      if (!installmentSnap.exists) throw Object.assign(new Error('Installment schedule missing for paid Cashfree order'), { status: 409 });
      const dueAmount = Number(installmentSnap.data().amount);
      const previous = Number(memberPaymentSnap.exists ? memberPaymentSnap.data().amount || 0 : 0);
      const cumulative = previous + paidAmount;
      if (cumulative > dueAmount) {
        tx.update(orderRef, { status: 'reconciliation_required', reconciliationReason: 'Successful payment exceeds remaining installment due', cfPaymentId, updatedAt: ts() });
        tx.set(lockRef, { status: 'reconciliation_required', updatedAt: ts() }, { merge: true });
        return;
      }
      const status = cumulative === dueAmount ? 'paid' : 'partial';
      tx.update(orderRef, { status: 'paid', cfPaymentId, paidAt: ts(), webhookEvent: payload.type || null, updatedAt: ts() });
      tx.set(lockRef, { status: 'paid', updatedAt: ts() }, { merge: true });
      tx.set(memberPaymentRef, { uid: orderData.uid, chitId: orderData.chitId, month: orderData.month,
        amount: cumulative, dueAmount, status, mode: 'cashfree', paymentOrderId: String(orderId),
        paidAt: ts(), updatedAt: ts(), createdAt: memberPaymentSnap.exists ? memberPaymentSnap.data().createdAt : ts() }, { merge: true });
      tx.create(eventRef, { eventId: `cashfree_${cfPaymentId}`, uid: orderData.uid, chitId: orderData.chitId,
        month: orderData.month, amount: paidAmount, mode: 'cashfree', providerPaymentId: cfPaymentId,
        orderId: String(orderId), status: 'posted', createdAt: ts() });
      tx.create(txRef, { uid: orderData.uid, chitId: orderData.chitId, month: orderData.month,
        amount: paidAmount, currency: 'INR', status: 'paid', provider: 'cashfree', orderId: String(orderId),
        cfPaymentId, createdAt: ts(), paidAt: ts() });
    });
  } else if (paymentStatus === 'FAILED' || paymentStatus === 'USER_DROPPED') {
    if (orderData.status !== 'paid') {
      const lockRef = db().collection('paymentLocks').doc(`${orderData.uid}_${orderData.chitId}_${orderData.month}`);
      await Promise.all([orderRef.set({ status: 'failed', providerStatus: paymentStatus, updatedAt: ts() }, { merge: true }), lockRef.set({ status: 'failed', updatedAt: ts() }, { merge: true })]);
    }
  }
  res.status(200).json({ received: true });
}));

router.get('/payments/cashfree/orders/:orderId', authenticate, asyncRoute(async (req, res) => {
  const orderId = idSchema.parse(req.params.orderId), ref = db().collection('paymentOrders').doc(orderId);
  const snap = await ref.get();
  if (!snap.exists) return res.status(404).json({ error: 'Payment order not found' });
  if (!isAdmin(req) && snap.data().uid !== req.auth.uid) return res.status(403).json({ error: 'Not your payment order' });
  const verified = await cashfreeRequest(`/orders/${encodeURIComponent(orderId)}`, 'GET');
  res.json({ order: { id: orderId, localStatus: snap.data().status, providerStatus: verified.order_status, amount: snap.data().amount } });
}));

// Authenticated document upload. File bytes are stored in Firebase Storage by this server.
router.post('/admin/chits/:chitId/documents/upload', authenticate, requireAdmin, upload.single('file'), asyncRoute(async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Choose a document file' });
  const bytes = req.file.buffer;
  const isPdf = bytes.subarray(0,5).toString('ascii') === '%PDF-';
  const isJpeg = bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  const isPng = bytes.length >= 8 && bytes.subarray(0,8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]));
  if (!isPdf && !isJpeg && !isPng) return res.status(400).json({ error: 'File content is not a valid PDF, JPG or PNG document' });
  const chitId = idSchema.parse(req.params.chitId);
  const chitRef = db().collection('chits').doc(chitId);
  const chitSnap = await chitRef.get();
  if (!chitSnap.exists) return res.status(404).json({ error: 'Chit not found' });
  const title = String(req.body.title || req.file.originalname).trim().slice(0, 120);
  const type = z.enum(['agreement', 'rules', 'receipt', 'other']).parse(req.body.type || 'other');
  const safeName = req.file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_').slice(-100);
  const storagePath = `chits/${chitId}/documents/${Date.now()}_${safeName}`;
  const bucket = admin.storage().bucket();
  if (!bucket.name) throw Object.assign(new Error('Firebase Storage bucket is not configured. Set FIREBASE_STORAGE_BUCKET.'), { status: 503 });
  const file = bucket.file(storagePath);
  await file.save(req.file.buffer, { resumable: false, metadata: { contentType: req.file.mimetype, metadata: { uploadedBy: req.auth.uid } }, public: false });
  const docRef = chitRef.collection('documents').doc();
  await docRef.set({ title, type, storagePath, fileName: safeName, contentType: req.file.mimetype, size: req.file.size, createdBy: req.auth.uid, createdAt: ts() });
  res.status(201).json({ ok: true, documentId: docRef.id, storagePath });
}));

router.get('/chits/:chitId/documents/:documentId/download', authenticate, asyncRoute(async (req, res) => {
  const chitId = idSchema.parse(req.params.chitId), documentId = idSchema.parse(req.params.documentId);
  const chitRef = db().collection('chits').doc(chitId), chit = await chitRef.get();
  if (!chit.exists) return res.status(404).json({ error: 'Chit not found' });
  if (!requireMemberOrAdmin(chit.data(), req)) return res.status(403).json({ error: 'Not a chit member' });
  const doc = await chitRef.collection('documents').doc(documentId).get();
  if (!doc.exists) return res.status(404).json({ error: 'Document not found' });
  const [url] = await admin.storage().bucket().file(doc.data().storagePath).getSignedUrl({ action: 'read', expires: Date.now() + 10 * 60 * 1000 });
  res.json({ url, expiresInSeconds: 600 });
}));

router.post('/admin/customers/:uid/status', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const status = z.enum(['active', 'disabled']).parse(req.body?.status);
  const uid = idSchema.parse(req.params.uid);
  const ref = db().collection('users').doc(uid), snap = await ref.get();
  if (!snap.exists || snap.data().role !== 'customer') return res.status(404).json({ error: 'Customer not found' });
  await ref.update({ status, updatedAt: ts() });
  await admin.auth().updateUser(uid, { disabled: status === 'disabled' });
  res.json({ ok: true, status });
}));

router.get('/admin/reports/chit/:chitId', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const chitId = idSchema.parse(req.params.chitId), chitRef = db().collection('chits').doc(chitId);
  const chit = await chitRef.get();
  if (!chit.exists) return res.status(404).json({ error: 'Chit not found' });
  const [members, installments, auctions, transactions] = await Promise.all([
    chitRef.collection('members').get(), chitRef.collection('installments').get(),
    chitRef.collection('auctions').get(), db().collection('transactions').where('chitId', '==', chitId).get()
  ]);
  const paid = transactions.docs.filter(d => d.data().status === 'paid').reduce((s,d) => s + Number(d.data().amount || 0), 0);
  const pending = installments.docs.filter(d => d.data().status !== 'paid').reduce((s,d) => s + Number(d.data().amount || 0), 0);
  res.json({ report: { chitId, title: chit.data().title, memberCount: members.size, installmentCount: installments.size, auctionCount: auctions.size, paidAmount: paid, pendingAmount: pending, transactions: transactions.docs.map(d => ({ id: d.id, ...clean(d.data()) })) } });
}));

router.get('/admin/reports/export.csv', authenticate, requireAdmin, asyncRoute(async (_req, res) => {
  const snap = await db().collection('transactions').orderBy('createdAt', 'desc').limit(5000).get();
  const quote = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const rows = [['transactionId','uid','chitId','month','amount','currency','status','provider'], ...snap.docs.map(d => { const x=d.data(); return [d.id,x.uid,x.chitId,x.month,x.amount,x.currency,x.status,x.provider]; })];
  res.type('text/csv').attachment('vaimo-chits-transactions.csv').send(rows.map(r => r.map(quote).join(',')).join('\n'));
}));


router.put('/admin/chits/:chitId', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const input = z.object({ title: z.string().trim().min(2).max(100).optional(), amount: moneySchema.optional(), memberLimit: z.number().int().min(2).max(1000).optional(), durationMonths: z.number().int().min(2).max(120).optional(), monthlyInstallment: moneySchema.optional(), startDate: z.string().datetime().nullable().optional() }).refine(v => Object.keys(v).length > 0).parse(req.body);
  const ref = db().collection('chits').doc(idSchema.parse(req.params.chitId));
  const snap = await ref.get();
  if (!snap.exists) return res.status(404).json({ error: 'Chit not found' });
  if (input.memberLimit !== undefined && input.memberLimit < Number(snap.data().memberCount || 0)) return res.status(409).json({ error: 'Member limit cannot be lower than current member count' });
  const financialKeys = ['amount','durationMonths','monthlyInstallment'];
  if (financialKeys.some(k => input[k] !== undefined)) {
    const [schedule, payments] = await Promise.all([ref.collection('installments').limit(1).get(), ref.collection('memberPayments').limit(1).get()]);
    if (!schedule.empty || !payments.empty) return res.status(409).json({ error: 'Financial chit terms are locked after installment schedules or payments exist. Use the audited installment editor for future due changes.' });
  }
  await ref.update({ ...input, updatedAt: ts(), updatedBy: req.auth.uid });
  await ref.collection('auditLogs').add({ action:'chit_updated', changes:input, actorUid:req.auth.uid, createdAt:ts() });
  res.json({ ok: true });
}));

router.post('/admin/chits/:chitId/auctions/:auctionId/settle', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const chitId = idSchema.parse(req.params.chitId), auctionId = idSchema.parse(req.params.auctionId);
  const chitRef = db().collection('chits').doc(chitId), auctionRef = chitRef.collection('auctions').doc(auctionId);
  const result = await db().runTransaction(async tx => {
    const [chitSnap, auctionSnap] = await Promise.all([tx.get(chitRef), tx.get(auctionRef)]);
    if (!chitSnap.exists || !auctionSnap.exists) throw Object.assign(new Error('Chit or auction not found'), { status: 404 });
    const chit = chitSnap.data(), auction = auctionSnap.data();
    if (auction.status === 'closed' && auction.winnerUid) return { winnerUid: auction.winnerUid, discountAmount: auction.highestDiscount, prizeAmount: auction.prizeAmount, alreadySettled: true };
    if (!['live','closed'].includes(auction.status)) throw Object.assign(new Error('Only a live or closed auction can be settled.'), { status: 409 });
    if (auction.status === 'live' && auction.endsAt && Date.now() < Date.parse(auction.endsAt)) throw Object.assign(new Error('Auction end time has not arrived'), { status: 409 });
    if (!auction.highestBidderUid || Number(auction.highestDiscount || 0) <= 0) throw Object.assign(new Error('No valid bid exists for settlement'), { status: 409 });
    const prizeAmount = Number(chit.amount) - Number(auction.highestDiscount);
    if (prizeAmount <= 0) throw Object.assign(new Error('Invalid prize amount'), { status: 409 });
    tx.update(auctionRef, { status: 'closed', winnerUid: auction.highestBidderUid, discountAmount: Number(auction.highestDiscount), prizeAmount, settledBy: req.auth.uid, settledAt: ts(), updatedAt: ts() });
    return { winnerUid: auction.highestBidderUid, discountAmount: Number(auction.highestDiscount), prizeAmount, alreadySettled: false };
  });
  res.json({ ok: true, ...result });
}));

// Per-member installment ledger. A chit-month is NOT globally marked paid: every member
// has an independent payment record so one member's payment never clears another's dues.
router.get('/chits/:chitId/account', authenticate, asyncRoute(async (req, res) => {
  const chitId = idSchema.parse(req.params.chitId);
  const chitRef = db().collection('chits').doc(chitId);
  const chitSnap = await chitRef.get();
  if (!chitSnap.exists) return res.status(404).json({ error: 'Chit not found' });
  const chit = chitSnap.data();
  if (!requireMemberOrAdmin(chit, req)) return res.status(403).json({ error: 'Not a chit member' });
  const uid = isAdmin(req) && req.query.uid ? idSchema.parse(String(req.query.uid)) : req.auth.uid;
  if (!isAdmin(req) && uid !== req.auth.uid) return res.status(403).json({ error: 'Not your account' });
  if (isAdmin(req) && req.query.uid) {
    const membership = await chitRef.collection('members').doc(uid).get();
    if (!membership.exists) return res.status(404).json({ error: 'Customer is not a member of this chit' });
  }
  const [schedule, payments, auctions, userSnap] = await Promise.all([
    chitRef.collection('installments').orderBy('month').get(),
    chitRef.collection('memberPayments').where('uid', '==', uid).orderBy('month').get(),
    chitRef.collection('auctions').orderBy('month').get(),
    db().collection('users').doc(uid).get()
  ]);
  const paymentByMonth = new Map(payments.docs.map(d => [Number(d.data().month), { id: d.id, ...clean(d.data()) }]));
  const installments = schedule.docs.map(d => {
    const x = clean(d.data()), payment = paymentByMonth.get(Number(x.month));
    return { ...x, payment: payment || null, paidAmount: Number(payment?.amount || 0), status: payment?.status || 'pending' };
  });
  const ledgerSummary = calculateMemberLedger(installments, payments.docs.map(d => d.data()), chit.durationMonths, chit.monthlyInstallment);
  const paid = ledgerSummary.paidAmount;
  const paidCount = ledgerSummary.paidMonths;
  const next = ledgerSummary.installments.find(x => x.status !== 'paid');
  const ledgers = await chitRef.collection('financialLedger').orderBy('createdAt','desc').limit(100).get();
  res.json({ chit: { id: chitId, ...clean(chit) }, member: userSnap.exists ? { uid, ...clean(userSnap.data()) } : { uid }, installments: ledgerSummary.installments, auctions: auctions.docs.map(d => ({ id:d.id, ...clean(d.data()) })), summary: { totalMonths:ledgerSummary.totalMonths, paidMonths:paidCount, remainingMonths:ledgerSummary.remainingMonths, paidAmount:paid, pendingAmount:ledgerSummary.pendingAmount, nextAmount:ledgerSummary.nextAmount, nextMonth:ledgerSummary.nextMonth, reserveBalance:Number(chit.reserveBalance || 0), interestEarned:Number(chit.interestEarned || 0) }, financialLedger: isAdmin(req) ? ledgers.docs.map(d => ({id:d.id,...clean(d.data())})) : [] });
}));

router.post('/admin/chits/:chitId/members/:uid/payments', authenticate, requireAdmin, asyncRoute(async (req,res) => {
  const chitId = idSchema.parse(req.params.chitId), uid = idSchema.parse(req.params.uid);
  const input = z.object({
    month: z.number().int().min(1).max(120), amount: moneySchema,
    mode: z.enum(['cash','upi','bank_transfer','cheque','other']),
    reference: z.string().trim().max(120).optional(),
    paidAt: z.string().datetime().optional(), notes: z.string().trim().max(500).optional(),
    idempotencyKey: z.string().trim().min(8).max(100).optional()
  }).parse(req.body);
  const chitRef = db().collection('chits').doc(chitId);
  const memberRef = chitRef.collection('members').doc(uid);
  const installmentRef = chitRef.collection('installments').doc(`month-${input.month}`);
  const paymentRef = chitRef.collection('memberPayments').doc(`${uid}_month-${input.month}`);
  const eventId = input.idempotencyKey || crypto.randomUUID();
  const eventRef = chitRef.collection('paymentEvents').doc(eventId);
  const transactionRef = db().collection('transactions').doc(`${chitId}_${eventId}`);
  const result = await db().runTransaction(async tx => {
    const [memberSnap, installmentSnap, paymentSnap, eventSnap] = await Promise.all([
      tx.get(memberRef), tx.get(installmentRef), tx.get(paymentRef), tx.get(eventRef)
    ]);
    if (!memberSnap.exists) throw Object.assign(new Error('Customer is not a member of this chit'), { status: 404 });
    if (!installmentSnap.exists) throw Object.assign(new Error('Installment schedule is not configured'), { status: 409 });
    if (eventSnap.exists) return { ...eventSnap.data(), duplicate: true };
    const due = Number(installmentSnap.data().amount);
    const previous = Number(paymentSnap.exists ? paymentSnap.data().amount || 0 : 0);
    const total = previous + input.amount;
    if (!Number.isSafeInteger(due) || due <= 0) throw Object.assign(new Error('Invalid installment amount in schedule'), { status: 409 });
    if (total > due) throw Object.assign(new Error('Payment exceeds this month due. Record an adjustment separately.'), { status: 409 });
    const status = total === due ? 'paid' : 'partial';
    const paidAt = input.paidAt ? new Date(input.paidAt) : new Date();
    const event = { eventId, uid, chitId, month: input.month, amount: input.amount, mode: input.mode,
      reference: input.reference || null, notes: input.notes || null, paidAt, status: 'posted',
      recordedBy: req.auth.uid, createdAt: ts() };
    tx.create(eventRef, event);
    tx.set(paymentRef, { uid, chitId, month: input.month, amount: total, dueAmount: due, status,
      mode: input.mode, lastReference: input.reference || null, paidAt, updatedAt: ts(),
      createdAt: paymentSnap.exists ? paymentSnap.data().createdAt : ts() }, { merge: true });
    tx.create(transactionRef, { ...event, status: 'paid', provider: input.mode, currency: 'INR' });
    tx.set(chitRef.collection('auditLogs').doc(), { action:'member_payment_recorded', uid, month:input.month, amount:input.amount, eventId, actorUid:req.auth.uid, createdAt:ts() });
    return { eventId, amount: total, paymentAmount: input.amount, dueAmount: due, status, remaining: due-total, duplicate: false };
  });
  res.status(result.duplicate ? 200 : 201).json({ ok: true, payment: result });
}));

router.post('/admin/chits/:chitId/financial-adjustments', authenticate, requireAdmin, asyncRoute(async (req,res)=>{
  const chitId=idSchema.parse(req.params.chitId);
  const input=z.object({field:z.enum(['reserveBalance','interestEarned']),amount:z.number().min(-1000000000).max(1000000000),operation:z.enum(['set','add']),reason:z.string().trim().min(3).max(500)}).parse(req.body);
  const ref=db().collection('chits').doc(chitId);
  const ledgerRef=ref.collection('financialLedger').doc();
  let newValue=0;
  await db().runTransaction(async tx=>{
    const snap=await tx.get(ref); if(!snap.exists) throw Object.assign(new Error('Chit not found'),{status:404});
    const old=Number(snap.data()[input.field]||0);
    newValue=input.operation==='set'?input.amount:old+input.amount;
    if(newValue<0) throw Object.assign(new Error('Financial balance cannot be negative'),{status:400});
    tx.update(ref,{[input.field]:newValue,updatedAt:ts()});
    tx.create(ledgerRef,{field:input.field,operation:input.operation,previousValue:old,changeAmount:input.amount,newValue,reason:input.reason,createdBy:req.auth.uid,createdAt:ts()});
    tx.set(ref.collection('auditLogs').doc(),{action:'financial_adjustment',field:input.field,operation:input.operation,previousValue:old,changeAmount:input.amount,newValue,reason:input.reason,actorUid:req.auth.uid,createdAt:ts()});
  });
  res.json({ok:true,field:input.field,value:newValue,ledgerId:ledgerRef.id});
}));

router.post('/admin/chits/:chitId/reserve-entry', authenticate, requireAdmin, asyncRoute(async(req,res)=>{
  const chitId=idSchema.parse(req.params.chitId);
  const input=z.object({
    memberCount:z.number().int().min(0).max(100000),
    amountPerMember:z.number().int().min(0).max(1000000000).optional(),
    reserveAmount:z.number().int().min(0).max(1000000000).optional(),
    interestAmount:z.number().int().min(0).max(1000000000),
    reason:z.string().trim().min(3).max(500),
    seatNumber:z.number().int().min(1).max(1000).optional(),
    seatNumbers:z.array(z.number().int().min(1).max(1000)).max(1000).optional(),
    seatAllocations:z.record(z.string(),z.number().int().min(0).max(1000000000)).optional()
  }).parse(req.body);
  const principal=input.reserveAmount ?? (input.memberCount*Number(input.amountPerMember||0));
  const amountPerMember=input.memberCount>0?Math.floor(principal/input.memberCount):0;
  const total=principal+input.interestAmount;
  if(!Number.isSafeInteger(principal)||!Number.isSafeInteger(total)) throw Object.assign(new Error('Calculated reserve total is too large'),{status:400});
  const ref=db().collection('chits').doc(chitId);
  const ledgerRef=ref.collection('financialLedger').doc();
  await db().runTransaction(async tx=>{
    const snap=await tx.get(ref);
    if(!snap.exists) throw Object.assign(new Error('Chit not found'),{status:404});
    const oldReserve=Number(snap.data().reserveBalance||0);
    const oldInterest=Number(snap.data().interestEarned||0);
    const newReserve=oldReserve+total;
    const newInterest=oldInterest+input.interestAmount;
    if(!Number.isSafeInteger(newReserve)||!Number.isSafeInteger(newInterest)) throw Object.assign(new Error('Reserve balance would exceed the safe money limit'),{status:400});
    tx.update(ref,{reserveBalance:newReserve,interestEarned:newInterest,reserveMemberCount:input.memberCount,reserveAmountPerMember:amountPerMember,updatedAt:ts()});
    tx.create(ledgerRef,{field:'reserveEntry',seatNumber:input.seatNumber ?? null,seatNumbers:input.seatNumbers ?? (input.seatNumber?[input.seatNumber]:[]),seatAllocations:input.seatAllocations ?? {},memberCount:input.memberCount,amountPerMember, reserveAmount:principal,principal,interestAmount:input.interestAmount,entryTotal:total,total:newReserve,previousReserve:oldReserve,newReserve,previousInterest:oldInterest,newInterest,reason:input.reason,createdBy:req.auth.uid,createdAt:ts()});
    tx.set(ref.collection('auditLogs').doc(),{action:'reserve_entry_saved',memberCount:input.memberCount,principal,interestAmount:input.interestAmount,entryTotal:total,previousReserve:oldReserve,newReserve,actorUid:req.auth.uid,createdAt:ts()});
  });
  const chitAfter=await ref.get();
  res.json({ok:true,memberCount:input.memberCount,principal,reserveAmount:principal,amountPerMember,remainder:input.memberCount?principal%input.memberCount:0,interestAmount:input.interestAmount,entryTotal:total,total:Number(chitAfter.data().reserveBalance||0)});
}));

router.get('/admin/chits/:chitId/overview', authenticate, requireAdmin, asyncRoute(async(req,res)=>{
  const chitId = idSchema.parse(req.params.chitId), ref = db().collection('chits').doc(chitId), snap = await ref.get();
  if (!snap.exists) return res.status(404).json({ error: 'Chit not found' });
  const [members, installments, auctions, transactions, manualAuctions, reserveEntries] = await Promise.all([
    ref.collection('members').get(), ref.collection('installments').orderBy('month').get(),
    ref.collection('auctions').orderBy('month').get(), db().collection('transactions').where('chitId','==',chitId).get(),
    ref.collection('manualAuctions').orderBy('createdAt','desc').limit(200).get(),
    ref.collection('financialLedger').where('field','==','reserveEntry').get()
  ]);
  const schedule = installments.docs.map(d => ({ id:d.id, ...d.data() }));
  const memberRows = await Promise.all(members.docs.map(async m => {
    const [u, ps] = await Promise.all([
      db().collection('users').doc(m.id).get(), ref.collection('memberPayments').where('uid','==',m.id).get()
    ]);
    const paymentByMonth = new Map(ps.docs.map(d => [Number(d.data().month), d.data()]));
    const monthRows = schedule.map(i => {
      const payment = paymentByMonth.get(Number(i.month));
      const due = Number(i.amount || snap.data().monthlyInstallment || 0);
      const paid = Number(payment?.amount || 0);
      return { month:Number(i.month), dueAmount:due, paidAmount:paid, balance:Math.max(0,due-paid), status:paid>=due?'paid':paid>0?'partial':'pending', paidAt:payment?.paidAt || null, mode:payment?.mode || null };
    });
    const paidAmount = monthRows.reduce((a,x)=>a+x.paidAmount,0);
    const dueTotal = monthRows.reduce((a,x)=>a+x.dueAmount,0);
    const pendingAmount = monthRows.reduce((a,x)=>a+x.balance,0);
    const paidMonths = monthRows.filter(x=>x.status==='paid').length;
    const next = monthRows.find(x=>x.status!=='paid');
    return { uid:m.id, ...(u.exists?clean(u.data()):clean(m.data())), paidAmount, dueTotal, pendingAmount,
      paidMonths, remainingMonths:monthRows.length-paidMonths, nextDue:next?.balance || 0, memberNo:Number(m.data().memberNo || 0), seatNumber:Number(m.data().seatNumber || m.data().memberNo || 0), mode:monthRows.filter(x=>x.mode).at(-1)?.mode || null, installmentLedger:monthRows,
      nextMonth:next?.month || null, installmentLedger:monthRows };
  }));
  const paidTransactions = transactions.docs.filter(d=>d.data().status==='paid');
  const collectedAmount = paidTransactions.reduce((a,d)=>a+Number(d.data().amount||0),0);
  const cashCollected = paidTransactions.filter(d=>['cash'].includes(String(d.data().provider||d.data().mode||'').toLowerCase())).reduce((a,d)=>a+Number(d.data().amount||0),0);
  const upiCollected = paidTransactions.filter(d=>['upi','phonepe'].includes(String(d.data().provider||d.data().mode||'').toLowerCase())).reduce((a,d)=>a+Number(d.data().amount||0),0);
  const pendingAmount = memberRows.reduce((a,m)=>a+m.pendingAmount,0);
  const auctionRows = auctions.docs.map(d=>({id:d.id,...clean(d.data())}));
  res.json({ chit:{id:chitId,...clean(snap.data()),manualAuctions:manualAuctions.docs.map(d=>({id:d.id,...clean(d.data())})),reserveEntries:reserveEntries.docs.map(d=>({id:d.id,...clean(d.data())}))}, members:memberRows,
    installments:schedule.map(x=>clean(x)), auctions:auctionRows,
    summary:{memberCount:members.size,seatLimit:Number(snap.data().memberLimit||0),
      seatsAvailable:Math.max(0,Number(snap.data().memberLimit||0)-members.size),
      collectedAmount,cashCollected,upiCollected,pendingAmount,reserveBalance:Number(snap.data().reserveBalance||0),
      interestEarned:Number(snap.data().interestEarned||0),totalTransactions:transactions.size,
      totalAuctionCount:auctionRows.length, latestAuction:auctionRows.at(-1)||null} });
}));


router.get('/admin/chits/:chitId/audit-logs', authenticate, requireAdmin, asyncRoute(async (req,res)=>{
  const chitId=idSchema.parse(req.params.chitId), limit=Math.min(Math.max(Number(req.query.limit||100),1),200);
  const snap=await db().collection('chits').doc(chitId).collection('auditLogs').orderBy('createdAt','desc').limit(limit).get();
  res.json({auditLogs:snap.docs.map(d=>({id:d.id,...clean(d.data())}))});
}));

router.get('/admin/chits/:chitId/payment-events', authenticate, requireAdmin, asyncRoute(async (req,res)=>{
  const chitId=idSchema.parse(req.params.chitId), uid=req.query.uid? idSchema.parse(String(req.query.uid)):null;
  let query=db().collection('chits').doc(chitId).collection('paymentEvents').orderBy('createdAt','desc').limit(Math.min(Math.max(Number(req.query.limit||100),1),200));
  if(uid) query=query.where('uid','==',uid);
  const snap=await query.get();
  res.json({paymentEvents:snap.docs.map(d=>({id:d.id,...clean(d.data())}))});
}));

router.put('/admin/chits/:chitId/installments/:month', authenticate, requireAdmin, asyncRoute(async(req,res)=>{
  const chitId=idSchema.parse(req.params.chitId), month=z.coerce.number().int().min(1).max(120).parse(req.params.month);
  const input=z.object({amount:moneySchema.optional(),dueDate:z.string().datetime().optional(),status:z.enum(['scheduled','paused']).optional()}).refine(v=>Object.keys(v).length>0).parse(req.body);
  const chitRef=db().collection('chits').doc(chitId);
  const ref=chitRef.collection('installments').doc(`month-${month}`);
  const snap=await ref.get(); if(!snap.exists) return res.status(404).json({error:'Installment month not found'});
  if (input.amount !== undefined) {
    const paid = await chitRef.collection('memberPayments').where('month','==',month).limit(1).get();
    if (!paid.empty) return res.status(409).json({error:'Cannot change this installment amount after a member payment exists. Create an adjustment instead.'});
  }
  await ref.update({...input,updatedAt:ts(),updatedBy:req.auth.uid});
  await Promise.all([
    chitRef.collection('financialLedger').add({field:'installmentSchedule',month,changes:input,reason:'Admin edited installment schedule',createdBy:req.auth.uid,createdAt:ts()}),
    chitRef.collection('auditLogs').add({action:'installment_schedule_updated',month,changes:input,actorUid:req.auth.uid,createdAt:ts()})
  ]);
  res.json({ok:true});
}));

module.exports = router;
