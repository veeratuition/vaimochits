require('dotenv').config();
const { initializeFirebase, admin } = require('../src/firebase');
(async () => {
  initializeFirebase();
  const uid = process.argv[2];
  if (!uid) throw new Error('Usage: node scripts/promote-admin.js <firebase-auth-uid>');
  await admin.auth().setCustomUserClaims(uid, { role: 'admin', admin: true });
  await admin.firestore().collection('users').doc(uid).set({ uid, role: 'admin', status: 'active' }, { merge: true });
  console.log(`Admin role assigned to ${uid}. Ask the user to sign out and sign in again.`);
  process.exit(0);
})().catch(err => { console.error(err); process.exit(1); });
