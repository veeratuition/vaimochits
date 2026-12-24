const fs = require('node:fs');
const path = require('node:path');
const admin = require('firebase-admin');

function initializeFirebase() {
  if (admin.apps.length) return admin;

  // Preferred local setup: download a Firebase service-account JSON and point
  // FIREBASE_SERVICE_ACCOUNT_PATH at it. Never commit this file to Git.
  const configuredPath = process.env.FIREBASE_SERVICE_ACCOUNT_PATH || './serviceAccountKey.json';
  const serviceAccountPath = path.isAbsolute(configuredPath)
    ? configuredPath
    : path.resolve(process.cwd(), configuredPath);

  let credential;
  let projectId = process.env.FIREBASE_PROJECT_ID;
  if (fs.existsSync(serviceAccountPath)) {
    let serviceAccount;
    try {
      serviceAccount = JSON.parse(fs.readFileSync(serviceAccountPath, 'utf8'));
    } catch (error) {
      throw new Error(`Firebase service-account JSON is invalid at ${serviceAccountPath}: ${error.message}`);
    }
    projectId = projectId || serviceAccount.project_id;
    credential = admin.credential.cert(serviceAccount);
  } else if (process.env.FIREBASE_CLIENT_EMAIL && process.env.FIREBASE_PRIVATE_KEY) {
    if (!projectId) throw new Error('Missing FIREBASE_PROJECT_ID. Set it in backend/.env or provide serviceAccountKey.json.');
    credential = admin.credential.cert({
      projectId,
      clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
      privateKey: process.env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, '\n')
    });
  } else {
    throw new Error(
      `Firebase Admin credentials not found. Download a service-account JSON from Firebase Console, ` +
      `save it as ${serviceAccountPath}, or set FIREBASE_CLIENT_EMAIL and FIREBASE_PRIVATE_KEY in backend/.env.`
    );
  }

  if (!projectId) throw new Error('Firebase project ID is missing. Set FIREBASE_PROJECT_ID or use a service-account JSON containing project_id.');

  admin.initializeApp({
    credential,
    projectId,
    storageBucket: process.env.FIREBASE_STORAGE_BUCKET || undefined
  });
  console.log(`Firebase Admin initialized for project: ${projectId}`);
  return admin;
}

module.exports = { admin, initializeFirebase };
