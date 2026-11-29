// Backend Server for Djassa CI - E-commerce Platform // Author: Djassa CI Team
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const bcryptjs = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');
const http = require('http');
const socketIo = require('socket.io');
require('dotenv').config();
const { findFaqAnswer, MAWA_FAQ_UNAVAILABLE_MESSAGE } = require('./mawa_faq');

// ===== HASHAGE DE MOT DE PASSE (bcrypt avec migration SHA-256 / texte clair) =====
async function hashPassword(password) {
  return await bcryptjs.hash(password, 10);
}

async function verifyPassword(password, storedHash) {
  if (!storedHash) return false;

  // Hash bcrypt existant ($2a$, $2b$, $2y$)
  if (
    storedHash.startsWith('$2a$') ||
    storedHash.startsWith('$2b$') ||
    storedHash.startsWith('$2y$')
  ) {
    return await bcryptjs.compare(password, storedHash);
  }

  // Fallback SHA-256 (comptes existants)
  const sha256Hash = crypto.createHash('sha256').update(password).digest('hex');
  if (storedHash === sha256Hash) return true;

  // Fallback texte clair (comptes trÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s anciens)
  if (storedHash === password) return true;

  return false;
}

async function hashAndMigrate(password, users, userIndex) {
  const newHash = await bcryptjs.hash(password, 10);
  users[userIndex] = { ...users[userIndex], password: newHash };
  writeJSONFile(USERS_FILE, users);
  return newHash;
}

const GENIUSPAY_API_KEY = process.env.GENIUSPAY_API_KEY;
const GENIUSPAY_SECRET_KEY = process.env.GENIUSPAY_SECRET_KEY;
const fetch = require('node-fetch');

const chatRoutes = require('./routes/chatRoutes');

const admin = require('firebase-admin');
let firebaseAdminReady = false;
if (process.env.FIREBASE_SERVICE_ACCOUNT) {
  try {
    admin.initializeApp({
      credential: admin.credential.cert(
        JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)
      ),
    });
    firebaseAdminReady = true;
    console.log('ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã¢â‚¬Å“ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ Firebase Admin initialisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©');
  } catch (e) {
    console.error('ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚ÂÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°chec initialisation Firebase Admin:', e.message);
  }
} else {
  console.error('ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚ÂÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ FIREBASE_SERVICE_ACCOUNT manquant, notifications FCM dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©sactivÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es');
}

function isFirebaseAdminInitialized() {
  return firebaseAdminReady && admin.apps && admin.apps.length > 0;
}

// Normalise toutes les valeurs de data en chaÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â®nes (contrainte FCM).
function fcmData(data) {
  const out = {};
  for (const [k, v] of Object.entries(data || {})) {
    out[k] = v === undefined || v === null ? '' : String(v);
  }
  return out;
}

// Envoie une notification FCM ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  un jeton unique (non bloquant, ne rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©vÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨le pas le jeton).
async function sendFcmToToken(fcmToken, { title, body, type, data = {} }) {
  if (!isFirebaseAdminInitialized()) {
    console.error('FCM non envoyÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©: Firebase Admin non initialisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©');
    return false;
  }
  if (!fcmToken || typeof fcmToken !== 'string' || fcmToken.trim() === '') {
    console.error('FCM non envoyÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©: jeton manquant ou invalide');
    return false;
  }
  try {
    await admin.messaging().send({
      token: fcmToken,
      notification: { title, body },
      data: { type, ...fcmData(data) },
    });
    return true;
  } catch (e) {
    console.error('Erreur envoi FCM (jeton):', e.message || e);
    return false;
  }
}

// Envoie une notification FCM ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  un topic (non bloquant).
async function sendFcmToTopic(topic, { title, body, type, data = {} }) {
  if (!isFirebaseAdminInitialized()) {
    console.error(`FCM topic ${topic} non envoyÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©: Firebase Admin non initialisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©`);
    return false;
  }
  if (!topic || typeof topic !== 'string') {
    console.error('FCM topic non envoyÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©: topic manquant');
    return false;
  }
  try {
    await admin.messaging().send({
      topic,
      notification: { title, body },
      data: { type, ...fcmData(data) },
    });
    return true;
  } catch (e) {
    console.error(`Erreur envoi FCM (topic ${topic}):`, e.message || e);
    return false;
  }
}

// Envoie une notification ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  plusieurs utilisateurs dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©dupliquÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©s par jeton (non bloquant par destinataire).
// users: tableau d'objets { id, fcmToken }. Ignore les doublons de jeton et les utilisateurs sans jeton valide.
async function sendFcmToUsers(users, { title, body, type, data = {} }) {
  if (!isFirebaseAdminInitialized()) {
    console.error('FCM users non envoyÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©: Firebase Admin non initialisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©');
    return { sent: 0, skipped: 0, errors: 0 };
  }
  if (!Array.isArray(users) || users.length === 0) {
    return { sent: 0, skipped: 0, errors: 0 };
  }

  const seenTokens = new Set();
  let sent = 0;
  let skipped = 0;
  let errors = 0;

  for (const u of users) {
    if (!u || !u.fcmToken || typeof u.fcmToken !== 'string') {
      skipped++;
      continue;
    }
    const token = u.fcmToken.trim();
    if (token === '' || seenTokens.has(token)) {
      skipped++;
      continue;
    }
    seenTokens.add(token);
    try {
      const ok = await sendFcmToToken(token, { title, body, type, data });
      if (ok) sent++; else errors++;
    } catch (e) {
      console.error(`Erreur envoi FCM utilisateur ${u.id}:`, e.message || e);
      errors++;
    }
  }

  console.log(`FCM users: sent=${sent} skipped=${skipped} errors=${errors}`);
  return { sent, skipped, errors };
}

// (Notifications team/savings, additif) RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©sout les destinataires par id utilisateur.
// Effet secondaire best-effort: ne jamais bloquer le traitement mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tier.
function resolveFcmUsersByIds(userIds, usersArray) {
  try {
    const ids = Array.isArray(userIds) ? Array.from(new Set(userIds.map((id) => parseInt(id, 10)).filter((n) => Number.isFinite(n) && n > 0))) : [];
    const all = Array.isArray(usersArray) ? usersArray : readJSONFile(USERS_FILE);
    const arr = Array.isArray(all) ? all : [];
    return ids.map((id) => arr.find((u) => u && parseInt(u.id, 10) === id)).filter(Boolean);
  } catch (e) {
    console.error('resolveFcmUsersByIds error:', e && e.message ? e.message : e);
    return [];
  }
}

// ===== NOTIFICATIONS PERSISTANTES =====
// CrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e une notification persistante pour un utilisateur, avec dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©duplication par sourceEventId.
// Non bloquant : n'interrompt pas le flux mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tier si l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©criture ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©choue.
// Retourne true si crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e, false si dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©dupliquÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e, lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨ve une exception si ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©criture ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©choue.
async function createNotification(userId, type, title, message, data = {}, sourceEventId, existingNotifications) {
  try {
    if (!userId || !type || !title || !message) {
      console.warn('createNotification: paramÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨tres manquants', { userId, type, title: !!title, message: !!message });
      return false;
    }
    const targetUserId = parseInt(userId, 10);
    if (!Number.isFinite(targetUserId) || targetUserId <= 0) {
      console.warn('createNotification: userId invalide', { userId });
      return false;
    }

    // VÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifier que l'utilisateur existe
    const users = readJSONFile(USERS_FILE);
    const user = users.find((u) => parseInt(u.id, 10) === targetUserId);
    if (!user) {
      console.warn('createNotification: utilisateur introuvable', { userId: targetUserId });
      return false;
    }

    // DÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©duplication par sourceEventId (rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©siste aux redÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©marrages)
    // Utilise le tableau passÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© en paramÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨tre pour ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©viter TOCTOU
    const notificationsForCheck = existingNotifications ?? readJSONFile(NOTIFICATIONS_FILE);
    if (sourceEventId) {
      const duplicate = notificationsForCheck.find(
        (n) => parseInt(n.userId, 10) === targetUserId && n.sourceEventId === sourceEventId
      );
      if (duplicate) {
        return false; // DÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  notifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© pour cet ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©vÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nement
      }
    }

    const notification = {
      id: Date.now() + Math.floor(Math.random() * 1000),
      userId: targetUserId,
      type,
      title,
      message,
      data,
      read: false,
      createdAt: new Date().toISOString(),
      sourceEventId: sourceEventId || null,
    };

    // Si on a dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  lu le fichier, on l'utilise, sinon on relit
    const notifications = existingNotifications ?? readJSONFile(NOTIFICATIONS_FILE);
    notifications.push(notification);
    const writeResult = await writeJSONFile(NOTIFICATIONS_FILE, notifications);
    if (!writeResult) {
      throw new Error('ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°chec ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©criture notifications.json');
    }
    return true;
  } catch (error) {
    console.error('createNotification error:', error && error.message ? error.message : error);
    throw error; // Propager l'erreur pour que l'appelant puisse la gÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rer
  }
}

const app = express();
app.set('trust proxy', 1);
const server = http.createServer(app);
const io = socketIo(server, { cors: { origin: '*' } });

// F6-D: auth JWT spÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cifique chat ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe (sans bloquer les connexions historiques/payment_update)
function getSocketTeamAuthUser(socket) {
  try {
    const rawAuth = socket && socket.handshake && socket.handshake.auth ? socket.handshake.auth.token : null;
    const header = socket && socket.handshake && socket.handshake.headers ? socket.handshake.headers.authorization : null;
    const headerToken = (typeof header === 'string' && header.startsWith('Bearer ')) ? header.slice(7).trim() : null;
    const token = (typeof rawAuth === 'string' && rawAuth.trim()) ? rawAuth.trim() : headerToken;
    if (!token) return { ok: false, error: 'unauthorized' };
    let user;
    try { user = jwt.verify(token, JWT_SECRET); } catch (_) { return { ok: false, error: 'unauthorized' }; }
    if (!user || !user.id) return { ok: false, error: 'unauthorized' };
    // Suspension (mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªme logique qu'authenticateToken)
    const users = readJSONFile(USERS_FILE);
    const dbUser = Array.isArray(users) ? users.find((u) => Number(u.id) === Number(user.id)) : null;
    if (dbUser && dbUser.suspended === true) return { ok: false, error: 'forbidden' };
    return { ok: true, user: { id: Number(user.id), role: user.role || null } };
  } catch (_) { return { ok: false, error: 'unauthorized' }; }
}

function normalizeTeamSocketId(teamIdInput) {
  const raw = String(teamIdInput ?? '').trim();
  if (!/^[1-9]\d*$/.test(raw)) return null;
  return parseInt(raw, 10);
}

function teamSocketReply(socket, event, payload) {
  try { socket.emit(event, payload); } catch (_) {}
}

io.on('connection', (socket) => {
  console.log('Client connecte Socket.IO :', socket.id);
  // Connexion acceptÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour compat (payment_update / clients historiques). Auth exigÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e par opÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ration team chat.

  socket.on('join_team', (payload) => {
    const auth = getSocketTeamAuthUser(socket);
    if (!auth.ok) return teamSocketReply(socket, 'team_join_error', { ok: false, error: auth.error, message: 'Authentification requise' });
    const teamId = normalizeTeamSocketId(payload && payload.teamId);
    if (!teamId) return teamSocketReply(socket, 'team_join_error', { ok: false, error: 'invalid_team_id', message: 'Identifiant ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe invalide' });
    const team = findTeamById(teamId);
    if (!team) return teamSocketReply(socket, 'team_join_error', { ok: false, error: 'not_found', message: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe introuvable' });
    // Jamais de userId client: identitÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© = token vÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©. Membership rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©elle obligatoire.
    if (!isTeamMember(team, auth.user.id)) return teamSocketReply(socket, 'team_join_error', { ok: false, error: 'forbidden', message: 'AccÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    try { socket.join('team:' + teamId); } catch (_) {
      return teamSocketReply(socket, 'team_join_error', { ok: false, error: 'join_failed', message: 'Impossible de rejoindre le chat' });
    }
    return teamSocketReply(socket, 'team_joined', { ok: true, teamId });
  });

  socket.on('leave_team', (payload) => {
    const auth = getSocketTeamAuthUser(socket);
    if (!auth.ok) return teamSocketReply(socket, 'team_leave_error', { ok: false, error: auth.error, message: 'Authentification requise' });
    const teamId = normalizeTeamSocketId(payload && payload.teamId);
    if (!teamId) return teamSocketReply(socket, 'team_leave_error', { ok: false, error: 'invalid_team_id', message: 'Identifiant ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe invalide' });
    // Quitte uniquement la room demandÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e (pas leaveAll / autres rooms).
    try { socket.leave('team:' + teamId); } catch (_) {
      return teamSocketReply(socket, 'team_leave_error', { ok: false, error: 'leave_failed', message: 'Impossible de quitter le chat' });
    }
    return teamSocketReply(socket, 'team_left', { ok: true, teamId });
  });

  socket.on('disconnect', () => {
    console.log('Client deconnecte :', socket.id);
  });
});

const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  throw new Error("La variable d'environnement JWT_SECRET est obligatoire.");
}
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json({
  limit: '50mb',
  verify: (req, res, buf) => {
    if (req.path === '/api/payment/geniuspay/webhook') {
      req.rawBody = buf;
    }
  }
}));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

// Multer for uploads images
const multer = require('multer');
const UPLOADS_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOADS_DIR)) {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOADS_DIR),
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1e9);
    cb(null, 'product-' + uniqueSuffix + path.extname(file.originalname));
  },
});

// (Upload multer non utilisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© dans ce serveur actuellement)
// const upload = multer({
//   storage,
//   limits: { fileSize: 5 * 1024 * 1024 },
//   fileFilter: (req, file, cb) => {
//     if (file.mimetype.startsWith('image/')) {
//       cb(null, true);
//     } else {
//       cb(new Error('Seule les images sont autorisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es'));
//     }
//   },
// });


// Serve static uploads
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

app.get('/', (req, res) => {
  res.send('Djassa CI Backend OK ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¸ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬');
});

// File paths for JSON storage (Render Persistent Disk)
// Render Persistent Disk is mounted at /data (persistent across deployments).
// Fallback to local __dirname for development.
const DATA_DIR = process.env.DATA_DIR || '/data';

const JSON_STORAGE_DIR = (() => {
  try {
    if (fs.existsSync(DATA_DIR) && fs.statSync(DATA_DIR).isDirectory()) {
      return DATA_DIR;
    }
  } catch (e) {
    // ignore
  }
  return __dirname;
})();

const USERS_FILE = path.join(JSON_STORAGE_DIR, 'users.json');
const PRODUCTS_FILE = path.join(JSON_STORAGE_DIR, 'products.json');
const ORDERS_FILE = path.join(JSON_STORAGE_DIR, 'orders.json');
const ARTICLES_FILE = path.join(JSON_STORAGE_DIR, 'articles.json');
const SUBSCRIPTIONS_FILE = path.join(JSON_STORAGE_DIR, 'subscriptions.json');
const CERTIFICATION_INFO_FILE = path.join(JSON_STORAGE_DIR, 'certification_info.json');
const WEBHOOK_EVENTS_FILE = path.join(JSON_STORAGE_DIR, 'webhook_events.json');
const ADMIN_AUDIT_LOG_FILE = path.join(JSON_STORAGE_DIR, 'admin_audit_log.json');
const PROMOTIONS_FILE = path.join(JSON_STORAGE_DIR, 'promotions.json');
const TEAM_PURCHASES_FILE = path.join(JSON_STORAGE_DIR, 'team_purchases.json');
const TEAM_PAYMENTS_FILE = path.join(JSON_STORAGE_DIR, 'team_payments.json');
const TEAM_MESSAGES_FILE = path.join(JSON_STORAGE_DIR, 'team_messages.json');
const PROMOTION_SAVINGS_FILE = path.join(JSON_STORAGE_DIR, 'promotion_savings.json');
const PROMOTION_SAVINGS_PAYMENTS_FILE = path.join(JSON_STORAGE_DIR, 'promotion_savings_payments.json');
const PASSWORD_RESULTS_FILE = path.join(JSON_STORAGE_DIR, 'password_resets.json');
const NOTIFICATIONS_FILE = path.join(JSON_STORAGE_DIR, 'notifications.json');
const LIVRAISONS_FILE = path.join(JSON_STORAGE_DIR, 'livraisons.json');
const LIVREURS_FILE = path.join(JSON_STORAGE_DIR, 'livreurs.json');
const ensureJSONFilesDir = () => {
  try {
    if (JSON_STORAGE_DIR !== __dirname) {
      fs.mkdirSync(JSON_STORAGE_DIR, { recursive: true });
    }
  } catch (e) {
    console.error('Error ensuring JSON storage dir:', e);
  }
};


const readJSONFile = (filePath) => {
  try {
    const data = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(data);
  } catch (error) {
    console.error(`Error reading ${filePath}:`, error);
    return [];
  }
};

let writeQueue = Promise.resolve();
const writeJSONFile = (filePath, data) => {
  writeQueue = writeQueue.then(() => {
    try {
      fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
      return true;
    } catch (error) {
      console.error(`Error writing ${filePath}:`, error);
      return false;
    }
  });
  return writeQueue;
};

const initializeData = () => {
  ensureJSONFilesDir();
  if (!fs.existsSync(PRODUCTS_FILE)) {
    const defaultProducts = [
      {
        id: 1,
        name: 'TÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©phone portable',
        price: 50000,
        image:
          'https://images.unsplash.com/photo-1511707171634-5f897ff02aa9?ixlib=rb-4.0.3&auto=format&fit=crop&w=500&q=80',
        description:
          'Smartphone derniÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨re gÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ration avec camÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ra haute rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©solution',
        categorie: 'TÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©phones',
        vendeur: 'Admin',
        vendeurCompte: '',
        vendeurLocalisation: 'Abidjan',
        datePublication: new Date().toISOString(),
        isActive: true,
      },
      {
        id: 2,
        name: 'Ordinateur portable',
        price: 300000,
        image:
          'https://images.unsplash.com/photo-1496181133206-80ce9b88a853?ixlib=rb-4.0.3&auto=format&fit=crop&w=500&q=80',
        description:
          'Ordinateur portable performant pour le travail et les jeux',
        categorie: 'Ordinateurs',
        vendeur: 'Admin',
        vendeurCompte: '',
        vendeurLocalisation: 'Abidjan',
        datePublication: new Date().toISOString(),
        isActive: true,
      },
      {
        id: 3,
        name: 'Casque audio',
        price: 15000,
        image:
          'https://images.unsplash.com/photo-1484704849700-f032a568e944?ixlib=rb-4.0.3&auto=format&fit=crop&w=500&q=80',
        description: 'Casque sans fil avec rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©duction de bruit active',
        categorie: 'Audio',
        vendeur: 'Admin',
        vendeurCompte: '',
        vendeurLocalisation: 'Abidjan',
        datePublication: new Date().toISOString(),
        isActive: true,
      },
      {
        id: 4,
        name: 'Chargeur USB',
        price: 5000,
        image:
          'https://images.unsplash.com/photo-1586953208448-b95a79798f07?ixlib=rb-4.0.3&auto=format&fit=crop&w=500&q=80',
        description: 'Chargeur rapide compatible avec tous les appareils',
        categorie: 'Accessoires',
        vendeur: 'Admin',
        vendeurCompte: '',
        vendeurLocalisation: 'Abidjan',
        datePublication: new Date().toISOString(),
        isActive: true,
      },
      {
        id: 5,
        name: 'Tablette',
        price: 80000,
        image:
          'https://images.unsplash.com/photo-1544244015-0df4b3ffc6b0?ixlib=rb-4.0.3&auto=format&fit=crop&w=500&q=80',
        description: 'Tablette tactile lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©gÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨re et puissante',
        categorie: 'Tablettes',
        vendeur: 'Admin',
        vendeurCompte: '',
        vendeurLocalisation: 'Abidjan',
        datePublication: new Date().toISOString(),
        isActive: true,
      },
      {
        id: 6,
        name: 'Smartwatch',
        price: 25000,
        image:
          'https://images.unsplash.com/photo-1523275335684-37898b6baf30?ixlib=rb-4.0.3&auto=format&fit=crop&w=500&q=80',
        description: 'Montre connectÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e avec suivi de santÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©',
        categorie: 'Montres',
        vendeur: 'Admin',
        vendeurCompte: '',
        vendeurLocalisation: 'Abidjan',
        datePublication: new Date().toISOString(),
        isActive: true,
      },
      {
        id: 7,
        name: 'TÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©vision LED',
        price: 150000,
        image:
          'https://images.unsplash.com/photo-1593359677879-a4bb92f829d1?ixlib=rb-4.0.3&auto=format&fit=crop&w=500&q=80',
        description: 'TÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©vision LED 4K avec Smart TV',
        categorie: 'TV',
        vendeur: 'Admin',
        vendeurCompte: '',
        vendeurLocalisation: 'Abidjan',
        datePublication: new Date().toISOString(),
        isActive: true,
      },
      {
        id: 8,
        name: 'Mixeur ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©lectrique',
        price: 20000,
        image:
          'https://images.unsplash.com/photo-1571019613454-1cb2f99b2d8b?ixlib=rb-4.0.3&auto=format&fit=crop&w=500&q=80',
        description: 'Mixeur puissant avec plusieurs vitesses',
        categorie: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°lectromÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nager',
        vendeur: 'Admin',
        vendeurCompte: '',
        vendeurLocalisation: 'Abidjan',
        datePublication: new Date().toISOString(),
        isActive: true,
      },
    ];
    writeJSONFile(PRODUCTS_FILE, defaultProducts);
  }

  if (!fs.existsSync(USERS_FILE)) {
    writeJSONFile(USERS_FILE, []);
  }
  if (!fs.existsSync(ORDERS_FILE)) {
    writeJSONFile(ORDERS_FILE, []);
  }
  if (!fs.existsSync(SUBSCRIPTIONS_FILE)) {
    writeJSONFile(SUBSCRIPTIONS_FILE, []);
  }
  if (!fs.existsSync(CERTIFICATION_INFO_FILE)) {
    writeJSONFile(CERTIFICATION_INFO_FILE, []);
  }
  if (!fs.existsSync(PROMOTIONS_FILE)) {
    writeJSONFile(PROMOTIONS_FILE, []);
  }
  if (!fs.existsSync(PASSWORD_RESULTS_FILE)) {
    writeJSONFile(PASSWORD_RESULTS_FILE, []);
  }
  if (!fs.existsSync(TEAM_PURCHASES_FILE)) {
    writeJSONFile(TEAM_PURCHASES_FILE, []);
  }
  if (!fs.existsSync(TEAM_PAYMENTS_FILE)) {
    writeJSONFile(TEAM_PAYMENTS_FILE, []);
  }
  if (!fs.existsSync(TEAM_MESSAGES_FILE)) {
    writeJSONFile(TEAM_MESSAGES_FILE, []);
  }
  if (!fs.existsSync(PROMOTION_SAVINGS_FILE)) {
    writeJSONFile(PROMOTION_SAVINGS_FILE, []);
  }
  if (!fs.existsSync(PROMOTION_SAVINGS_PAYMENTS_FILE)) {
    writeJSONFile(PROMOTION_SAVINGS_PAYMENTS_FILE, []);
  }
  // DÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©dup webhooks GeniusPay (persistant) : init idempotente, ne jamais ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©craser un fichier existant.
  if (!fs.existsSync(WEBHOOK_EVENTS_FILE)) {
    try { fs.writeFileSync(WEBHOOK_EVENTS_FILE, JSON.stringify([], null, 2), 'utf8'); } catch (e) { console.error('Init WEBHOOK_EVENTS_FILE error:', e && e.message ? e.message : e); }
  }
  // Notifications persistantes : init idempotente
  if (!fs.existsSync(NOTIFICATIONS_FILE)) {
    try { fs.writeFileSync(NOTIFICATIONS_FILE, JSON.stringify([], null, 2), 'utf8'); } catch (e) { console.error('Init NOTIFICATIONS_FILE error:', e && e.message ? e.message : e); }
  }
  if (!fs.existsSync(LIVREURS_FILE)) {
    try { fs.writeFileSync(LIVREURS_FILE, JSON.stringify([], null, 2), 'utf8'); } catch (e) { console.error('Init LIVREURS_FILE error:', e && e.message ? e.message : e); }
  }
  if (!fs.existsSync(LIVRAISONS_FILE)) {
    try { fs.writeFileSync(LIVRAISONS_FILE, JSON.stringify([], null, 2), 'utf8'); } catch (e) { console.error('Init LIVRAISONS_FILE error:', e && e.message ? e.message : e); }
  }
};

initializeData();

// AUTH middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid or expired token' });
    }
    // VÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifier l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tat actuel du compte (suspension)
    const users = readJSONFile(USERS_FILE);
    const dbUser = users.find((u) => u.id === user.id);
    if (dbUser && dbUser.suspended === true) {
      return res.status(403).json({ error: 'Compte suspendu' });
    }
    req.user = user;
    next();
  });
};

// Middleware centralisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© de contrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â´le d'accÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s administrateur.
// RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©utilise req.user dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©fini par authenticateToken. Ne modifie pas le JWT.
const requireAdmin = (req, res, next) => {
  if (!req.user || req.user.role !== 'admin') {
    logAdminEvent(req.user && req.user.id, 'admin.access_denied', 'route', req.path, 'denied', req.requestId);
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
};

// Journal administratif
function readAuditLog() {
  try {
    const data = fs.readFileSync(ADMIN_AUDIT_LOG_FILE, 'utf8');
    const parsed = JSON.parse(data);
    if (parsed && Array.isArray(parsed.events)) {
      auditLogCorrupted = false;
      return parsed;
    }
    auditLogCorrupted = true;
    console.error('Audit log corrupted: invalid structure');
  } catch (e) {
    if (e && e.code === 'ENOENT') {
      auditLogCorrupted = false;
      return { version: 1, events: [] };
    }
    auditLogCorrupted = true;
    console.error('Audit log read error:', e && e.message ? e.message : e);
  }
  return { version: 1, events: [] };
}

function pruneAuditLog(events) {
  const cutoff = Date.now() - 365 * 24 * 60 * 60 * 1000;
  return events.filter((e) => {
    const ts = new Date(e.timestamp).getTime();
    return !Number.isNaN(ts) && ts >= cutoff;
  });
}

function writeAuditLog(events) {
  if (auditLogCorrupted) {
    console.error('Audit log write blocked: file corrupted');
    return;
  }
  const pruned = pruneAuditLog(events);
  const tmp = ADMIN_AUDIT_LOG_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify({ version: 1, events: pruned }, null, 2), 'utf8');
  fs.renameSync(tmp, ADMIN_AUDIT_LOG_FILE);
}

function logAdminEvent(actorId, action, targetType, targetId, result, requestId) {
  if (auditLogCorrupted) {
    console.error('Audit log event skipped: file corrupted');
    return;
  }
  try {
    // sÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rialisation simple en mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©moire
    const run = () => {
      const log = readAuditLog();
      const event = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`,
        timestamp: new Date().toISOString(),
        actorId: actorId || null,
        action,
        targetType: targetType || null,
        targetId: targetId || null,
        result,
        requestId: requestId || null,
      };
      log.events.push(event);
      writeAuditLog(log.events);
    };
    if (auditLogLock.busy) {
      // attendre briÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨vement
      setTimeout(run, 10);
    } else {
      auditLogLock.busy = true;
      try { run(); } finally { auditLogLock.busy = false; }
    }
  } catch (e) {
    console.error('Audit log write error:', e && e.message ? e.message : e);
  }
}

// requestId middleware (lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ger)
app.use((req, res, next) => {
  req.requestId = req.headers['x-request-id'] || null;
  next();
});
const mawaRateLimits = new Map();
const loginAttempts = new Map();
const processingKeys = new Set();
const auditLogLock = { busy: false };
let auditLogCorrupted = false;
// Demandes de notification MAWA en attente (en mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©moire; perdues au redÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©marrage).
const mawaNotificationRequests = new Map();
const MAWA_NOTIF_TTL_MS = 10 * 60 * 1000;
const MAWA_NOTIF_MAX_ATTEMPTS = 3;

function cleanupMawaNotificationRequests() {
  const now = Date.now();
  for (const [id, req] of mawaNotificationRequests.entries()) {
    if (!req || now - req.createdAt > MAWA_NOTIF_TTL_MS || (req.attempts || 0) >= MAWA_NOTIF_MAX_ATTEMPTS) {
      mawaNotificationRequests.delete(id);
    }
  }
}

// Envoie la notification FCM ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â« MAWA a une rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ponse ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â» si une demande en attente correspond.
async function notifyPendingMawaReply(userId, requestId) {
  cleanupMawaNotificationRequests();
  if (!requestId) return;
  const pending = mawaNotificationRequests.get(requestId);
  if (!pending || String(pending.userId) !== userId || pending.processed) return;
  if (Date.now() - pending.createdAt > MAWA_NOTIF_TTL_MS) return;

  const users = readJSONFile(USERS_FILE);
  const user = users.find((u) => String(u.id) === userId);
  const token = user && user.fcmToken;
  if (!token || typeof token !== 'string' || token.trim() === '') {
    mawaNotificationRequests.delete(requestId);
    return;
  }

  pending.attempts = (pending.attempts || 0) + 1;
  try {
    const ok = await sendFcmToToken(token.trim(), {
      title: 'MAWA a une rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ponse pour vous',
      body: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¸ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¤ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã¢â‚¬Å“ MAWA a une rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ponse pour vous.',
      type: 'mawa_reply',
      data: { requestId },
    });
    if (ok) {
      pending.processed = true;
      mawaNotificationRequests.delete(requestId);
    } else if (pending.attempts >= MAWA_NOTIF_MAX_ATTEMPTS) {
      mawaNotificationRequests.delete(requestId);
    }
  } catch (e) {
    if (pending.attempts >= MAWA_NOTIF_MAX_ATTEMPTS) mawaNotificationRequests.delete(requestId);
  }
}
// Masque la clÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© API Gemini dans les journaux (node-fetch inclut l'URL complÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨te
// dans ses messages d'erreur, et certains corps d'erreur Gemini recopient la clÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©).
function sanitizeMawaLog(text) {
  if (!text) return '';
  return String(text).replace(/([?&]key=)[^&\s"']+/gi, '$1***');
}

// ===== MAWA assistant endpoint =====
app.post('/api/mawa/chat', authenticateToken, async (req, res) => {
  // DÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©clarÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©s au niveau du handler : le bloc catch doit pouvoir les utiliser.
  const message = (req.body && typeof req.body.message === 'string') ? req.body.message.trim() : '';
  const requestId = (req.body && typeof req.body.requestId === 'string') ? req.body.requestId.trim() : '';

  // Repli quand Gemini est indisponible (clÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© absente, erreur HTTP, panne rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©seau,
  // dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©lai dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©passÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©) : correspondance FAQ ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©largie si elle est pertinente, sinon
  // message d'indisponibilitÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© clair. Format conservÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© : { reply: "..." }.
  const sendUnavailableOrFaq = () => {
    if (res.headersSent) return;
    const softHit = findFaqAnswer(message, { loose: true });
    return res.json({ reply: softHit ? softHit.reply : MAWA_FAQ_UNAVAILABLE_MESSAGE });
  };

  try {
    if (!message) return res.status(400).json({ error: 'Message requis' });
    if (message.length > 2000) return res.status(400).json({ error: 'Message trop long (max 2000 caracteres)' });

    const userId = String(req.user.id);
    const now = Date.now();
    const windowMs = 60 * 1000;
    const maxReq = 10;
    const entry = mawaRateLimits.get(userId) || { count: 0, reset: now + windowMs };
    if (now > entry.reset) { entry.count = 0; entry.reset = now + windowMs; }
    entry.count += 1;
    mawaRateLimits.set(userId, entry);
    if (entry.count > maxReq) return res.status(429).json({ error: 'Trop de requetes, reessayez plus tard' });

    // FAQ MAWA : les questions frÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quentes reÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§oivent une rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ponse prÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©finie
    // sans appeler Gemini. Le format de rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ponse reste { reply: "..." }.
    const faqHit = findFaqAnswer(message);
    if (faqHit) {
      await notifyPendingMawaReply(userId, requestId);
      if (res.headersSent) return;
      return res.json({ reply: faqHit.reply });
    }

    // NOTE : sendUnavailableOrFaq est dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©sormais dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©fini au niveau du handler
    // (ligne ci-dessus) afin d'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªtre accessible aussi bien depuis le bloc try
    // que depuis le bloc catch. Son comportement est inchangÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.

    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) return sendUnavailableOrFaq();

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 30000);

    const systemPrompt = "Tu es MAWA, l'assistant officiel de DJASSACI. Reponds en francais simple. Tu ne reponds qu'aux questions concernant DJASSACI : produits, categories, vendeurs, boutiques, certification, commandes, paiements GeniusPay, comptes, connexion et utilisation de l'application. Pour toute question hors sujet, reponds poliment que MAWA est specialisee dans DJASSACI. Ne jamais inventer de donnees, de prix, de statuts de commande ou d'informations privees. Oriente vers le support humain si necessaire.";

    let response;
    try {
      response = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent?key=${encodeURIComponent(apiKey)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [{ role: 'user', parts: [{ text: message }] }],
          systemInstruction: { parts: [{ text: systemPrompt }] },
          generationConfig: { maxOutputTokens: 500, temperature: 0.7 },
        }),
        signal: controller.signal,
      });
    } finally {
      // Le dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©lai est annulÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªme si fetch ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©choue (panne rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©seau ou abandon).
      clearTimeout(timeout);
    }

    if (!response.ok) {
      const errText = await response.text();
      console.error('Gemini error:', response.status, sanitizeMawaLog(errText));
      return sendUnavailableOrFaq();
    }

    const data = await response.json();
    const reply = data?.candidates?.[0]?.content?.parts?.[0]?.text || "Desole, je n'ai pas pu repondre.";

    // Notification MAWA si une demande en attente correspond
    await notifyPendingMawaReply(userId, requestId);
    if (res.headersSent) return;
    return res.json({ reply });
  } catch (error) {
    // Panne rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©seau, dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©lai dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©passÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© (AbortError) ou erreur inattendue :
    // on renvoie le repli FAQ / indisponibilitÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©, sans renvoyer une 2e rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ponse.
    const isTimeout = Boolean(error && (error.name === 'AbortError' || error.type === 'aborted'));
    console.error(
      'MAWA error:',
      isTimeout
        ? 'delai depasse (30s)'
        : sanitizeMawaLog(error && error.message ? error.message : error)
    );
    return sendUnavailableOrFaq();
  }
});

// ===== MAWA notification request =====
app.post('/api/mawa/notification-request', authenticateToken, (req, res) => {
  try {
    cleanupMawaNotificationRequests();
    const userId = String(req.user.id);
    const requestId = (req.body && typeof req.body.requestId === 'string' && req.body.requestId.trim() !== '')
      ? req.body.requestId.trim()
      : crypto.randomUUID();

    const users = readJSONFile(USERS_FILE);
    const user = users.find((u) => String(u.id) === userId);
    const token = user && user.fcmToken;
    if (!token || typeof token !== 'string' || token.trim() === '') {
      return res.status(400).json({ error: 'FCM token manquant' });
    }

    if (!mawaNotificationRequests.has(requestId)) {
      mawaNotificationRequests.set(requestId, { userId, createdAt: Date.now(), attempts: 0, processed: false });
    }
    return res.json({ requestId });
  } catch (error) {
    console.error('MAWA notification request error:', error && error.message ? error.message : error);
    return res.status(500).json({ error: 'Erreur serveur' });
  }
});

// AUTH ROUTES
app.post('/api/auth/register', async (req, res) => {
  try {
    const { nom, prenom, numero, address, password } = req.body;

    if (!nom || !prenom || !numero || !address || !password) {
      return res.status(400).json({ error: 'All fields are required' });
    }
    if (password.length < 6) {
      return res
        .status(400)
        .json({ error: 'Password must be at least 6 characters' });
    }

    const users = readJSONFile(USERS_FILE);
    const existingUser = users.find((u) => u.numero === numero);
    if (existingUser) {
      return res.status(400).json({
        error: 'Ce numÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ro de tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©phone est dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  associÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  un compte DJASSACI. Connectez-vous ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  votre compte ou utilisez un autre numÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ro.',
      });
    }

    const hashedPassword = await hashPassword(password);

    const newUser = {
      id: Date.now(),
      nom,
      prenom,
      numero,
      address,
      password: hashedPassword,
      role: 'user',
      dateInscription: new Date().toISOString(),
    };

    users.push(newUser);
    writeJSONFile(USERS_FILE, users);

    const token = jwt.sign(
      { id: newUser.id, numero: newUser.numero, role: newUser.role },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    const { password: _, ...userWithoutPassword } = newUser;

    res.status(201).json({
      message: 'Registration successful',
      token,
      user: userWithoutPassword,
    });
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Server error during registration' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { numero, password } = req.body;

    // Limitation des tentatives de connexion (en mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©moire, par IP)
    const clientIp = req.ip || req.connection?.remoteAddress || 'unknown';
    const now = Date.now();
    const windowMs = 15 * 60 * 1000;
    const maxAttempts = 5;
    const entry = loginAttempts.get(clientIp) || { count: 0, reset: now + windowMs };
    if (now > entry.reset) {
      entry.count = 0;
      entry.reset = now + windowMs;
    }
    if (entry.count >= maxAttempts) {
      const retryAfter = Math.ceil((entry.reset - now) / 1000);
      return res.status(429).json({ error: 'Trop de tentatives, rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©essayez plus tard', retryAfter });
    }

    if (!numero || !password) {
      return res.status(400).json({
        error: 'Phone number and password are required',
      });
    }

    const users = readJSONFile(USERS_FILE);
    const user = users.find(
      (u) => u.numero === numero || u.numero.toLowerCase() === numero.toLowerCase()
    );

    if (!user) {
      const e = loginAttempts.get(clientIp) || { count: 0, reset: Date.now() + 15 * 60 * 1000 };
      e.count += 1;
      loginAttempts.set(clientIp, e);
      return res.status(401).json({ error: 'Utilisateur non trouvÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    }

    const passwordValid = await verifyPassword(password, user.password);

    if (!passwordValid) {
      const e = loginAttempts.get(clientIp) || { count: 0, reset: Date.now() + 15 * 60 * 1000 };
      e.count += 1;
      loginAttempts.set(clientIp, e);
      return res.status(401).json({ message: 'Mot de passe incorrect' });
    }

    // RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©initialise le compteur aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s authentification rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ussie
    loginAttempts.delete(clientIp);

    // Migration vers bcrypt si le hash stockÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© n'est pas dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  bcrypt
    if (
      user.password &&
      !user.password.startsWith('$2a$') &&
      !user.password.startsWith('$2b$') &&
      !user.password.startsWith('$2y$')
    ) {
      const userIndex = users.findIndex((u) => u.id === user.id);
      user.password = await hashAndMigrate(password, users, userIndex);
    }

    const token = jwt.sign(
      { id: user.id, numero: user.numero, role: user.role },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    const { password: _, ...userWithoutPassword } = user;

    res.json({
      message: 'Login successful',
      token,
      user: {
        ...userWithoutPassword,
        mustChangePassword: user.mustChangePassword === true,
      },
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Server error during login' });
  }
});

app.get('/api/auth/me', authenticateToken, (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const user = users.find((u) => u.id === req.user.id);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    const { password: _, ...userWithoutPassword } = user;
    res.json(userWithoutPassword);
  } catch (error) {
    console.error('Get user error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/refresh', authenticateToken, (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const user = users.find((u) => u.id === req.user.id);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    const token = jwt.sign(
      { id: user.id, numero: user.numero, role: user.role },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({ message: 'Token refreshed successfully', token });
  } catch (error) {
    console.error('Token refresh error:', error);
    res.status(500).json({ error: 'Server error during token refresh' });
  }
});

// ===== CHANGEMENT DE MOT DE PASSE (profil) =====
app.post('/api/auth/change-password', authenticateToken, async (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const userIndex = users.findIndex((u) => u.id === req.user.id);
    if (userIndex === -1) {
      return res.status(404).json({ error: 'Utilisateur non trouvÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    }

    const user = users[userIndex];
    const { oldPassword, newPassword, confirmPassword } = req.body;

    if (!oldPassword || !newPassword || !confirmPassword) {
      return res.status(400).json({ error: 'Tous les champs sont requis' });
    }

    if (newPassword !== confirmPassword) {
      return res.status(400).json({ error: 'Les deux nouveaux mots de passe ne correspondent pas. VÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifiez votre saisie et rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©essayez.' });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'Le nouveau mot de passe doit contenir au moins 6 caractÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨res' });
    }

    const oldPasswordValid = await verifyPassword(oldPassword, user.password);

    if (!oldPasswordValid) {
      return res.status(401).json({ error: 'Votre ancien mot de passe est incorrect. VÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifiez votre saisie et rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©essayez.' });
    }

    const hashedNewPassword = await hashPassword(newPassword);

    users[userIndex] = {
      ...users[userIndex],
      password: hashedNewPassword,
      mustChangePassword: false,
    };

    writeJSONFile(USERS_FILE, users);

    const { password: _, ...userWithoutPassword } = users[userIndex];
    res.json({
      message: 'Votre mot de passe a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© modifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© avec succÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s.',
      user: userWithoutPassword,
    });
  } catch (error) {
    console.error('Change password error:', error);
    res.status(500).json({ error: 'Server error during password change' });
  }
});

// ===== MOT DE PASSE OUBLIÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â° =====
// Demande de rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©initialisation (statut pending, aucun mot de passe stockÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©).
app.post('/api/auth/forgot-password/request', (req, res) => {
  try {
    const { numero } = req.body;

    if (!numero || String(numero).trim() === '') {
      return res.status(400).json({ error: 'Le numÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ro de tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©phone est requis' });
    }

    const users = readJSONFile(USERS_FILE);
    const user = users.find(
      (u) => u.numero === numero || u.numero.toLowerCase() === numero.toLowerCase()
    );

    if (!user) {
      return res.status(400).json({
        error: 'Aucun compte DJASSACI n\'est associÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  ce numÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ro de tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©phone. VÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifiez votre numÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ro et rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©essayez.',
      });
    }

    const resets = readJSONFile(PASSWORD_RESULTS_FILE);
    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString(); // 1 heure

    resets.push({
      id: Date.now(),
      numero: user.numero,
      userId: user.id,
      token,
      status: 'pending',
      createdAt: new Date().toISOString(),
      expiresAt,
    });

    writeJSONFile(PASSWORD_RESULTS_FILE, resets);

    res.json({
      message: 'Demande de rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©initialisation crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e. Une vÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rification est requise via WhatsApp.',
    });
  } catch (error) {
    console.error('Forgot password request error:', error);
    res.status(500).json({ error: 'Server error during password reset request' });
  }
});

// Validation manuelle par l'administrateur aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s vÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rification WhatsApp.
app.post('/api/auth/forgot-password/approve', authenticateToken, async (req, res) => {
  try {
    if (req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Admin access required' });
    }

    const { numero, tempPassword } = req.body;

    if (!numero || !tempPassword || tempPassword.length < 6) {
      return res.status(400).json({
        error: 'NumÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ro et mot de passe temporaire (6 caractÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨res minimum) requis',
      });
    }

    const users = readJSONFile(USERS_FILE);
    const userIndex = users.findIndex(
      (u) => u.numero === numero || u.numero.toLowerCase() === numero.toLowerCase()
    );
    if (userIndex === -1) {
      return res.status(404).json({ error: 'Utilisateur non trouvÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    }

    const resets = readJSONFile(PASSWORD_RESULTS_FILE);
    const resetIndex = resets.findIndex(
      (r) =>
        String(r.userId) === String(users[userIndex].id) &&
        r.status === 'pending' &&
        new Date(r.expiresAt).getTime() > Date.now()
    );
    if (resetIndex === -1) {
      return res.status(400).json({ error: 'Aucune demande de rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©initialisation en attente' });
    }

    const hashedTempPassword = await hashPassword(tempPassword);

    users[userIndex] = {
      ...users[userIndex],
      password: hashedTempPassword,
      mustChangePassword: true,
    };

    resets[resetIndex] = {
      ...resets[resetIndex],
      status: 'approved',
      approvedAt: new Date().toISOString(),
      approvedBy: req.user.id,
    };

    writeJSONFile(USERS_FILE, users);
    writeJSONFile(PASSWORD_RESULTS_FILE, resets);

    res.json({
      message: 'Demande validÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e. Mot de passe temporaire dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©fini.',
    });
  } catch (error) {
    console.error('Forgot password approve error:', error);
    res.status(500).json({ error: 'Server error during password reset approval' });
  }
});

// RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©initialisation du mot de passe aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s connexion avec le mot de passe temporaire.
app.post('/api/auth/forgot-password/reset', authenticateToken, async (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const userIndex = users.findIndex((u) => u.id === req.user.id);
    if (userIndex === -1) {
      return res.status(404).json({ error: 'Utilisateur non trouvÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    }

    const user = users[userIndex];

    if (user.mustChangePassword !== true) {
      return res.status(400).json({ error: 'Aucune rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©initialisation de mot de passe requise' });
    }

    const { tempPassword, newPassword, confirmPassword } = req.body;

    if (!tempPassword || !newPassword || !confirmPassword) {
      return res.status(400).json({ error: 'Tous les champs sont requis' });
    }

    if (newPassword !== confirmPassword) {
      return res.status(400).json({ error: 'Les mots de passe ne correspondent pas' });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'Le mot de passe doit contenir au moins 6 caractÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨res' });
    }

    const tempPasswordValid = await verifyPassword(tempPassword, user.password);

    if (!tempPasswordValid) {
      return res.status(401).json({ error: 'Mot de passe temporaire incorrect' });
    }

    const hashedNewPassword = await hashPassword(newPassword);

    users[userIndex] = {
      ...users[userIndex],
      password: hashedNewPassword,
      mustChangePassword: false,
    };

    writeJSONFile(USERS_FILE, users);

    res.json({ message: 'Mot de passe mis ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  jour avec succÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s' });
  } catch (error) {
    console.error('Forgot password reset error:', error);
    res.status(500).json({ error: 'Server error during password reset' });
  }
});

// ===== FIN MOT DE PASSE OUBLIÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â° =====

// PRODUCTS
app.get('/api/products', (req, res) => {
  try {
    const products = readJSONFile(PRODUCTS_FILE);
    const activeProducts = products.filter((p) => p.isActive !== false);

    const users = readJSONFile(USERS_FILE);
    const enhanced = activeProducts.map((p) => {
      const vendeurId = p.vendeur;
      const vendeurUser = users.find((u) => u.id == vendeurId);

      // Forcer la valeur persistÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e `sellerVerified` ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªtre cohÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rente avec `sellerVerifiedUntil`
      // (sinon le frontend peut voir temporairement false aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s verify-seller).
      if (vendeurUser) {
        refreshSellerVerifiedStatus(vendeurUser);
      }

      return {
        ...p,
        // cÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â´tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© Flutter on attend `product.vendeur` comme un objet
        vendeur: {
          ...(typeof p.vendeur === 'object' && p.vendeur != null ? p.vendeur : {}),
          id: vendeurUser?.id,
          nom: vendeurUser?.nom,
          prenom: vendeurUser?.prenom,
          numero: vendeurUser?.numero,
          address: vendeurUser?.address,
          sellerVerified: vendeurUser?.sellerVerified === true,
          sellerVerifiedAt: vendeurUser?.sellerVerifiedAt ?? null,
          // Alias pour compatibilitÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© (certains ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©crans lisent seller_verified)
          seller_verified: vendeurUser?.sellerVerified === true,
        },
      };
    });

    res.json(enhanced);
  } catch (error) {
    console.error('Get products error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/products/:id', (req, res) => {
  try {
    const products = readJSONFile(PRODUCTS_FILE);
    const product = products.find((p) => p.id === parseInt(req.params.id));
    if (!product) {
      return res.status(404).json({ error: 'Product not found' });
    }
    res.json(product);
  } catch (error) {
    console.error('Get product error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/products/category/:category', (req, res) => {
  try {
    const products = readJSONFile(PRODUCTS_FILE);
    const categoryProducts = products.filter(
      (p) =>
        p.categorie.toLowerCase() === req.params.category.toLowerCase() &&
        p.isActive !== false
    );
    res.json(categoryProducts);
  } catch (error) {
    console.error('Get products by category error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/products/search/:query', (req, res) => {
  try {
    const products = readJSONFile(PRODUCTS_FILE);
    const query = req.params.query.toLowerCase();
    const searchResults = products.filter(
      (p) =>
        p.isActive !== false &&
        (p.name.toLowerCase().includes(query) ||
          p.description.toLowerCase().includes(query) ||
          p.categorie.toLowerCase().includes(query))
    );
    res.json(searchResults);
  } catch (error) {
    console.error('Search products error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// PROMOTIONS ENDPOINTS
app.get('/api/promotions', (req, res) => {
  try {
    const promotions = readJSONFile(PROMOTIONS_FILE);
    const activePromotions = promotions.filter((p) => p.isActive !== false);
    res.json(activePromotions);
  } catch (error) {
    console.error('Get promotions error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/promotions/:id', (req, res) => {
  try {
    const promotions = readJSONFile(PROMOTIONS_FILE);
    const promotion = promotions.find((p) => p.id === parseInt(req.params.id));
    if (!promotion) {
      return res.status(404).json({ error: 'Promotion not found' });
    }
    res.json(promotion);
  } catch (error) {
    console.error('Get promotion error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/promotions', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const {
      name,
      price,
      description,
      categorie,
      discountPercent,
      image,
      images,
    } = req.body;

    const imageUrl = image || 'https://via.placeholder.com/400x400?text=Promotion';
    const imagesList = Array.isArray(images) ? images : [];

    if (!name || !price || !description || !categorie || discountPercent === undefined) {
      return res.status(400).json({
        error: 'Name, price, description, category, and discountPercent are required',
      });
    }

    const discount = parseInt(discountPercent);
    if (isNaN(discount) || discount < 1 || discount > 100) {
      return res.status(400).json({ error: 'discountPercent must be between 1 and 100' });
    }

    const promotions = readJSONFile(PROMOTIONS_FILE);

    const newPromotion = {
      id: Date.now(),
      name,
      price: parseFloat(price),
      description,
      categorie,
      discountPercent: discount,
      discountedPrice: parseFloat(price) * (1 - discount / 100),
      image: imageUrl,
      images: imagesList,
      datePublication: new Date().toISOString(),
      isActive: true,
    };

    promotions.push(newPromotion);
    writeJSONFile(PROMOTIONS_FILE, promotions);

    // Notification promotionnelle au topic global (aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s enregistrement effectif).
    sendFcmToTopic('djassaci_all', {
      title: 'Nouvelle promotion',
      body: name,
      type: 'promotion',
      data: {
        promotionId: String(newPromotion.id),
        promotionName: name,
      },
    }).catch(() => {}); // non bloquant

    // Notifications persistantes par utilisateur enregistrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© (non bloquant pour la crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ation)
    try {
      const usersForPromo = readJSONFile(USERS_FILE);
      if (Array.isArray(usersForPromo)) {
        for (const promoUser of usersForPromo) {
          if (!promoUser || promoUser.id == null) continue;
          try {
            await createNotification(
              promoUser.id,
              'promotion',
              'Nouvelle promotion',
              `Nouvelle promotion disponible : ${name}`,
              { promotionId: newPromotion.id, promotionName: name },
              `promotion:${newPromotion.id}:${promoUser.id}`
            );
          } catch (notifError) {
            console.error('Persistent notification error (promotion):', notifError && notifError.message ? notifError.message : 'error');
          }
        }
      }
    } catch (notifError) {
      console.error('Persistent notification error (promotion batch):', notifError && notifError.message ? notifError.message : 'error');
    }

    res.status(201).json({ message: 'Promotion created successfully', promotion: newPromotion });
  } catch (error) {
    console.error('Create promotion error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/promotions/:id', authenticateToken, requireAdmin, (req, res) => {
  try {
    const promotions = readJSONFile(PROMOTIONS_FILE);
    const promotionIndex = promotions.findIndex((p) => p.id === parseInt(req.params.id));
    if (promotionIndex === -1) {
      return res.status(404).json({ error: 'Promotion not found' });
    }

    const promotion = promotions[promotionIndex];

    const {
      name,
      price,
      image,
      images,
      description,
      categorie,
      discountPercent,
      isActive,
    } = req.body;

    const imagesList = Array.isArray(images)
      ? images
      : (promotion.images || []);

    const updateData = {
      ...promotion,
      name: name || promotion.name,
      price: price ? parseFloat(price) : promotion.price,
      image: image || promotion.image,
      images: imagesList,
      description: description || promotion.description,
      categorie: categorie || promotion.categorie,
      isActive: isActive !== undefined ? isActive : promotion.isActive,
    };

    if (discountPercent !== undefined) {
      const discount = parseInt(discountPercent);
      if (isNaN(discount) || discount < 1 || discount > 100) {
        return res.status(400).json({ error: 'discountPercent must be between 1 and 100' });
      }
      updateData.discountPercent = discount;
      updateData.discountedPrice = updateData.price * (1 - discount / 100);
    }

    promotions[promotionIndex] = updateData;
    writeJSONFile(PROMOTIONS_FILE, promotions);

    res.json({ message: 'Promotion updated successfully', promotion: updateData });
  } catch (error) {
    console.error('Update promotion error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/promotions/:id', authenticateToken, requireAdmin, (req, res) => {
  try {
    const promotions = readJSONFile(PROMOTIONS_FILE);
    const promotionIndex = promotions.findIndex((p) => p.id === parseInt(req.params.id));
    if (promotionIndex === -1) {
      return res.status(404).json({ error: 'Promotion not found' });
    }

    promotions.splice(promotionIndex, 1);
    writeJSONFile(PROMOTIONS_FILE, promotions);

    res.json({ message: 'Promotion deleted successfully' });
  } catch (error) {
    console.error('Delete promotion error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/products', authenticateToken, async (req, res) => {
  try {
    const {
      name,
      price,
      description,
      categorie,
      vendeurCompte,
      vendeurLocalisation,
      paymentMethod,
      paymentAccount,
      image,
      images,
      videoUrl,
    } = req.body;

    const imageUrl = image || 'https://via.placeholder.com/400x400?text=Product';
    const imagesList = Array.isArray(images) ? images : [];

    if (!name || !price || !description || !categorie) {
      return res.status(400).json({
        error: 'Name, price, description, and category are required',
      });
    }

    const users = readJSONFile(USERS_FILE);
    const user = users.find((u) => u.id === req.user.id);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    const products = readJSONFile(PRODUCTS_FILE);

    const newProduct = {
      id: Date.now(),
      name,
      price: parseFloat(price),
      image: imageUrl,
      images: imagesList,
      description,
      categorie,
      vendeur: req.user.id,
      vendeurNom: `${user.prenom} ${user.nom}`,
      vendeurCompte: vendeurCompte || '',
      vendeurLocalisation: vendeurLocalisation || user.address,
      datePublication: new Date().toISOString(),
      isActive: true,
      videoUrl: videoUrl || null,
    };

    products.push(newProduct);
    writeJSONFile(PRODUCTS_FILE, products);

    // Notifier les abonnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©s du vendeur (nouveau produit), excluant le vendeur lui-mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªme.
    const sellerId = String(req.user.id);
    const sellerShopName = user.boutiqueNom || `${user.prenom} ${user.nom}` || 'Boutique';
    try {
      const subscriptions = readJSONFile(SUBSCRIPTIONS_FILE);
      const followerEntries = subscriptions.filter(
        (s) => s && String(s.followingId) === sellerId
      );
      // DÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©dupliquer les followerId (un mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªme utilisateur ne suit qu'une fois, mais on sÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©curise).
      const uniqueFollowerIds = [...new Set(followerEntries.map((s) => String(s.followerId)))];
      const followerUsers = users.filter(
        (u) => u && uniqueFollowerIds.includes(String(u.id)) && String(u.id) !== sellerId
      );

      if (followerUsers.length > 0) {
        sendFcmToUsers(followerUsers, {
          title: `Nouvelle publication de ${sellerShopName}`,
          body: `${name} vient d'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªtre publiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.`,
          type: 'followed_seller_product',
          data: {
            productId: String(newProduct.id),
            sellerId: sellerId,
          },
        }).catch(() => {}); // non bloquant

        // Notifications persistantes par abonnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© (non bloquant)
        for (const followerUser of followerUsers) {
          if (!followerUser || followerUser.id == null) continue;
          try {
            await createNotification(
              followerUser.id,
              'followed_seller_product',
              `Nouvelle publication de ${sellerShopName}`,
              `${name} vient d'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªtre publiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.`,
              { productId: newProduct.id, sellerId },
              `followed_seller_product:${newProduct.id}:${followerUser.id}`
            );
          } catch (notifError) {
            console.error('Persistent notification error (followed_seller_product):', notifError && notifError.message ? notifError.message : 'error');
          }
        }
      }
    } catch (e) {
      console.error('Erreur notification abonnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©s nouveau produit:', e.message || e);
    }

    res.status(201).json({ message: 'Product created successfully', product: newProduct });
  } catch (error) {
    console.error('Create product error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/products/:id', authenticateToken, (req, res) => {
  try {
    const products = readJSONFile(PRODUCTS_FILE);
    const productIndex = products.findIndex((p) => p.id === parseInt(req.params.id));
    if (productIndex === -1) {
      return res.status(404).json({ error: 'Product not found' });
    }

    const product = products[productIndex];

    if (product.vendeur !== req.user.id && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'You can only update your own products' });
    }

    const {
      name,
      price,
      image,
      images,
      description,
      categorie,
      vendeurCompte,
      vendeurLocalisation,
      isActive,
    } = req.body;

    const imagesList = Array.isArray(images) ? images : (product.images || []);

    products[productIndex] = {
      ...product,
      name: name || product.name,
      price: price ? parseFloat(price) : product.price,
      image: image || product.image,
      images: imagesList,
      description: description || product.description,
      categorie: categorie || product.categorie,
      vendeurCompte: vendeurCompte !== undefined ? vendeurCompte : product.vendeurCompte,
      vendeurLocalisation:
        vendeurLocalisation !== undefined ? vendeurLocalisation : product.vendeurLocalisation,
      isActive: isActive !== undefined ? isActive : product.isActive,
    };

    writeJSONFile(PRODUCTS_FILE, products);

    res.json({ message: 'Product updated successfully', product: products[productIndex] });
  } catch (error) {
    console.error('Update product error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/products/:id', authenticateToken, (req, res) => {
  try {
    const products = readJSONFile(PRODUCTS_FILE);
    const productIndex = products.findIndex((p) => p.id === parseInt(req.params.id));
    if (productIndex === -1) {
      return res.status(404).json({ error: 'Product not found' });
    }

    const product = products[productIndex];

    if (product.vendeur !== req.user.id && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Not allowed' });
    }

    products[productIndex].isActive = false;
    writeJSONFile(PRODUCTS_FILE, products);
    if (req.user.role === 'admin') {
      logAdminEvent(req.user.id, 'admin.product_hidden', 'product', req.params.id, 'success', req.requestId);
    }
    res.json({ message: 'Produit supprimÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© (cachÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©)' });
  } catch (error) {
    console.error('Delete product error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/products/:id/restore', authenticateToken, requireAdmin, (req, res) => {
  try {
    const products = readJSONFile(PRODUCTS_FILE);
    const productIndex = products.findIndex((p) => p.id === parseInt(req.params.id));
    if (productIndex === -1) {
      return res.status(404).json({ error: 'Product not found' });
    }
    products[productIndex] = { ...products[productIndex], isActive: true };
    writeJSONFile(PRODUCTS_FILE, products);
    logAdminEvent(req.user.id, 'admin.product_restored', 'product', req.params.id, 'success', req.requestId);
    res.json({ message: 'Product restored', product: products[productIndex] });
  } catch (error) {
    console.error('Restore product error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});


app.get('/api/products/seller/my', authenticateToken, (req, res) => {
  try {
    const products = readJSONFile(PRODUCTS_FILE);
    const sellerProducts = products.filter((p) => p.vendeur === req.user.id);
    res.json(sellerProducts);
  } catch (error) {
    console.error('Get seller products error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/sellers', (req, res) => {
  try {
    const products = readJSONFile(PRODUCTS_FILE);
    const sellers = [...new Set(products.map((p) => p.vendeurNom))];
    res.json(sellers);
  } catch (error) {
    console.error('Get sellers error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/sellers/:name/products', (req, res) => {
  try {
    const products = readJSONFile(PRODUCTS_FILE);
    const sellerProducts = products.filter(
      (p) => p.vendeurNom === req.params.name && p.isActive !== false
    );
    res.json(sellerProducts);
  } catch (error) {
    console.error('Get seller products error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// ORDERS
app.put('/api/orders/:id/confirm-delivery', authenticateToken, async (req, res) => {
  try {
    const orders = readJSONFile(ORDERS_FILE);
    const orderIndex = orders.findIndex((o) => o.id === parseInt(req.params.id));
    if (orderIndex === -1) {
      return res.status(404).json({ error: 'Order not found' });
    }

    const order = orders[orderIndex];

    const ownsOrder = order.articles.some((article) => {
      const products = readJSONFile(PRODUCTS_FILE);
      const product = products.find((p) => p.id === article.product?.id);
      return product && product.vendeur === req.user.id;
    });

    if (!ownsOrder) {
      return res.status(403).json({ error: 'You can only confirm delivery for your orders' });
    }

    if (order.statut !== 'livree') {
      return res.status(400).json({ error: 'Order must be marked as delivered first' });
    }

    order.statut = 'livraison_confirmee';
    writeJSONFile(ORDERS_FILE, orders);

    const buyerId = order.utilisateurId;
    const users = readJSONFile(USERS_FILE);
    const buyer = users.find((u) => u.id == buyerId);

    if (buyer && buyer.fcmToken) {
      await admin.messaging().send({
        token: buyer.fcmToken,
        notification: {
          title: 'Livraison ConfirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e',
          body: `Votre commande #${order.id} est livrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e`,
        },
        data: {
          type: 'order_confirmed',
          orderId: String(order.id),
        },
      });

      console.log('Notification envoyÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã¢â‚¬Å“ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â');
    } else {
      console.log('No FCM token for buyer, skipping notification');
    }

    // Notification persistante pour l'acheteur - livraison confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e
    if (buyer) {
      try {
        await createNotification(buyerId, 'delivery_confirmed', 'Livraison confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e !', `Vous avez confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© la rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ception de votre commande #${order.id}. Merci d'avoir choisi DJASSACI !`, { orderId: order.id, nomLivraison: order.nomLivraison }, `delivery_confirmed:${order.id}`);
      } catch (notifError) {
        console.error('Persistent notification error (delivery_confirmed):', notifError && notifError.message ? notifError.message : 'error');
      }
    }

    res.json({
      message: 'Livraison confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e! Notification envoyÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  l\'acheteur.',
      order,
    });
  } catch (error) {
    console.error('Confirm delivery error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/orders', authenticateToken, async (req, res) => {
  try {
    const { items, paymentMethod, phoneNumber, accountName, nomLivraison, telLivraison, villeCommune, quartier } = req.body;

    if (!items || items.length === 0) {
      return res.status(400).json({ error: 'Cart is empty' });
    }

    if (!paymentMethod || !phoneNumber || !accountName) {
      return res.status(400).json({ error: 'Payment information is required' });
    }

    const products = readJSONFile(PRODUCTS_FILE);
    const promotions = readJSONFile(PROMOTIONS_FILE);
    const users = readJSONFile(USERS_FILE);

    // Find an admin user to use as seller for promotions (admin-created)
    const adminUser = users.find((u) => u.role === 'admin');

    const validatedItems = items.map((item) => {
      // First try to find in products
      let product = products.find((p) => p.id === item.id);
      let isPromotion = false;

      // If not found in products, try promotions
      if (!product) {
        product = promotions.find((p) => p.id === item.id);
        isPromotion = true;
      }

      if (!product || !product.isActive) {
        throw new Error(`Product ID ${item.id} not found or inactive`);
      }

      // For promotions, use discountedPrice; for products, use price
      const itemPrice = isPromotion ? product.discountedPrice : product.price;

      // For promotions, use admin as seller; for products, use product's vendeur
      const seller = isPromotion ? (adminUser?.id || product.vendeur) : product.vendeur;

      return {
        ...item,
        price: itemPrice,
        seller,
        name: product.name,
        image: product.image,
        categorie: product.categorie,
        vendeurNom: isPromotion ? 'Djassa CI' : product.vendeurNom,
        vendeurCompte: isPromotion ? '' : product.vendeurCompte,
      };
    });

    const primarySeller = validatedItems[0].seller;
    const subtotal = validatedItems.reduce((sum, item) => sum + item.price * item.quantite, 0);

    const commissionRate = 0.05;
    const commission = subtotal * commissionRate;
    const total = subtotal + commission;

    const orders = readJSONFile(ORDERS_FILE);

    const newOrder = {
      id: Date.now(),
      transaction_id: req.body.transaction_id || null,
      utilisateurId: req.user.id,
      seller: primarySeller,
      articles: validatedItems,
      total,
      date: new Date().toISOString(),
      statut: 'en_attente',
      statutVendeur: 'a_payer_vendeur',
      methodePaiement: paymentMethod,
      numeroPaiement: phoneNumber,
      nomCompte: accountName,
      nomLivraison: nomLivraison || null,
      telLivraison: telLivraison || null,
      villeCommune: villeCommune || null,
      quartier: quartier || null,
      buyerLat: parseFloat(req.body.buyerLat) || null,
      buyerLng: parseFloat(req.body.buyerLng) || null,
    };

    orders.push(newOrder);
    writeJSONFile(ORDERS_FILE, orders);

    // Notifications persistantes pour les vendeurs - nouvelle commande reÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§ue
    const sellerIds = new Set();
    validatedItems.forEach((item) => {
      if (item.seller) {
        sellerIds.add(parseInt(item.seller, 10));
      }
    });
    const usersForNotif = readJSONFile(USERS_FILE);
    for (const sellerId of sellerIds) {
      const seller = usersForNotif.find((u) => parseInt(u.id, 10) === sellerId);
      if (seller) {
        try {
          await createNotification(sellerId, 'order_created', 'Nouvelle commande reÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§ue', `Vous avez reÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§u une nouvelle commande #${newOrder.id}.`, { orderId: newOrder.id, total: newOrder.total }, `order_created:${newOrder.id}:${sellerId}`);
        } catch (notifError) {
          console.error('Persistent notification error (order_created seller):', notifError && notifError.message ? notifError.message : 'error');
        }
      }
    }

    // Notification persistante pour l'acheteur - commande crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e
    try {
      const buyerUser = usersForNotif.find((u) => parseInt(u.id, 10) === parseInt(req.user.id, 10));
      if (buyerUser) {
        await createNotification(buyerUser.id, 'order_created', 'Commande crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', `Votre commande #${newOrder.id} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© enregistrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.`, { orderId: newOrder.id, total: newOrder.total }, `order_created:${newOrder.id}:buyer:${buyerUser.id}`);
      }
    } catch (notifError) {
      console.error('Persistent notification error (order_created buyer):', notifError && notifError.message ? notifError.message : 'error');
    }

    res.status(201).json({
      message: 'Order placed successfully',
      order: newOrder,
      commission,
    });
  } catch (error) {
    console.error('Create order error:', error);
    res.status(500).json({ error: error.message || 'Server error' });
  }
});

app.get('/api/orders/my', authenticateToken, (req, res) => {
  try {
    const orders = readJSONFile(ORDERS_FILE);
    const currentUserId = parseInt(req.user.id);
    const userOrders = orders.filter((o) => parseInt(o.utilisateurId) === currentUserId);
    res.json(userOrders);
  } catch (error) {
    console.error('Get orders error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/orders/:id', authenticateToken, (req, res) => {
  try {
    const orders = readJSONFile(ORDERS_FILE);
    const order = orders.find((o) => o.id === parseInt(req.params.id));
    if (!order) {
      return res.status(404).json({ error: 'Order not found' });
    }

    if (order.utilisateurId !== req.user.id && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Access denied' });
    }

    res.json(order);
  } catch (error) {
    console.error('Get order error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/orders', authenticateToken, requireAdmin, (req, res) => {
  try {
    const orders = readJSONFile(ORDERS_FILE);
    res.json(orders);
  } catch (error) {
    console.error('Get all orders error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/orders/seller/:sellerId', authenticateToken, (req, res) => {
  const sellerId = parseInt(req.params.sellerId);
  const currentUserId = parseInt(req.user.id);

  if (currentUserId !== sellerId && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Vous ne pouvez voir que vos propres commandes' });
  }

  try {
    const orders = readJSONFile(ORDERS_FILE);
    const products = readJSONFile(PRODUCTS_FILE);

    const sellerOrders = orders
      .map((order) => {
        const sellerArticles = order.articles.filter((article) => {
          const articleSeller = parseInt(article.seller || article.vendeur || -1);
          if (articleSeller === sellerId) {
            return true;
          }

          const product = products.find((p) => p.id === (article.product?.id || article.id));
          if (product && parseInt(product.vendeur) === sellerId) {
            return true;
          }
          return false;
        });

        if (sellerArticles.length === 0) return null;

        const sellerSubtotal = sellerArticles.reduce(
          (sum, item) => sum + item.price * (item.quantite || 1),
          0
        );

        const commissionRate = 0.05;
        const sellerCommission = sellerSubtotal * commissionRate;
        const sellerTotal = sellerSubtotal + sellerCommission;

        return { ...order, articles: sellerArticles, sellerTotal };
      })
      .filter(Boolean);

    res.json(sellerOrders);
  } catch (error) {
    console.error('Get seller orders error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/orders/:id/status', authenticateToken, requireAdmin, (req, res) => {
  try {
    const orders = readJSONFile(ORDERS_FILE);
    const orderIndex = orders.findIndex((o) => o.id === parseInt(req.params.id));

    if (orderIndex === -1) {
      return res.status(404).json({ error: 'Order not found' });
    }

    const { statut } = req.body;
    orders[orderIndex].statut = statut;

    writeJSONFile(ORDERS_FILE, orders);
    res.json({ message: 'Order status updated', order: orders[orderIndex] });
  } catch (error) {
    console.error('Update order status error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/orders/:id/delivery-info', authenticateToken, (req, res) => {
  try {
    const orders = readJSONFile(ORDERS_FILE);
    const orderIndex = orders.findIndex((o) => o.id === parseInt(req.params.id));
    if (orderIndex === -1) {
      return res.status(404).json({ error: 'Order not found' });
    }

    const order = orders[orderIndex];

    if (order.utilisateurId !== req.user.id && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'AccÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    }

    const { nomLivraison, telLivraison, villeCommune, quartier, buyerLat, buyerLng } = req.body;

    if (nomLivraison !== undefined && nomLivraison !== '') order.nomLivraison = nomLivraison;
    if (telLivraison !== undefined && telLivraison !== '') order.telLivraison = telLivraison;
    if (villeCommune !== undefined && villeCommune !== '') order.villeCommune = villeCommune;
    if (quartier !== undefined && quartier !== '') order.quartier = quartier;
    if (buyerLat !== undefined && buyerLat !== null && buyerLat !== '') order.buyerLat = parseFloat(buyerLat);
    if (buyerLng !== undefined && buyerLng !== null && buyerLng !== '') order.buyerLng = parseFloat(buyerLng);

    writeJSONFile(ORDERS_FILE, orders);
    res.json({ message: 'Infos livraison mises ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  jour', order });
  } catch (error) {
    console.error('Update delivery info error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// CHAT ROUTES
app.use('/api/messages', authenticateToken, chatRoutes);

// USERS

// Certification seller (monthly subscription 1000 FCFA, one-shot)
// NOTE: Paiement GeniusPay n'est pas automatiquement intÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©grÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© cÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â´tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© certificat.
// On simule l'activation mensuelle: sellerVerifiedUntil = now + 30 jours.
// Si la date est expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e, sellerVerified sera automatiquement remise ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  false lors du prochain check.

const MONTHLY_SUBSCRIPTION_FCFA = 1000;

function isSellerSubscriptionActive(user) {
  const until = user?.sellerVerifiedUntil;
  if (!until) return false;
  const untilDate = new Date(until);
  if (Number.isNaN(untilDate.getTime())) return false;
  return untilDate.getTime() > Date.now();
}

function refreshSellerVerifiedStatus(user) {
  const active = isSellerSubscriptionActive(user);
  user.sellerVerified = active;
  if (active && !user.sellerVerifiedAt) {
    user.sellerVerifiedAt = new Date().toISOString();
  }
  if (!active) {
    user.sellerVerifiedAt = user.sellerVerifiedAt ?? null;
  }
}

// Met ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  jour un champ `sellerVerified` + `sellerVerifiedUntil` dans users.json.
// Alias admin (pour que le dashboard admin puisse certifier sans changer le Flutter)
app.put('/api/admin/users/:id/verify-seller', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const { sellerCompte, sellerLocalisation } = req.body || {};

    const users = readJSONFile(USERS_FILE);
    const userIndex = users.findIndex((u) => String(u.id) === String(req.params.id));
    if (userIndex === -1) {
      return res.status(404).json({ error: 'User not found' });
    }

    const now = new Date();

    const currentUntil = users[userIndex]?.sellerVerifiedUntil;
    const currentUntilDate = currentUntil ? new Date(currentUntil) : null;

    let baseDate = now;
    if (currentUntilDate && !Number.isNaN(currentUntilDate.getTime())) {
      // Si l'abonnement n'est pas expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©, on ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tend depuis sellerVerifiedUntil
      if (currentUntilDate.getTime() > now.getTime()) {
        baseDate = currentUntilDate;
      }
    }

    const until = new Date(baseDate.getTime() + 30 * 24 * 60 * 60 * 1000);

    users[userIndex] = {
      ...users[userIndex],
      sellerVerified: true,
      sellerVerifiedAt: users[userIndex].sellerVerifiedAt ?? now.toISOString(),
      sellerVerifiedUntil: until.toISOString(),
      sellerCompte: sellerCompte ?? users[userIndex].sellerCompte ?? '',
      sellerLocalisation:
        sellerLocalisation ??
        users[userIndex].sellerLocalisation ??
        users[userIndex].address ??
        '',
      sellerSubscriptionAmountFcfa: MONTHLY_SUBSCRIPTION_FCFA,
    };

    writeJSONFile(USERS_FILE, users);

    // Notification de certification au vendeur (pas ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  l'admin), anti-doublon si dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  certifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.
    const nowForNotifAdmin = new Date();
    const wasAlreadyCertifiedAdmin =
      users[userIndex].sellerVerified === true &&
      users[userIndex].sellerVerifiedUntil &&
      new Date(users[userIndex].sellerVerifiedUntil).getTime() > nowForNotifAdmin.getTime();

    if (!wasAlreadyCertifiedAdmin) {
      const sellerAdmin = users[userIndex];
      if (sellerAdmin && sellerAdmin.fcmToken) {
        sendFcmToToken(sellerAdmin.fcmToken, {
          title: 'Boutique certifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e',
          body: 'Votre certification vendeur est activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour 30 jours.',
          type: 'seller_certified',
          data: {
            userId: String(sellerAdmin.id),
            sellerVerifiedUntil: until.toISOString(),
          },
        }).catch(() => {}); // non bloquant
      }
      if (sellerAdmin) {
        try {
          await createNotification(
            sellerAdmin.id,
            'seller_certified',
            'Boutique certifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e !',
            'Votre certification vendeur est activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour 30 jours.',
            { sellerVerifiedUntil: until.toISOString(), userId: String(sellerAdmin.id) },
            `seller_certified:${sellerAdmin.id}:admin:${until.toISOString()}`
          );
        } catch (notifError) {
          console.error('Persistent notification error (seller_certified admin):', notifError && notifError.message ? notifError.message : 'error');
        }
      }
    }

    const { password: _, ...userWithoutPassword } = users[userIndex];
    res.json({ message: 'Seller verified successfully (30 days)', user: userWithoutPassword });
  } catch (error) {
    console.error('Verify seller (admin alias) error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// Suspension / rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©activation de compte (admin uniquement)
app.put('/api/admin/users/:id/suspend', authenticateToken, requireAdmin, (req, res) => {
  try {
    const userId = parseInt(req.params.id);
    if (isNaN(userId)) return res.status(400).json({ error: 'Invalid user id' });
    if (req.user.id === userId) {
      return res.status(403).json({ error: 'Cannot suspend your own account' });
    }
    const users = readJSONFile(USERS_FILE);
    const userIndex = users.findIndex((u) => u.id === userId);
    if (userIndex === -1) {
      return res.status(404).json({ error: 'User not found' });
    }
    if (users[userIndex].role === 'admin') {
      return res.status(403).json({ error: 'Cannot suspend an admin account' });
    }
    const { reason } = req.body || {};
    users[userIndex] = { ...users[userIndex], suspended: true, suspendedAt: new Date().toISOString(), suspendedReason: reason || null };
    writeJSONFile(USERS_FILE, users);
    logAdminEvent(req.user.id, 'admin.user_suspended', 'user', String(userId), 'success', req.requestId);
    const { password: _, ...userWithoutPassword } = users[userIndex];
    res.json({ message: 'User suspended', user: userWithoutPassword });
  } catch (error) {
    console.error('Suspend user error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/admin/users/:id/reactivate', authenticateToken, requireAdmin, (req, res) => {
  try {
    const userId = parseInt(req.params.id);
    if (isNaN(userId)) return res.status(400).json({ error: 'Invalid user id' });
    const users = readJSONFile(USERS_FILE);
    const userIndex = users.findIndex((u) => u.id === userId);
    if (userIndex === -1) {
      return res.status(404).json({ error: 'User not found' });
    }
    users[userIndex] = { ...users[userIndex], suspended: false, suspendedAt: null, suspendedReason: null };
    writeJSONFile(USERS_FILE, users);
    logAdminEvent(req.user.id, 'admin.user_reactivated', 'user', String(userId), 'success', req.requestId);
    const { password: _, ...userWithoutPassword } = users[userIndex];
    res.json({ message: 'User reactivated', user: userWithoutPassword });
  } catch (error) {
    console.error('Reactivate user error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});
app.put('/api/users/verify-seller', authenticateToken, async (req, res) => {
  try {
    const { sellerCompte, sellerLocalisation } = req.body || {};

    const users = readJSONFile(USERS_FILE);
    const userIndex = users.findIndex((u) => u.id === req.user.id);
    if (userIndex === -1) {
      return res.status(404).json({ error: 'User not found' });
    }

    const now = new Date();

    // Renouvellement 30 jours (recharge ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  chaque certification)
    // => si l'utilisateur est dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  certifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©, on prolonge ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  partir de la date actuelle d'expiration
    const currentUntil = users[userIndex]?.sellerVerifiedUntil;
    const currentUntilDate = currentUntil ? new Date(currentUntil) : null;

    let baseDate = now;
    if (currentUntilDate && !Number.isNaN(currentUntilDate.getTime())) {
      // Si l'abonnement n'est pas expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©, on ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tend depuis sellerVerifiedUntil
      if (currentUntilDate.getTime() > now.getTime()) {
        baseDate = currentUntilDate;
      }
    }

    const until = new Date(baseDate.getTime() + 30 * 24 * 60 * 60 * 1000);

    users[userIndex] = {
      ...users[userIndex],
      sellerVerified: true,
      // sellerVerifiedAt: on ne remplace pas la date initiale de certification
      sellerVerifiedAt: users[userIndex].sellerVerifiedAt ?? now.toISOString(),
      // sellerVerifiedUntil: mise ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  jour ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  chaque renouvellement
      sellerVerifiedUntil: until.toISOString(),
      // champs optionnels (pour garder trace du compte saisi)
      sellerCompte: sellerCompte ?? users[userIndex].sellerCompte ?? '',
      sellerLocalisation:
        sellerLocalisation ??
        users[userIndex].sellerLocalisation ??
        users[userIndex].address ??
        '',
      // trace info abonnement
      sellerSubscriptionAmountFcfa: MONTHLY_SUBSCRIPTION_FCFA,
    };

    writeJSONFile(USERS_FILE, users);

    // Notification de certification au vendeur (lui-mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªme), anti-doublon si dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  certifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.
    const nowForNotifUser = new Date();
    const wasAlreadyCertifiedUser =
      users[userIndex].sellerVerified === true &&
      users[userIndex].sellerVerifiedUntil &&
      new Date(users[userIndex].sellerVerifiedUntil).getTime() > nowForNotifUser.getTime();

    if (!wasAlreadyCertifiedUser) {
      const sellerUser = users[userIndex];
      if (sellerUser && sellerUser.fcmToken) {
        sendFcmToToken(sellerUser.fcmToken, {
          title: 'Boutique certifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e',
          body: 'Votre certification vendeur est activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour 30 jours.',
          type: 'seller_certified',
          data: {
            userId: String(sellerUser.id),
            sellerVerifiedUntil: until.toISOString(),
          },
        }).catch(() => {}); // non bloquant
      }
      if (sellerUser) {
        try {
          await createNotification(
            sellerUser.id,
            'seller_certified',
            'Boutique certifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e !',
            'Votre certification vendeur est activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour 30 jours.',
            { sellerVerifiedUntil: until.toISOString(), userId: String(sellerUser.id) },
            `seller_certified:${sellerUser.id}:self:${until.toISOString()}`
          );
        } catch (notifError) {
          console.error('Persistent notification error (seller_certified self):', notifError && notifError.message ? notifError.message : 'error');
        }
      }
    }

    const { password: _, ...userWithoutPassword } = users[userIndex];
    res.json({ message: 'Seller verified successfully (30 days)', user: userWithoutPassword });
  } catch (error) {
    console.error('Verify seller error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// Endpoint: vÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifier et mettre ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  jour sellerVerified selon sellerVerifiedUntil.
app.post('/api/users/refresh-seller-verified', authenticateToken, (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const userIndex = users.findIndex((u) => u.id === req.user.id);
    if (userIndex === -1) {
      return res.status(404).json({ error: 'User not found' });
    }

    const user = users[userIndex];
    refreshSellerVerifiedStatus(user);

    users[userIndex] = user;
    writeJSONFile(USERS_FILE, users);

    const { password: _, ...userWithoutPassword } = users[userIndex];
    res.json({ message: 'Seller verification refreshed', user: userWithoutPassword });
  } catch (error) {
    console.error('Refresh seller verified error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/users/:userId/follow', authenticateToken, (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const targetId = String(req.params.userId);
    const targetUser = users.find((user) => String(user.id) === targetId);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }

    const subscriptions = readJSONFile(SUBSCRIPTIONS_FILE);
    const isFollowing = subscriptions.some(
      (subscription) =>
        String(subscription.followerId) === String(req.user.id) &&
        String(subscription.followingId) === targetId
    );
    const followersCount = subscriptions.filter(
      (subscription) => String(subscription.followingId) === targetId
    ).length;

    res.json({ isFollowing, followersCount });
  } catch (error) {
    console.error('Get follow status error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/users/:userId/follow', authenticateToken, (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const targetId = String(req.params.userId);
    const followerId = String(req.user.id);
    if (followerId === targetId) {
      return res.status(400).json({ error: 'Vous ne pouvez pas vous abonner ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  vous-mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªme' });
    }

    const targetUser = users.find((user) => String(user.id) === targetId);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }

    const subscriptions = readJSONFile(SUBSCRIPTIONS_FILE);
    const existingSubscription = subscriptions.find(
      (subscription) =>
        String(subscription.followerId) === followerId &&
        String(subscription.followingId) === targetId
    );
    if (!existingSubscription) {
      subscriptions.push({
        id: Date.now(),
        followerId: req.user.id,
        followingId: targetUser.id,
        createdAt: new Date().toISOString(),
      });
      writeJSONFile(SUBSCRIPTIONS_FILE, subscriptions);
    }

    const followersCount = subscriptions.filter(
      (subscription) => String(subscription.followingId) === targetId
    ).length;
    res.status(existingSubscription ? 200 : 201).json({
      subscribed: true,
      isFollowing: true,
      followersCount,
    });
  } catch (error) {
    console.error('Follow user error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/users/:userId/follow', authenticateToken, (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const targetId = String(req.params.userId);
    const followerId = String(req.user.id);
    if (followerId === targetId) {
      return res.status(400).json({ error: 'Vous ne pouvez pas vous dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©sabonner de vous-mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªme' });
    }

    const targetUser = users.find((user) => String(user.id) === targetId);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }

    const subscriptions = readJSONFile(SUBSCRIPTIONS_FILE);
    const filteredSubscriptions = subscriptions.filter(
      (subscription) =>
        !(
          String(subscription.followerId) === followerId &&
          String(subscription.followingId) === targetId
        )
    );
    writeJSONFile(SUBSCRIPTIONS_FILE, filteredSubscriptions);

    const followersCount = filteredSubscriptions.filter(
      (subscription) => String(subscription.followingId) === targetId
    ).length;
    res.json({ subscribed: false, isFollowing: false, followersCount });
  } catch (error) {
    console.error('Unfollow user error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/users/:userId/followers', authenticateToken, (req, res) => {
  try {
    const targetId = String(req.params.userId);
    const subscriptions = readJSONFile(SUBSCRIPTIONS_FILE);
    const followerIds = subscriptions
      .filter((s) => String(s.followingId) === targetId)
      .map((s) => String(s.followerId));
    const users = readJSONFile(USERS_FILE).filter((u) => followerIds.includes(String(u.id)));
    res.json(
      users.map((u) => ({
        id: u.id,
        nom: u.nom,
        prenom: u.prenom,
        numero: u.numero,
        address: u.address,
        sellerVerified: u.sellerVerified,
      }))
    );
  } catch (error) {
    console.error('Get followers error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/users/:userId/following', authenticateToken, (req, res) => {
  try {
    const targetId = String(req.params.userId);
    const subscriptions = readJSONFile(SUBSCRIPTIONS_FILE);
    const followingIds = subscriptions
      .filter((s) => String(s.followerId) === targetId)
      .map((s) => String(s.followingId));
    const users = readJSONFile(USERS_FILE).filter((u) => followingIds.includes(String(u.id)));
    res.json(
      users.map((u) => ({
        id: u.id,
        nom: u.nom,
        prenom: u.prenom,
        numero: u.numero,
        address: u.address,
        sellerVerified: u.sellerVerified,
      }))
    );
  } catch (error) {
    console.error('Get following error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/users/:userId', (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const targetId = String(req.params.userId);
    const user = users.find((u) => String(u.id) === targetId);

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    const publicUser = {
      id: user.id,
      nom: user.nom,
      prenom: user.prenom,
      avatarUrl: user.avatarUrl || null,
      sellerVerified: user.sellerVerified || false,
      sellerVerifiedAt: user.sellerVerifiedAt || null,
      sellerVerifiedUntil: user.sellerVerifiedUntil || null,
    };

    res.json(publicUser);
  } catch (error) {
    console.error('Get public user error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/users/profile', authenticateToken, (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const user = users.find((u) => u.id === req.user.id);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    const { password: _, ...userWithoutPassword } = user;
    res.json(userWithoutPassword);
  } catch (error) {
    console.error('Get profile error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/users/profile', authenticateToken, (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const userIndex = users.findIndex((u) => u.id === req.user.id);
    if (userIndex === -1) {
      return res.status(404).json({ error: 'User not found' });
    }

    const { nom, prenom, address } = req.body;

    users[userIndex] = {
      ...users[userIndex],
      nom: nom || users[userIndex].nom,
      prenom: prenom || users[userIndex].prenom,
      address: address || users[userIndex].address,
    };

    writeJSONFile(USERS_FILE, users);

    const { password: _, ...userWithoutPassword } = users[userIndex];
    res.json({ message: 'Profile updated successfully', user: userWithoutPassword });
  } catch (error) {
    console.error('Update profile error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/users/profile/avatar', authenticateToken, (req, res) => {
  try {
    const { avatarUrl } = req.body;
    const users = readJSONFile(USERS_FILE);
    const userIndex = users.findIndex((u) => u.id === req.user.id);
    if (userIndex === -1) {
      return res.status(404).json({ error: 'User not found' });
    }

    users[userIndex].avatarUrl = avatarUrl;
    writeJSONFile(USERS_FILE, users);

    const { password: _, ...userWithoutPassword } = users[userIndex];
    res.json({ message: 'Avatar updated successfully', user: userWithoutPassword });
  } catch (error) {
    console.error('Update avatar error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/users/fcm-token', authenticateToken, (req, res) => {
  try {
    const { fcmToken } = req.body;
    const users = readJSONFile(USERS_FILE);
    const index = users.findIndex((u) => u.id === req.user.id);
    if (index === -1) {
      return res.status(404).json({ error: 'User not found' });
    }

    users[index].fcmToken = fcmToken;
    console.log('ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¸ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚ÂÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¥ FCM TOKEN ENREGISTRÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â° =', users[index].fcmToken);
    writeJSONFile(USERS_FILE, users);

    res.json({ message: 'FCM token saved' });
  } catch (error) {
    console.error('FCM token save error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// ===== NOTIFICATIONS PERSISTANTES (API JWT) =====
// GET /api/notifications ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â Liste paginÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e des notifications de l'utilisateur connectÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©
app.get('/api/notifications', authenticateToken, async (req, res) => {
  try {
    const userId = parseInt(req.user.id, 10);
    const limit = Math.min(parseInt(req.query.limit, 10) || 20, 100);
    const offset = parseInt(req.query.offset, 10) || 0;

    const notifications = readJSONFile(NOTIFICATIONS_FILE);
    const userNotifications = notifications
      .filter((n) => parseInt(n.userId, 10) === userId)
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
      .slice(offset, offset + limit);

    res.json({
      notifications: userNotifications,
      total: notifications.filter((n) => parseInt(n.userId, 10) === userId).length,
      limit,
      offset,
    });
  } catch (error) {
    console.error('Get notifications error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// GET /api/notifications/unread-count ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â Nombre de notifications non lues
app.get('/api/notifications/unread-count', authenticateToken, async (req, res) => {
  try {
    const userId = parseInt(req.user.id, 10);
    const notifications = readJSONFile(NOTIFICATIONS_FILE);
    const unreadCount = notifications.filter(
      (n) => parseInt(n.userId, 10) === userId && n.read === false
    ).length;
    res.json({ unreadCount });
  } catch (error) {
    console.error('Get unread count error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// PUT /api/notifications/:id/read ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â Marquer une notification comme lue
app.put('/api/notifications/:id/read', authenticateToken, async (req, res) => {
  try {
    const userId = parseInt(req.user.id, 10);
    const notificationId = parseInt(req.params.id, 10);

    if (!Number.isFinite(notificationId)) {
      return res.status(400).json({ error: 'Identifiant de notification invalide' });
    }

    const notifications = readJSONFile(NOTIFICATIONS_FILE);
    const index = notifications.findIndex(
      (n) => n.id === notificationId && parseInt(n.userId, 10) === userId
    );

    if (index === -1) {
      return res.status(404).json({ error: 'Notification introuvable' });
    }

    notifications[index] = { ...notifications[index], read: true };
    await writeJSONFile(NOTIFICATIONS_FILE, notifications);

    res.json({ message: 'Notification marquÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e comme lue', notification: notifications[index] });
  } catch (error) {
    console.error('Mark notification read error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// PUT /api/notifications/read-all ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â Marquer toutes les notifications comme lues
app.put('/api/notifications/read-all', authenticateToken, async (req, res) => {
  try {
    const userId = parseInt(req.user.id, 10);
    const notifications = readJSONFile(NOTIFICATIONS_FILE);

    let modified = false;
    for (let i = 0; i < notifications.length; i++) {
      if (parseInt(notifications[i].userId, 10) === userId && notifications[i].read === false) {
        notifications[i] = { ...notifications[i], read: true };
        modified = true;
      }
    }

    if (modified) {
      await writeJSONFile(NOTIFICATIONS_FILE, notifications);
    }

    res.json({ message: 'Toutes les notifications marquÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es comme lues' });
  } catch (error) {
    console.error('Mark all notifications read error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// DELETE /api/notifications/:id ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â Supprimer une notification
app.delete('/api/notifications/:id', authenticateToken, async (req, res) => {
  try {
    const userId = parseInt(req.user.id, 10);
    const notificationId = parseInt(req.params.id, 10);

    if (!Number.isFinite(notificationId)) {
      return res.status(400).json({ error: 'Identifiant de notification invalide' });
    }

    const notifications = readJSONFile(NOTIFICATIONS_FILE);
    const index = notifications.findIndex(
      (n) => n.id === notificationId && parseInt(n.userId, 10) === userId
    );

    if (index === -1) {
      return res.status(404).json({ error: 'Notification introuvable' });
    }

    notifications.splice(index, 1);
    await writeJSONFile(NOTIFICATIONS_FILE, notifications);

    res.json({ message: 'Notification supprimÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
  } catch (error) {
    console.error('Delete notification error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/users', authenticateToken, requireAdmin, (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const usersWithoutPassword = users.map(({ password, ...user }) => user);
    res.json(usersWithoutPassword);
  } catch (error) {
    console.error('Get users error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/admin/certification-info', authenticateToken, requireAdmin, (req, res) => {
  try {
    const { boutiqueNom, rectoCiUrl, versoCiUrl, lieu, photoVendeurUrl, telephone } = req.body;

    if (!boutiqueNom || !rectoCiUrl || !versoCiUrl || !lieu || !photoVendeurUrl || !telephone) {
      return res.status(400).json({ error: 'Tous les champs sont obligatoires' });
    }

    const newInfo = {
      id: Date.now(),
      boutiqueNom,
      rectoCiUrl,
      versoCiUrl,
      lieu,
      photoVendeurUrl,
      telephone,
      createdAt: new Date().toISOString(),
    };

    const data = readJSONFile(CERTIFICATION_INFO_FILE);
    data.push(newInfo);
    writeJSONFile(CERTIFICATION_INFO_FILE, data);

    res.status(201).json({ success: true, data: newInfo });
  } catch (error) {
    console.error('Save certification info error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/admin/certification-info', authenticateToken, requireAdmin, (req, res) => {
  try {
    const data = readJSONFile(CERTIFICATION_INFO_FILE);
    res.json(data);
  } catch (error) {
    console.error('Get certification info error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// ===== User certification info routes (non-admin) =====
// POST /api/users/certification-info - Save or update user's certification request
app.post('/api/users/certification-info', authenticateToken, (req, res) => {
  try {
    const { boutiqueNom, rectoCiUrl, versoCiUrl, lieu, photoVendeurUrl, telephone } = req.body;
    const userId = req.user.id;

    if (!boutiqueNom || !rectoCiUrl || !versoCiUrl || !lieu || !photoVendeurUrl || !telephone) {
      return res.status(400).json({ error: 'Tous les champs sont obligatoires' });
    }

    const data = readJSONFile(CERTIFICATION_INFO_FILE);

    // Check if user already has a certification request
    const existingIndex = data.findIndex((item) => item.userId === userId);

    const certificationInfo = {
      boutiqueNom,
      rectoCiUrl,
      versoCiUrl,
      lieu,
      photoVendeurUrl,
      telephone,
      updatedAt: new Date().toISOString(),
    };

    if (existingIndex !== -1) {
      // Update existing request (preserve id and createdAt)
      const existing = data[existingIndex];
      // Don't allow modification if already processed/approved by admin (status field)
      if (existing.status === 'approved') {
        return res.status(400).json({ error: 'Cette demande a dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© approuvÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e et ne peut plus ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªtre modifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
      }
      data[existingIndex] = {
        ...existing,
        ...certificationInfo,
      };
      writeJSONFile(CERTIFICATION_INFO_FILE, data);
      return res.json({ success: true, data: data[existingIndex], updated: true });
    }

    // Create new request
    const newInfo = {
      id: Date.now(),
      userId,
      ...certificationInfo,
      createdAt: new Date().toISOString(),
      status: 'pending',
    };

    data.push(newInfo);
    writeJSONFile(CERTIFICATION_INFO_FILE, data);

    res.status(201).json({ success: true, data: newInfo });
  } catch (error) {
    console.error('Save user certification info error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// GET /api/users/certification-info - Get current user's certification request
app.get('/api/users/certification-info', authenticateToken, (req, res) => {
  try {
    const userId = req.user.id;
    const data = readJSONFile(CERTIFICATION_INFO_FILE);
    const userRequest = data.find((item) => item.userId === userId);

    if (!userRequest) {
      return res.status(404).json({ error: 'Aucune demande de certification trouvÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
    }

    res.json(userRequest);
  } catch (error) {
    console.error('Get user certification info error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/users/certify-seller/init', authenticateToken, async (req, res) => {
  try {
    const payload = {
      amount: 1000,
      description: 'Certification vendeur Djassa CI',
      customer: {
        name: req.body.name,
        phone: req.body.phone || req.user.numero,

      },
      metadata: {
        payment_type: 'seller_certification',
        user_id: String(req.user.id),
      },
    };

    const response = await fetch('https://geniuspay.ci/api/v1/merchant/payments', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': GENIUSPAY_API_KEY,
        'X-API-Secret': GENIUSPAY_SECRET_KEY,
      },
      body: JSON.stringify(payload),
    });

    const data = await response.json();

    return res.json({
      success: true,
      checkout_url: data.data.checkout_url,
      reference: data.data.reference,
    });
  } catch (error) {
    res.status(500).json({ error: 'Certification init failed' });
  }
});

// ARTICLES
app.get('/api/articles', (req, res) => {

  try {
    const articles = readJSONFile(ARTICLES_FILE);
    res.json(articles);
  } catch (error) {
    console.error('Get articles error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/articles/:id', (req, res) => {
  try {
    const articles = readJSONFile(ARTICLES_FILE);
    const article = articles.find((a) => a.id === parseInt(req.params.id));
    if (!article) {
      return res.status(404).json({ error: 'Article not found' });
    }
    res.json(article);
  } catch (error) {
    console.error('Get article error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/articles', (req, res) => {
  try {
    const { name, price, image, description, categorie, vendeur, vendeurCompte, vendeurLocalisation } = req.body;
    if (!name || !price || !description || !categorie) {
      return res.status(400).json({ error: 'Name, price, description, and category are required' });
    }

    const articles = readJSONFile(ARTICLES_FILE);
    const newArticle = {
      id: Date.now(),
      name,
      price: parseFloat(price),
      image: image || 'https://via.placeholder.com/400x400?text=Article',
      description,
      categorie,
      vendeur: vendeur || 'Anonymous',
      vendeurCompte: vendeurCompte || '',
      vendeurLocalisation: vendeurLocalisation || '',
      datePublication: new Date().toISOString(),
    };

    articles.push(newArticle);
    writeJSONFile(ARTICLES_FILE, articles);

    res.status(201).json({ message: 'Article created successfully', article: newArticle });
  } catch (error) {
    console.error('Create article error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/articles/:id', (req, res) => {
  try {
    const articles = readJSONFile(ARTICLES_FILE);
    const articleIndex = articles.findIndex((a) => a.id === parseInt(req.params.id));
    if (articleIndex === -1) {
      return res.status(404).json({ error: 'Article not found' });
    }

    articles.splice(articleIndex, 1);
    writeJSONFile(ARTICLES_FILE, articles);

    res.json({ message: 'Article deleted successfully' });
  } catch (error) {
    console.error('Delete article error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// CONTACT
app.post('/api/contact', (req, res) => {
  try {
    const { nom, email, sujet, message } = req.body;
    if (!nom || !email || !sujet || !message) {
      return res.status(400).json({ error: 'All fields are required' });
    }
    console.log('Contact form submission:', { nom, email, sujet, message });
    res.json({ message: 'Message sent successfully! We will contact you soon.' });
  } catch (error) {
    console.error('Contact form error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/contact/seller', (req, res) => {
  try {
    const { nomVendeur, numeroVendeur, sujet, message } = req.body;
    if (!nomVendeur || !numeroVendeur || !sujet || !message) {
      return res.status(400).json({ error: 'All fields are required' });
    }
    console.log('Seller contact submission:', { nomVendeur, numeroVendeur, sujet, message });
    res.json({ message: 'Message sent to seller successfully!' });
  } catch (error) {
    console.error('Seller contact error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// STATS
app.get('/api/stats', authenticateToken, requireAdmin, (req, res) => {
  try {
    const users = readJSONFile(USERS_FILE);
    const products = readJSONFile(PRODUCTS_FILE);
    const orders = readJSONFile(ORDERS_FILE);

    const stats = {
      totalUsers: users.length,
      totalProducts: products.length,
      activeProducts: products.filter((p) => p.isActive).length,
      totalOrders: orders.length,
      totalRevenue: orders.reduce((sum, o) => sum + o.total, 0),
    };

    res.json(stats);
  } catch (error) {
    console.error('Get stats error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// ADMIN (lecture seule): tous les achats en ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â donnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©elles, contributions confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es uniquement pour la progression.
app.get('/api/admin/teams', authenticateToken, requireAdmin, (req, res) => {
  try {
    const teams = Array.isArray(readJSONFile(TEAM_PURCHASES_FILE)) ? readJSONFile(TEAM_PURCHASES_FILE) : [];
    const payments = Array.isArray(readJSONFile(TEAM_PAYMENTS_FILE)) ? readJSONFile(TEAM_PAYMENTS_FILE) : [];
    const promotions = Array.isArray(readJSONFile(PROMOTIONS_FILE)) ? readJSONFile(PROMOTIONS_FILE) : [];
    const products = Array.isArray(readJSONFile(PRODUCTS_FILE)) ? readJSONFile(PRODUCTS_FILE) : [];
    const users = Array.isArray(readJSONFile(USERS_FILE)) ? readJSONFile(USERS_FILE) : [];

    const confirmedByTeam = Object.create(null);
    const confirmedByTeamUser = Object.create(null);
    payments.forEach((p) => {
      if (!p || p.paymentStatus !== 'confirmed') return;
      const tid = parseInt(p.teamId, 10);
      if (!Number.isFinite(tid) || tid <= 0) return;
      const amt = Number(p.amount);
      if (!Number.isFinite(amt)) return;
      confirmedByTeam[tid] = (Number(confirmedByTeam[tid]) || 0) + amt;
      const uid = parseInt(p.participantId != null ? p.participantId : p.userId, 10);
      if (Number.isFinite(uid) && uid > 0) {
        const k = tid + ':' + uid;
        confirmedByTeamUser[k] = (Number(confirmedByTeamUser[k]) || 0) + amt;
      }
    });

    const promoById = new Map(promotions.map((p) => [parseInt(p && p.id, 10), p]));
    const productById = new Map(products.map((p) => [parseInt(p && p.id, 10), p]));
    const userById = new Map(users.map((u) => [parseInt(u && u.id, 10), u]));
    const safeUserName = (id) => {
      const uid = parseInt(id, 10);
      if (!Number.isFinite(uid) || uid <= 0) return null;
      const u = userById.get(uid);
      if (!u) return null;
      const full = [u.prenom, u.nom].filter((v) => v != null && String(v).trim() !== '').join(' ').trim();
      return full || (u.username != null ? String(u.username) : null) || (u.numero != null ? String(u.numero) : null) || (u.phone != null ? String(u.phone) : null) || null;
    };

    const items = teams.map((team) => {
      const tid = parseInt(team && team.teamId, 10);
      const target = Number(team && team.teamAmount != null ? team.teamAmount : (team && team.targetAmount));
      const targetAmount = Number.isFinite(target) && target >= 0 ? target : (Number.isFinite(Number(team && team.targetAmount)) ? Number(team.targetAmount) : null);
      // Progression: contributions CONFIRMÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°ES uniquement (rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©elles, team_payments). pending/initializing/failed exclus.
      const collectedAmount = roundMoney2(Number(confirmedByTeam[tid]) || 0);
      const remainingAmount = (targetAmount != null) ? roundMoney2(Math.max(0, targetAmount - collectedAmount)) : null;
      let progressPercent = null;
      if (targetAmount != null) {
        progressPercent = targetAmount > 0 ? Math.min(100, Math.max(0, (collectedAmount / targetAmount) * 100)) : 0;
      }
      const status = typeof effectiveTeamStatus === 'function' ? effectiveTeamStatus(team) : (team && team.status ? team.status : null);
      const promo = promoById.get(parseInt(team && team.promotionId, 10));
      const prod = promo ? (productById.get(parseInt(promo.productId, 10)) || productById.get(parseInt(promo.id, 10))) : null;
      const productName = (promo && (promo.name || promo.title)) ? String(promo.name || promo.title) : (prod && (prod.name || prod.title) ? String(prod.name || prod.title) : null);
      const productImage = (promo && (promo.image || promo.imageUrl)) ? String(promo.image || promo.imageUrl) : (prod && (prod.image || prod.imageUrl) ? String(prod.image || prod.imageUrl) : null);
      const participantsRaw = Array.isArray(team && team.participants) ? team.participants : [];
      const participants = participantsRaw.map((p) => {
        const uid = parseInt(p && p.userId, 10);
        const paid = confirmedByTeamUser[tid + ':' + uid];
        return {
          userId: Number.isFinite(uid) ? uid : null,
          name: safeUserName(uid),
          joinedAt: p && p.joinedAt ? p.joinedAt : null,
          confirmedAmountPaid: paid != null ? roundMoney2(paid) : 0,
        };
      });
      return {
        teamId: Number.isFinite(tid) ? tid : null,
        productName,
        productImage,
        creatorId: team && team.creatorId != null ? parseInt(team.creatorId, 10) : null,
        creatorName: safeUserName(team && team.creatorId),
        targetAmount,
        collectedAmount,
        remainingAmount,
        progressPercent,
        participantsCount: participants.length,
        participants,
        createdAt: team && team.createdAt ? team.createdAt : null,
        expiresAt: team && team.expiresAt ? team.expiresAt : null,
        status,
        finalOrderId: team && team.finalOrderId != null ? team.finalOrderId : null,
      };
    }).sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));

    return res.json({ items, count: items.length });
  } catch (error) {
    console.error('Admin teams error:', error);
    return res.status(500).json({ error: 'Server error' });
  }
});

// ADMIN (lecture seule): tous les achats petit ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  petit ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â contributions confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es uniquement pour la progression.
app.get('/api/admin/savings', authenticateToken, requireAdmin, (req, res) => {
  try {
    const plans = Array.isArray(readJSONFile(PROMOTION_SAVINGS_FILE)) ? readJSONFile(PROMOTION_SAVINGS_FILE) : [];
    const payments = Array.isArray(readJSONFile(PROMOTION_SAVINGS_PAYMENTS_FILE)) ? readJSONFile(PROMOTION_SAVINGS_PAYMENTS_FILE) : [];
    const promotions = Array.isArray(readJSONFile(PROMOTIONS_FILE)) ? readJSONFile(PROMOTIONS_FILE) : [];
    const products = Array.isArray(readJSONFile(PRODUCTS_FILE)) ? readJSONFile(PRODUCTS_FILE) : [];
    const users = Array.isArray(readJSONFile(USERS_FILE)) ? readJSONFile(USERS_FILE) : [];

    const promoById = new Map(promotions.map((p) => [parseInt(p && p.id, 10), p]));
    const productById = new Map(products.map((p) => [parseInt(p && p.id, 10), p]));
    const userById = new Map(users.map((u) => [parseInt(u && u.id, 10), u]));
    const safeUserName = (id) => {
      const uid = parseInt(id, 10);
      if (!Number.isFinite(uid) || uid <= 0) return null;
      const u = userById.get(uid);
      if (!u) return null;
      const full = [u.prenom, u.nom].filter((v) => v != null && String(v).trim() !== '').join(' ').trim();
      return full || (u.username != null ? String(u.username) : null) || (u.numero != null ? String(u.numero) : null) || (u.phone != null ? String(u.phone) : null) || null;
    };

    const items = plans.map((plan) => {
      // RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©utilise la vue existante: collectedAmount/progress calculÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©s depuis contributions CONFIRMÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°ES uniquement.
      const view = buildPromotionSavingsPlanView(plan, payments);
      const contributions = Array.isArray(view.contributions) ? view.contributions : [];
      const promo = promoById.get(parseInt((plan && plan.promotionId) != null ? plan.promotionId : view.promotionId, 10));
      const prod = promo ? (productById.get(parseInt(promo.productId, 10)) || productById.get(parseInt(promo.id, 10))) : null;
      const productName = (promo && (promo.name || promo.title)) ? String(promo.name || promo.title)
        : (plan && plan.promotionName ? String(plan.promotionName) : (view.promotionName ? String(view.promotionName) : (prod && (prod.name || prod.title) ? String(prod.name || prod.title) : null)));
      const productImage = (promo && (promo.image || promo.imageUrl)) ? String(promo.image || promo.imageUrl)
        : (prod && (prod.image || prod.imageUrl) ? String(prod.image || prod.imageUrl) : null);
      const targetAmount = Number.isFinite(Number(view.targetAmount)) ? Number(view.targetAmount) : null;
      const collectedAmount = Number.isFinite(Number(view.collectedAmount)) ? Number(view.collectedAmount) : null;
      const progressPercent = (targetAmount != null && collectedAmount != null)
        ? Math.min(100, Math.max(0, targetAmount > 0 ? (collectedAmount / targetAmount) * 100 : 0))
        : (Number.isFinite(Number(view.progress)) ? Math.min(100, Math.max(0, Number(view.progress) * 100)) : null);
      return {
        planId: view.planId != null ? view.planId : (plan && plan.planId != null ? plan.planId : null),
        productName,
        productImage,
        buyerId: view.userId != null ? view.userId : (plan && plan.userId != null ? plan.userId : null),
        buyerName: safeUserName(view.userId != null ? view.userId : (plan && plan.userId)),
        targetAmount,
        savedAmount: collectedAmount,
        collectedAmount,
        remainingAmount: Number.isFinite(Number(view.remainingAmount)) ? Number(view.remainingAmount) : null,
        progressPercent,
        contributionsCount: contributions.length,
        contributions,
        createdAt: view.createdAt || (plan && plan.createdAt) || null,
        updatedAt: view.updatedAt || (plan && plan.updatedAt) || null,
        completedAt: view.completedAt || (plan && plan.completedAt) || null,
        status: view.status || (plan && plan.status) || null,
        finalOrderId: view.finalOrderId != null ? view.finalOrderId : (plan && plan.finalOrderId != null ? plan.finalOrderId : null),
      };
    }).sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));

    return res.json({ items, count: items.length });
  } catch (error) {
    console.error('Admin savings error:', error);
    return res.status(500).json({ error: 'Server error' });
  }
});

// UTILISATEUR (lecture seule): mes achats en ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe (crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur ou participant). DonnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©elles, contributions confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es uniquement.
app.get('/api/my/teams', authenticateToken, (req, res) => {
  try {
    const userId = parseInt(req.user && req.user.id, 10);
    if (!Number.isFinite(userId) || userId <= 0) return res.status(401).json({ error: 'Utilisateur non authentifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });

    const teams = Array.isArray(readJSONFile(TEAM_PURCHASES_FILE)) ? readJSONFile(TEAM_PURCHASES_FILE) : [];
    const myTeams = teams.filter((team) => {
      if (!team) return false;
      if (parseInt(team.creatorId, 10) === userId) return true;
      const parts = Array.isArray(team.participants) ? team.participants : [];
      return parts.some((p) => parseInt(p && p.userId, 10) === userId);
    });

    const payments = Array.isArray(readJSONFile(TEAM_PAYMENTS_FILE)) ? readJSONFile(TEAM_PAYMENTS_FILE) : [];
    const promotions = Array.isArray(readJSONFile(PROMOTIONS_FILE)) ? readJSONFile(PROMOTIONS_FILE) : [];
    const products = Array.isArray(readJSONFile(PRODUCTS_FILE)) ? readJSONFile(PRODUCTS_FILE) : [];
    const users = Array.isArray(readJSONFile(USERS_FILE)) ? readJSONFile(USERS_FILE) : [];

    const confirmedByTeam = Object.create(null);
    const confirmedByTeamUser = Object.create(null);
    payments.forEach((p) => {
      if (!p || p.paymentStatus !== 'confirmed') return;
      const tid = parseInt(p.teamId, 10);
      if (!Number.isFinite(tid) || tid <= 0) return;
      const amt = Number(p.amount);
      if (!Number.isFinite(amt)) return;
      confirmedByTeam[tid] = (Number(confirmedByTeam[tid]) || 0) + amt;
      const uid = parseInt(p.participantId != null ? p.participantId : p.userId, 10);
      if (Number.isFinite(uid) && uid > 0) {
        const k = tid + ':' + uid;
        confirmedByTeamUser[k] = (Number(confirmedByTeamUser[k]) || 0) + amt;
      }
    });

    const promoById = new Map(promotions.map((p) => [parseInt(p && p.id, 10), p]));
    const productById = new Map(products.map((p) => [parseInt(p && p.id, 10), p]));
    const userById = new Map(users.map((u) => [parseInt(u && u.id, 10), u]));
    const safeUserName = (id) => {
      const uid = parseInt(id, 10);
      if (!Number.isFinite(uid) || uid <= 0) return null;
      const u = userById.get(uid);
      if (!u) return null;
      const full = [u.prenom, u.nom].filter((v) => v != null && String(v).trim() !== '').join(' ').trim();
      return full || (u.username != null ? String(u.username) : null) || (u.numero != null ? String(u.numero) : null) || (u.phone != null ? String(u.phone) : null) || null;
    };

    const items = myTeams.map((team) => {
      const tid = parseInt(team && team.teamId, 10);
      const target = Number(team && team.teamAmount != null ? team.teamAmount : (team && team.targetAmount));
      const targetAmount = Number.isFinite(target) && target >= 0 ? target : (Number.isFinite(Number(team && team.targetAmount)) ? Number(team.targetAmount) : null);
      const collectedAmount = roundMoney2(Number(confirmedByTeam[tid]) || 0);
      const remainingAmount = (targetAmount != null) ? roundMoney2(Math.max(0, targetAmount - collectedAmount)) : null;
      let progressPercent = null;
      let progress = null;
      if (targetAmount != null) {
        progress = targetAmount > 0 ? Math.min(1, Math.max(0, collectedAmount / targetAmount)) : 0;
        progressPercent = Math.min(100, Math.max(0, progress * 100));
      }
      const status = typeof effectiveTeamStatus === 'function' ? effectiveTeamStatus(team) : (team && team.status ? team.status : null);
      const promo = promoById.get(parseInt(team && team.promotionId, 10));
      const prod = promo ? (productById.get(parseInt(promo.productId, 10)) || productById.get(parseInt(promo.id, 10))) : null;
      const productName = (promo && (promo.name || promo.title)) ? String(promo.name || promo.title) : (prod && (prod.name || prod.title) ? String(prod.name || prod.title) : null);
      const productImage = (promo && (promo.image || promo.imageUrl)) ? String(promo.image || promo.imageUrl) : (prod && (prod.image || prod.imageUrl) ? String(prod.image || prod.imageUrl) : null);
      const participantsRaw = Array.isArray(team && team.participants) ? team.participants : [];
      const participants = participantsRaw.map((p) => {
        const uid = parseInt(p && p.userId, 10);
        const paid = confirmedByTeamUser[tid + ':' + uid];
        return {
          userId: Number.isFinite(uid) ? uid : null,
          name: safeUserName(uid),
          joinedAt: p && p.joinedAt ? p.joinedAt : null,
          confirmedAmountPaid: paid != null ? roundMoney2(paid) : 0,
        };
      });
      const isComplete = targetAmount != null ? (collectedAmount >= targetAmount && targetAmount > 0) : (status === 'completed' || team.finalOrderId != null);
      return {
        teamId: Number.isFinite(tid) ? tid : null,
        promotionId: team && team.promotionId != null ? parseInt(team.promotionId, 10) : null,
        productName,
        productImage,
        creatorId: team && team.creatorId != null ? parseInt(team.creatorId, 10) : null,
        creatorName: safeUserName(team && team.creatorId),
        targetAmount,
        collectedAmount,
        remainingAmount,
        progress,
        progressPercent,
        participantsCount: participants.length,
        participants,
        createdAt: team && team.createdAt ? team.createdAt : null,
        expiresAt: team && team.expiresAt ? team.expiresAt : null,
        status,
        finalOrderId: team && team.finalOrderId != null ? team.finalOrderId : null,
        isComplete: !!isComplete,
      };
    }).sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));

    return res.json({ items, count: items.length });
  } catch (error) {
    console.error('My teams error:', error);
    return res.status(500).json({ error: 'Server error' });
  }
});

// UTILISATEUR (lecture seule): mes achats petit ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  petit (propriÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©taire uniquement).
app.get('/api/my/savings', authenticateToken, (req, res) => {
  try {
    const userId = parseInt(req.user && req.user.id, 10);
    if (!Number.isFinite(userId) || userId <= 0) return res.status(401).json({ error: 'Utilisateur non authentifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });

    const plans = Array.isArray(readJSONFile(PROMOTION_SAVINGS_FILE)) ? readJSONFile(PROMOTION_SAVINGS_FILE) : [];
    const myPlans = plans.filter((plan) => plan && parseInt(plan.userId, 10) === userId);
    const payments = Array.isArray(readJSONFile(PROMOTION_SAVINGS_PAYMENTS_FILE)) ? readJSONFile(PROMOTION_SAVINGS_PAYMENTS_FILE) : [];
    const promotions = Array.isArray(readJSONFile(PROMOTIONS_FILE)) ? readJSONFile(PROMOTIONS_FILE) : [];
    const products = Array.isArray(readJSONFile(PRODUCTS_FILE)) ? readJSONFile(PRODUCTS_FILE) : [];

    const promoById = new Map(promotions.map((p) => [parseInt(p && p.id, 10), p]));
    const productById = new Map(products.map((p) => [parseInt(p && p.id, 10), p]));

    const items = myPlans.map((plan) => {
      const view = buildPromotionSavingsPlanView(plan, payments);
      const contributions = Array.isArray(view.contributions) ? view.contributions : [];
      const promo = promoById.get(parseInt((plan && plan.promotionId) != null ? plan.promotionId : view.promotionId, 10));
      const prod = promo ? (productById.get(parseInt(promo.productId, 10)) || productById.get(parseInt(promo.id, 10))) : null;
      const productName = (promo && (promo.name || promo.title)) ? String(promo.name || promo.title)
        : (plan && plan.promotionName ? String(plan.promotionName) : (view.promotionName ? String(view.promotionName) : (prod && (prod.name || prod.title) ? String(prod.name || prod.title) : null)));
      const productImage = (promo && (promo.image || promo.imageUrl)) ? String(promo.image || promo.imageUrl)
        : (prod && (prod.image || prod.imageUrl) ? String(prod.image || prod.imageUrl) : null);
      const targetAmount = Number.isFinite(Number(view.targetAmount)) ? Number(view.targetAmount) : null;
      const collectedAmount = Number.isFinite(Number(view.collectedAmount)) ? Number(view.collectedAmount) : null;
      const progressPercent = (targetAmount != null && collectedAmount != null)
        ? Math.min(100, Math.max(0, targetAmount > 0 ? (collectedAmount / targetAmount) * 100 : 0))
        : (Number.isFinite(Number(view.progress)) ? Math.min(100, Math.max(0, Number(view.progress) * 100)) : null);
      let lastContributionAt = null;
      contributions.forEach((c) => {
        const d = c && (c.confirmedAt || c.createdAt || c.updatedAt);
        if (d && (!lastContributionAt || String(d) > String(lastContributionAt))) lastContributionAt = d;
      });
      return {
        planId: view.planId != null ? view.planId : (plan && plan.planId != null ? plan.planId : null),
        promotionId: (plan && plan.promotionId != null ? plan.promotionId : (view.promotionId != null ? view.promotionId : null)),
        productName,
        productImage,
        targetAmount,
        savedAmount: collectedAmount,
        collectedAmount,
        remainingAmount: Number.isFinite(Number(view.remainingAmount)) ? Number(view.remainingAmount) : null,
        progress: Number.isFinite(Number(view.progress)) ? Math.min(1, Math.max(0, Number(view.progress))) : (targetAmount != null && collectedAmount != null && targetAmount > 0 ? Math.min(1, Math.max(0, collectedAmount / targetAmount)) : null),
        progressPercent,
        contributionsCount: contributions.length,
        contributions,
        createdAt: view.createdAt || (plan && plan.createdAt) || null,
        lastContributionAt,
        status: view.status || (plan && plan.status) || null,
        finalOrderId: view.finalOrderId != null ? view.finalOrderId : (plan && plan.finalOrderId != null ? plan.finalOrderId : null),
        isComplete: view.isComplete === true || view.status === 'completed' || view.finalOrderId != null,
      };
    }).sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));

    return res.json({ items, count: items.length });
  } catch (error) {
    console.error('My savings error:', error);
    return res.status(500).json({ error: 'Server error' });
  }
});

// HEALTH CHECK
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', message: 'Djassa CI API is running', timestamp: new Date().toISOString() });
});

app.post('/api/payment/geniuspay/webhook', async (req, res) => {
  const signature = req.headers['x-webhook-signature'] || req.headers['X-Webhook-Signature'] || '';
  const timestamp = req.headers['x-webhook-timestamp'] || req.headers['X-Webhook-Timestamp'] || '';
  const secret = process.env.GENIUS_WEBHOOK_SECRET;

  if (!secret) {
    console.error('GENIUS_WEBHOOK_SECRET manquant');
    return res.sendStatus(500);
  }

  // Corps brut capturÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© par le middleware verify
  const rawBody = req.rawBody;
  if (!rawBody || rawBody.length === 0) {
    return res.sendStatus(400);
  }

  // GÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rer format signature: "t=...,v1=..." ou hex simple
  let signatureHex = signature;
  if (signature.includes('v1=')) {
    const match = signature.match(/v1=([a-f0-9]+)/i);
    signatureHex = match ? match[1] : '';
  }

  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`)
    .digest('hex');

  const sigBuf = Buffer.from(signatureHex);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return res.sendStatus(401);
  }

  // Parser APRÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¹ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â S vÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rification
  let body;
  try {
    body = JSON.parse(rawBody.toString('utf8'));
  } catch {
    return res.sendStatus(400);
  }

  const event = body.event;
  const metadata = body.data?.metadata || {};
  const orderId = metadata.order_id;
  const paymentType = metadata.payment_type; // 'order' | 'seller_certification' | 'team_contribution' | 'promotion_savings_contribution'
  const contributionId = metadata.contribution_id;
  const webhookReference =
    (body.data && (body.data.reference || body.data.payment_reference || body.data.transaction_reference)) ||
    body.reference ||
    metadata.reference ||
    null;

  // ClÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© de dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©duplication dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rivÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e (pas d'event_id natif dans le code actuel)
  let dedupKey;
  if (paymentType === 'team_contribution') {
    dedupKey = `${event}:team_contribution:${String(contributionId || 'unknown')}:${String(webhookReference || 'noref')}`;
  } else if (paymentType === 'promotion_savings_contribution') {
    const scid = metadata.contribution_id;
    dedupKey = `${event}:promotion_savings_contribution:${String(scid || 'unknown')}:${String(webhookReference || 'noref')}`;
  } else if (paymentType === 'seller_certification') {
    dedupKey = `${event}:seller_certification:${String(metadata.user_id || 'unknown')}:${String(webhookReference || 'noref')}`;
  } else {
    dedupKey = `${event}:${paymentType || 'order'}:${orderId || metadata.user_id || 'unknown'}`;
  }

  // Verrou en mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©moire (instance unique)
  if (processingKeys.has(dedupKey)) {
    return res.sendStatus(200);
  }

  // Registre persistant
  const events = readJSONFile(WEBHOOK_EVENTS_FILE);
  const existing = Array.isArray(events) ? events.find((e) => e.key === dedupKey) : null;
  if (existing && existing.status === 'processed') {
    return res.sendStatus(200);
  }

  // processing frais (< 5 min): 200 sans retraiter pour ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©viter une double exÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cution cross-instance
  // (limite JSON/multi-instance Render: pas de verrou distribuÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©). Un ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chec est marquÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© 'failed' (retriable).
  const STALE_MS = 5 * 60 * 1000;
  if (existing && existing.status === 'processing' && Date.now() - (existing.updatedAt || 0) < STALE_MS) {
    return res.sendStatus(200);
  }

  processingKeys.add(dedupKey);

  try {
    // Marquer processing
    const idx = events.findIndex((e) => e.key === dedupKey);
    const record = { key: dedupKey, status: 'processing', updatedAt: Date.now() };
    if (idx !== -1) events[idx] = record; else events.push(record);
    writeJSONFile(WEBHOOK_EVENTS_FILE, events);

    // 0) Paiements des contributions ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe (PHASE D2) ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â pas de commande finale ici
    if (paymentType === 'team_contribution') {
      const teamIdMeta = parseInt(metadata.team_id, 10);
      const participantIdMeta = parseInt(metadata.participant_id, 10);
      const contributionIdMeta = parseInt(contributionId, 10);
      const refStr = typeof webhookReference === 'string' ? webhookReference.trim() : '';

      // ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°vÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nement doit indiquer succÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s ou ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chec de paiement
      const isSuccess = event === 'payment.success';
      const isFailure = event === 'payment.failed' || event === 'payment.failure' || event === 'payment.cancelled';
      if (!isSuccess && !isFailure) {
        // ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©vÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nement non pertinent: marquer processed sans effet
      } else if (!teamIdMeta || !participantIdMeta || !contributionIdMeta || !refStr) {
        console.warn('Team contribution webhook: identifiants/rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©fÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence manquants');
      } else {
        const payments = readJSONFile(TEAM_PAYMENTS_FILE);
        const allPayments = Array.isArray(payments) ? payments : [];
        const pIdx = allPayments.findIndex((p) => parseInt(p && p.paymentId, 10) === contributionIdMeta);
        if (pIdx === -1) {
          console.warn('Team contribution webhook: contribution introuvable', contributionIdMeta);
        } else {
          const contribution = allPayments[pIdx];

          // VÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifications strictes: mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªme contribution, bonne ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe/participant, rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©fÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence exacte
          const sameTeam = parseInt(contribution.teamId, 10) === teamIdMeta;
          const sameParticipant = parseInt(contribution.participantId, 10) === participantIdMeta;
          const sameRef = typeof contribution.transactionReference === 'string' && contribution.transactionReference === refStr;

          // Montant confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© doit correspondre exactement au montant enregistrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© (si fourni par GeniusPay)
          const webhookAmountRaw = body.data && (body.data.amount ?? body.data.paid_amount ?? (body.data.payment && body.data.payment.amount));
          const webhookAmount = webhookAmountRaw != null ? Number(webhookAmountRaw) : null;
          const recordedAmount = Number(contribution.amount);
          const amountOk = webhookAmount == null ? true : (Number.isFinite(webhookAmount) && Number.isFinite(recordedAmount) && webhookAmount === recordedAmount);

          // CohÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe
          const teams = readJSONFile(TEAM_PURCHASES_FILE);
          const tIdx = Array.isArray(teams) ? teams.findIndex((t) => parseInt(t.teamId, 10) === teamIdMeta) : -1;
          const team = tIdx !== -1 ? teams[tIdx] : null;
          const teamMatches = team && parseInt(team.teamId, 10) === parseInt(contribution.teamId, 10) && Number(team.beneficiaryId) === Number(team.creatorId);

          if (!sameTeam || !sameParticipant || !sameRef || !amountOk || !teamMatches) {
            console.warn('Team contribution webhook: donnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es incohÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rentes, confirmation refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', {
              contributionId: contributionIdMeta,
              sameTeam,
              sameParticipant,
              sameRef,
              amountOk,
            });
          } else {
            const nowIso = new Date().toISOString();
            if (isSuccess) {
              // Idempotence: contribution dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e => ne jamais recompter
              if (contribution.paymentStatus !== 'confirmed') {
                // Ne confirmer que si ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tat compatible (initializing/pending)
                if (contribution.paymentStatus === 'initializing' || contribution.paymentStatus === 'pending') {
                  allPayments[pIdx] = {
                    ...contribution,
                    paymentStatus: 'confirmed',
                    confirmedAt: nowIso,
                    updatedAt: nowIso,
                    transactionReference: contribution.transactionReference, // conserver
                  };
                  const _wTeamPay = await writeJSONFile(TEAM_PAYMENTS_FILE, allPayments);
                  if (_wTeamPay === false) throw new Error('team_contribution_payment_write_error');
                  // FCM (best-effort, transition rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©elle -> confirmed uniquement): participant + crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur.
                  let _partU = null;
                  let _creU = null;
                  try {
                    const _teamUsers = readJSONFile(USERS_FILE) || [];
                    _partU = _teamUsers.find((u)=>parseInt(u&&u.id,10)===parseInt(contribution.participantId,10));
                    _creU = team ? _teamUsers.find((u)=>parseInt(u&&u.id,10)===parseInt(team.creatorId,10)) : null;
                    if (_partU && _partU.fcmToken) sendFcmToToken(_partU.fcmToken,{title:"Contribution confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e",body:"Votre contribution a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.",type:"team_contribution_confirmed",data:{teamId:String(teamIdMeta),contributionId:String(contribution.paymentId||contributionIdMeta)}}).catch(()=>{});
                    if (_creU && _creU.fcmToken && parseInt(_creU.id,10)!==parseInt(_partU&&_partU.id,10)) sendFcmToToken(_creU.fcmToken,{title:"Contribution confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e",body:"Une contribution a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e dans votre ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe.",type:"team_contribution_confirmed",data:{teamId:String(teamIdMeta),contributionId:String(contribution.paymentId||contributionIdMeta)}}).catch(()=>{});
                  } catch (_) {}

                  // Notifications persistantes
                  if (_partU) {
                    await createNotification(_partU.id, 'team_contribution_confirmed', 'Contribution confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', `Votre contribution de ${contribution.amount.toLocaleString()} FCFA pour l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe #${teamIdMeta} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.`, { teamId: teamIdMeta, contributionId: contribution.paymentId || contributionIdMeta, amount: contribution.amount }, `team_contribution:${teamIdMeta}:${contribution.paymentId || contributionIdMeta}:confirmed`);
                  }
                  if (_creU && _creU.id !== _partU?.id) {
                    await createNotification(_creU.id, 'team_contribution_confirmed', 'Nouvelle contribution confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', `Une contribution de ${contribution.amount.toLocaleString()} FCFA a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e dans votre ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe #${teamIdMeta}.`, { teamId: teamIdMeta, contributionId: contribution.paymentId || contributionIdMeta, amount: contribution.amount }, `team_contribution:${teamIdMeta}:${contribution.paymentId || contributionIdMeta}:confirmed:creator`);
                  }

                  // Recalculer collectedAmount UNIQUEMENT depuis contributions confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es (mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©moire, ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©vite race lecture/ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©criture async)
                  const confirmedSum = allPayments
                    .filter((p) => p && parseInt(p.teamId, 10) === teamIdMeta && p.paymentStatus === 'confirmed')
                    .reduce((sum, p) => sum + (Number(p.amount) || 0), 0);
                  const teamsAfter = readJSONFile(TEAM_PURCHASES_FILE);
                  const taIdx = Array.isArray(teamsAfter) ? teamsAfter.findIndex((t) => parseInt(t.teamId, 10) === teamIdMeta) : -1;
                  if (taIdx !== -1) {
                    teamsAfter[taIdx] = { ...teamsAfter[taIdx], collectedAmount: confirmedSum };
                    const _wTeam = await writeJSONFile(TEAM_PURCHASES_FILE, teamsAfter);
                    if (_wTeam === false) throw new Error('team_contribution_team_write_error');
                    // Finalisation idempotente aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s confirmation (ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©critures critiques awaitÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es) :
                    // - l'erreur remonte au webhook => HTTP 500 (jamais processed) => retry/reprise possible ;
                    // - une contribution dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e n'est jamais rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©initialisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.
                    await tryFinalizeTeamPurchase(teamIdMeta);
                  }
                } else {
                  console.warn('Team contribution webhook: ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tat non confirmable', contribution.paymentStatus);
                }
              }
            } else if (isFailure) {
              // Ne pas invalider une contribution dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e
              if (contribution.paymentStatus !== 'confirmed') {
                if (contribution.paymentStatus === 'initializing' || contribution.paymentStatus === 'pending') {
                  allPayments[pIdx] = {
                    ...contribution,
                    paymentStatus: 'failed',
                    failedAt: nowIso,
                    updatedAt: nowIso,
                    failureReason: 'provider_failed',
                  };
                  const _wTeamPayFail = await writeJSONFile(TEAM_PAYMENTS_FILE, allPayments);
                  if (_wTeamPayFail === false) throw new Error('team_contribution_payment_write_error');
                  // FCM (best-effort, transition rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©elle -> failed uniquement, jamais si confirmed): participant.
                  try {
                    const _partU = (readJSONFile(USERS_FILE) || []).find((u)=>parseInt(u&&u.id,10)===parseInt(contribution.participantId,10));
                    if (_partU && _partU.fcmToken) sendFcmToToken(_partU.fcmToken,{title:"Contribution ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e",body:"Votre paiement n'a pas ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.",type:"team_contribution_failed",data:{teamId:String(teamIdMeta),contributionId:String(contribution.paymentId||contributionIdMeta)}}).catch(()=>{});
                  } catch (_) {}

                  // Notification persistante
                  const _partU2 = (readJSONFile(USERS_FILE) || []).find((u)=>parseInt(u&&u.id,10)===parseInt(contribution.participantId,10));
                  if (_partU2) {
                    try {
                      await createNotification(_partU2.id, 'team_contribution_failed', 'Contribution ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', `Le paiement de votre contribution de ${contribution.amount.toLocaleString()} FCFA pour l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe #${teamIdMeta} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.`, { teamId: teamIdMeta, contributionId: contribution.paymentId || contributionIdMeta, amount: contribution.amount }, `team_contribution:${teamIdMeta}:${contribution.paymentId || contributionIdMeta}:failed`);
                    } catch (notifError) {
                      console.error('Persistent notification error (team_contribution_failed):', notifError && notifError.message ? notifError.message : 'error');
                    }
                  }

                  // RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servation libÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e (n'est plus pending/initializing). collectedAmount reste basÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© sur confirmed uniquement.
                }
              }
            }
          }
        }
      }

      // Reprise idempotente (sans nouveau paiement) : contribution dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  'confirmed' mais ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe
      // financÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e/non finalisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e (ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chec finalisation prÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©dent, webhook processed, etc.). Aucun
      // changement de statut de paiement, aucune demande de paiement.
      if (isSuccess && teamIdMeta && contributionIdMeta) {
        const _pf = readJSONFile(TEAM_PAYMENTS_FILE);
        const _cf = Array.isArray(_pf) ? _pf.find((p) => parseInt(p && p.paymentId, 10) === contributionIdMeta) : null;
        if (_cf && _cf.paymentStatus === 'confirmed') {
          await tryFinalizeTeamPurchase(teamIdMeta); // idempotent : no-op si non financÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e/dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  finalisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e ; throw sur ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chec ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©criture critique => 500 retriable
        }
      }
    }

    // 0b) Paiements "Acheter petit a petit" (promotion_savings_contribution) ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â isole, sans impact sur team/order/certif
    // C1: lecture sure (loadPromotionSavingsFileSafe). C2: modifs critiques serialisees (runPromotionSavingsSerialized), pas d'appel imbrique (finalisation hors file). C4: ecriture critique -> throw => webhook 500 (retriable; dedup/idempotence protegent).
    if (paymentType === 'promotion_savings_contribution') {
      const planIdMeta = normalizePositiveInt(metadata.plan_id);
      const userIdMeta = normalizePositiveInt(metadata.user_id);
      const contribIdMeta = normalizePositiveInt(metadata.contribution_id);
      const refStrS = typeof webhookReference === 'string' ? webhookReference.trim() : '';
      const isSuccessS = event === 'payment.success';
      const isFailureS = event === 'payment.failed' || event === 'payment.failure' || event === 'payment.cancelled';
      if (isSuccessS || isFailureS) {
        if (!planIdMeta || !userIdMeta || !contribIdMeta || !refStrS) {
          console.warn('Promotion savings webhook: identifiants/reference manquants');
        } else {
          const webhookAmountRawS = body.data && (body.data.amount ?? body.data.paid_amount ?? (body.data.payment && body.data.payment.amount));
          const webhookAmountS = webhookAmountRawS != null ? Number(webhookAmountRawS) : null;
          let savingsFinalizeTarget = null;
await runPromotionSavingsSerialized(async () => {
            try {
              const paysL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_PAYMENTS_FILE);
              const plansL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_FILE);
              if (!paysL.ok || !plansL.ok) { console.error('Promotion savings webhook: stockage illisible/corrompu, confirmation refusee', paysL.error, plansL.error); throw new Error('savings_storage_unreadable'); }
              const allSP = paysL.data;
              const plansS = plansL.data;
              const spIdx = allSP.findIndex((p) => parseInt(p && p.paymentId, 10) === contribIdMeta);
              if (spIdx === -1) { console.warn('Promotion savings webhook: contribution introuvable', contribIdMeta); return; }
              const contrib = allSP[spIdx];
              const samePlan = parseInt(contrib.planId, 10) === planIdMeta;
              const sameUser = parseInt(contrib.userId, 10) === userIdMeta;
              const sameRef = typeof contrib.transactionReference === 'string' && contrib.transactionReference === refStrS;
              const recordedAmountS = Number(contrib.amount);
              const amountOkS = webhookAmountS == null ? true : (Number.isFinite(webhookAmountS) && Number.isFinite(recordedAmountS) && webhookAmountS === recordedAmountS);
              const planSIdx = plansS.findIndex((p) => parseInt(p && p.planId, 10) === planIdMeta);
              const planS = planSIdx !== -1 ? plansS[planSIdx] : null;
              const planMatches = planS && parseInt(planS.planId, 10) === parseInt(contrib.planId, 10) && parseInt(planS.userId, 10) === parseInt(contrib.userId, 10);
              if (!samePlan || !sameUser || !sameRef || !amountOkS || !planMatches) {
                console.warn('Promotion savings webhook: donnees incoherentes, confirmation refusee', { contribIdMeta, samePlan, sameUser, sameRef, amountOkS });
                return;
              }
              const nowIsoS = new Date().toISOString();
              if (isSuccessS) {
                if (contrib.paymentStatus === 'confirmed') return; // idempotent
                if (contrib.paymentStatus === 'initializing' || contrib.paymentStatus === 'pending') {
                  allSP[spIdx] = { ...contrib, paymentStatus: 'confirmed', confirmedAt: nowIsoS, updatedAt: nowIsoS, transactionReference: contrib.transactionReference };
                  fs.writeFileSync(PROMOTION_SAVINGS_PAYMENTS_FILE, JSON.stringify(allSP, null, 2), 'utf8');
                  // FCM (best-effort, transition rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©elle -> confirmed): propriÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©taire.
                  try {
                    const _ownerU = (readJSONFile(USERS_FILE) || []).find((u)=>parseInt(u&&u.id,10)===userIdMeta);
                    if (_ownerU && _ownerU.fcmToken) sendFcmToToken(_ownerU.fcmToken,{title:"Versement confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©",body:"Votre versement a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.",type:"savings_contribution_confirmed",data:{planId:String(planIdMeta),contributionId:String(contribIdMeta)}}).catch(()=>{});
                  } catch (_) {}

                  // Notification persistante
                  const _ownerU2 = (readJSONFile(USERS_FILE) || []).find((u)=>parseInt(u&&u.id,10)===userIdMeta);
                  if (_ownerU2) {
                    try {
                      await createNotification(_ownerU2.id, 'savings_contribution_confirmed', 'Versement confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©', `Votre versement de ${contrib.amount.toLocaleString()} FCFA pour votre objectif d'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©pargne #${planIdMeta} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.`, { planId: planIdMeta, contributionId: contribIdMeta, amount: contrib.amount }, `savings_contribution:${planIdMeta}:${contribIdMeta}:confirmed`);
                    } catch (notifError) {
                      console.error('Persistent notification error (savings_contribution_confirmed):', notifError && notifError.message ? notifError.message : 'error');
                    }
                  }

                  const confirmedSumS = roundMoney2(allSP
                    .filter((p) => p && parseInt(p.planId, 10) === planIdMeta && p.paymentStatus === 'confirmed')
                    .reduce((sum, p) => sum + (Number(p.amount) || 0), 0));
                  const paIdx = plansS.findIndex((p) => parseInt(p && p.planId, 10) === planIdMeta);
                  if (paIdx !== -1) {
                    const targetS = roundMoney2(Number(plansS[paIdx].targetAmount || 0));
                    const remainingS = roundMoney2(Math.max(0, targetS - confirmedSumS));
                    plansS[paIdx] = { ...plansS[paIdx], collectedAmount: confirmedSumS, remainingAmount: remainingS, updatedAt: nowIsoS };
                    fs.writeFileSync(PROMOTION_SAVINGS_FILE, JSON.stringify(plansS, null, 2), 'utf8');
                    if (targetS > 0 && confirmedSumS >= targetS) savingsFinalizeTarget = planIdMeta; // finalisation hors file (evite imbriquation)
                  }
                }
              } else if (isFailureS) {
                if (contrib.paymentStatus !== 'confirmed') {
                  if (contrib.paymentStatus === 'initializing' || contrib.paymentStatus === 'pending') {
                    allSP[spIdx] = { ...contrib, paymentStatus: 'failed', failedAt: nowIsoS, updatedAt: nowIsoS, failureReason: 'provider_failed' };
                    fs.writeFileSync(PROMOTION_SAVINGS_PAYMENTS_FILE, JSON.stringify(allSP, null, 2), 'utf8');
                    // FCM (best-effort, transition rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©elle -> failed, jamais si confirmed): propriÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©taire.
                    try {
                      const _ownerUF = (readJSONFile(USERS_FILE) || []).find((u)=>parseInt(u&&u.id,10)===userIdMeta);
                      if (_ownerUF && _ownerUF.fcmToken) sendFcmToToken(_ownerUF.fcmToken,{title:"Versement echoue",body:"Votre paiement n'a pas ete confirme.",type:"savings_contribution_failed",data:{planId:String(planIdMeta),contributionId:String(contribIdMeta)}}).catch(()=>{});
                    } catch (_) {}

                    // Notification persistante
                    const _ownerUF2 = (readJSONFile(USERS_FILE) || []).find((u)=>parseInt(u&&u.id,10)===userIdMeta);
                    if (_ownerUF2) {
                      try {
                        await createNotification(_ownerUF2.id, 'savings_contribution_failed', 'Versement ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©', `Le paiement de votre versement de ${contrib.amount.toLocaleString()} FCFA pour votre objectif d'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©pargne #${planIdMeta} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.`, { planId: planIdMeta, contributionId: contribIdMeta, amount: contrib.amount }, `savings_contribution:${planIdMeta}:${contribIdMeta}:failed`);
                      } catch (notifError) {
                        console.error('Persistent notification error (savings_contribution_failed):', notifError && notifError.message ? notifError.message : 'error');
                      }
                    }
                  }
                }
              }
            } catch (e) {
              if (e && e.message === 'savings_storage_unreadable') throw e;
              if (e && typeof e.message === 'string' && e.message.indexOf('savings_') === 0) throw e; // ecriture critique -> webhook 500 retriable
              console.error('Promotion savings webhook serialized error:', e && e.message ? e.message : e);
              throw e;
            }
          });
          if (savingsFinalizeTarget) {
            // Finalisation HORS runPromotionSavingsSerialized (evite deadlock/imbriquation). Erreur de finalisation -> throw => webhook 500 retriable; la contribution reste confirmed (idempotence/dedup protegent).
            const fin = await tryFinalizePromotionSavingsPlan(savingsFinalizeTarget);
            if (fin && fin.reason === 'savings_storage_unreadable') throw new Error('savings_storage_unreadable');
            if (fin && fin.ok === false && typeof fin.reason === 'string' && fin.reason.indexOf('savings_') === 0) {
              console.error('Promotion savings finalize after webhook returned critical failure:', fin.reason);
              throw new Error(fin.reason);
            }
          }
        }
      }
    }

    // 1) Paiements des commandes
    const orders = readJSONFile(ORDERS_FILE);
    const index = orders.findIndex((o) => o.id == orderId);

    if (index !== -1) {
      const oldStatut = orders[index].statut;

      // Idempotence mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tier : ne pas rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©appliquer si dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  dans l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tat cible
      if (event === 'payment.success' && orders[index].statut !== 'payÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e') {
        orders[index].statut = 'payÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e';
        io.emit('payment_update', { orderId, status: 'payÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
      }
      if (event === 'payment.failed' && orders[index].statut !== 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e') {
        orders[index].statut = 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e';
        io.emit('payment_update', { orderId, status: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
      }

      writeJSONFile(ORDERS_FILE, orders);

      // Toujours tenter de crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©er la notification persistante (dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©duplication par sourceEventId)
      const buyerId = orders[index].utilisateurId;
      const users = readJSONFile(USERS_FILE);
      const buyer = users.find((u) => u.id == buyerId);

      if (buyer) {
        const orderNumber = orders[index].id;
        const notifications = readJSONFile(NOTIFICATIONS_FILE);
        if (event === 'payment.success') {
          if (buyer.fcmToken) {
            sendFcmToToken(buyer.fcmToken, {
              title: 'Paiement confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©',
              body: `Votre commande #${orderNumber} est payÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e !`,
              type: 'payment_confirmed',
              data: { orderId: String(orders[index].id) },
            }).catch(() => {});
          }
          // Notification persistante
          try {
            await createNotification(buyerId, 'payment_confirmed', 'Paiement confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© !', `Votre paiement de ${orders[index].total.toLocaleString()} FCFA pour la commande #${orderNumber} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© validÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© avec succÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s.`, { orderId: orders[index].id, amount: orders[index].total }, `payment:order:${orderNumber}:success`, notifications);
          } catch (notifError) {
            console.error('Persistent notification error (payment_confirmed):', notifError && notifError.message ? notifError.message : 'error');
          }
        } else if (event === 'payment.failed') {
          if (buyer.fcmToken) {
            sendFcmToToken(buyer.fcmToken, {
              title: 'Paiement ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©',
              body: `Votre commande #${orderNumber} n'a pas pu ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªtre rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©glÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.`,
              type: 'payment_failed',
              data: { orderId: String(orders[index].id) },
            }).catch(() => {});
          }
          // Notification persistante
          try {
            await createNotification(buyerId, 'payment_failed', 'Paiement ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©', `Le paiement de votre commande #${orderNumber} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.`, { orderId: orders[index].id }, `payment:order:${orderNumber}:failed`, notifications);
          } catch (notifError) {
            console.error('Persistent notification error (payment_failed):', notifError && notifError.message ? notifError.message : 'error');
          }
        }
      }
    }

    // 2) Paiement certification vendeur
    if (paymentType === 'seller_certification' && event === 'payment.success') {
      const certificationUserId = metadata.user_id;
      if (certificationUserId) {
        const users = readJSONFile(USERS_FILE);
        const userIndex = users.findIndex((u) => u.id == certificationUserId);
        if (userIndex !== -1) {
          const now = new Date();
          const alreadyActive =
            users[userIndex].sellerVerified === true &&
            users[userIndex].sellerVerifiedUntil &&
            new Date(users[userIndex].sellerVerifiedUntil).getTime() > now.getTime();

          if (!alreadyActive) {
            const until = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);
            users[userIndex] = {
              ...users[userIndex],
              sellerVerified: true,
              sellerVerifiedAt: now.toISOString(),
              sellerVerifiedUntil: until.toISOString(),
              sellerSubscriptionAmountFcfa: MONTHLY_SUBSCRIPTION_FCFA,
            };
            writeJSONFile(USERS_FILE, users);

            const seller = users[userIndex];
            if (seller && seller.fcmToken) {
              sendFcmToToken(seller.fcmToken, {
                title: 'Boutique certifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e',
                body: 'Votre certification vendeur est activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour 30 jours.',
                type: 'seller_certified',
                data: {
                  userId: String(seller.id),
                  sellerVerifiedUntil: until.toISOString(),
                },
              }).catch(() => {});
            }

            // Notification persistante - sourceEventId stable basÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© sur user_id + webhookReference
            if (seller) {
              const notifications = readJSONFile(NOTIFICATIONS_FILE);
              const certSourceEventId = `seller_certified:${seller.id}:${webhookReference || 'noref'}`;
              try {
                await createNotification(seller.id, 'seller_certified', 'Boutique certifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e !', 'Votre certification vendeur est activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour 30 jours.', { sellerVerifiedUntil: until.toISOString() }, certSourceEventId, notifications);
              } catch (notifError) {
                console.error('Persistent notification error (seller_certified webhook):', notifError && notifError.message ? notifError.message : 'error');
              }
            }
          }
        }
      }
    }

    // Marquer processed uniquement aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s succÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s
    const finalEvents = readJSONFile(WEBHOOK_EVENTS_FILE);
    const fi = finalEvents.findIndex((e) => e.key === dedupKey);
    const finalRecord = { key: dedupKey, status: 'processed', updatedAt: Date.now() };
    if (fi !== -1) finalEvents[fi] = finalRecord; else finalEvents.push(finalRecord);
    writeJSONFile(WEBHOOK_EVENTS_FILE, finalEvents);

    res.sendStatus(200);
  } catch (err) {
    console.error('Webhook processing error:', err && err.message ? err.message : err);
    // Ne JAMAIS marquer processed sur erreur. Marquer 'failed' (retriable) pour ne pas laisser
    // un 'processing' qui serait acquittÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© en 200 pendant la fenÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªtre stale.
    try {
      const errEvents = readJSONFile(WEBHOOK_EVENTS_FILE);
      const arrErr = Array.isArray(errEvents) ? errEvents : [];
      const ei = arrErr.findIndex((e) => e && e.key === dedupKey);
      // Ne jamais rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©trograder un ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©vÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nement dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  'processed' en 'failed' (protection registre).
      // Ne constitue PAS un verrou distribuÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© cross-instance (JSON/multi-instance Render).
      if (ei !== -1 && arrErr[ei] && arrErr[ei].status === 'processed') {
        // no-op: conserver 'processed'
      } else {
        const errRecord = { key: dedupKey, status: 'failed', updatedAt: Date.now() };
        if (ei !== -1) arrErr[ei] = { ...arrErr[ei], ...errRecord }; else arrErr.push(errRecord);
        writeJSONFile(WEBHOOK_EVENTS_FILE, arrErr);
      }
    } catch (_) {}
    res.sendStatus(500);
  } finally {
    processingKeys.delete(dedupKey);
  }
});

// START EXTRA ROUTES
app.get('/api/admin/audit-log', authenticateToken, requireAdmin, (req, res) => {
  try {
    const log = readAuditLog();
    const limit = Math.min(parseInt(req.query.limit) || 50, 200);
    const offset = parseInt(req.query.offset) || 0;
    const events = log.events.slice().sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    const page = events.slice(offset, offset + limit);
    res.json({ version: log.version, total: events.length, limit, offset, events: page });
  } catch (error) {
    console.error('Audit log read error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});
app.put('/api/orders/:id/pay-vendor', authenticateToken, async (req, res) => {
  const orderId = parseInt(req.params.id);
  const orders = readJSONFile(ORDERS_FILE);
  const orderIndex = orders.findIndex((o) => o.id === orderId);

  if (orderIndex === -1) {
    return res.status(404).json({ message: 'Commande non trouvÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
  }

  orders[orderIndex].statutVendeur = 'paye_vendeur';
  writeJSONFile(ORDERS_FILE, orders);

  // Notification persistante pour le vendeur - paiement au vendeur confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©
  const order = orders[orderIndex];
  const products = readJSONFile(PRODUCTS_FILE);
  const sellerIds = new Set();
  order.articles.forEach((article) => {
    const product = products.find((p) => p.id === article.product?.id || p.id === article.id);
    if (product && product.vendeur) {
      sellerIds.add(parseInt(product.vendeur, 10));
    }
  });
  const users = readJSONFile(USERS_FILE);
  for (const sellerId of sellerIds) {
    const seller = users.find((u) => parseInt(u.id, 10) === sellerId);
    if (seller) {
      try {
        await createNotification(sellerId, 'order_vendor_paid', 'Paiement vendeur reÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§u', `Le paiement pour votre commande #${orderId} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© reÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§u.`, { orderId, total: order.total }, `order_vendor_paid:${orderId}:${sellerId}`);
      } catch (notifError) {
        console.error('Persistent notification error (order_vendor_paid):', notifError && notifError.message ? notifError.message : 'error');
      }
    }
  }

  res.json({ message: 'Vendeur payÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©', order: orders[orderIndex] });
});

app.put('/api/orders/:id/deliver', authenticateToken, async (req, res) => {
  try {
    const orderId = parseInt(req.params.id);
    const orders = readJSONFile(ORDERS_FILE);
    const orderIndex = orders.findIndex((o) => o.id === orderId);

    if (orderIndex === -1) {
      return res.status(404).json({ error: 'Commande non trouvÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
    }

    const order = orders[orderIndex];

    const products = readJSONFile(PRODUCTS_FILE);

    const ownsOrder = order.articles.some((article) => {
      const product = products.find((p) => p.id === article.product?.id || p.id === article.id);
      return product && product.vendeur === req.user.id;
    });

    if (!ownsOrder) {
      return res.status(403).json({ error: 'Vous ne pouvez livrer que vos propres commandes' });
    }

    if (order.statut !== 'payÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e') {
      return res.status(400).json({ error: 'La commande doit ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªtre payÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e avant livraison' });
    }

    order.statut = 'livree';
    writeJSONFile(ORDERS_FILE, orders);

    // Notification persistante pour l'acheteur - commande marquÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e comme livrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e
    const buyerId = order.utilisateurId;
    const users = readJSONFile(USERS_FILE);
    const buyer = users.find((u) => u.id == buyerId);
    if (buyer) {
      try {
        await createNotification(buyerId, 'delivery_marked', 'Commande livrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', `Votre commande #${orderId} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© marquÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e comme livrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e par le vendeur.`, { orderId, statut: 'livree' }, `delivery_marked:${orderId}`);
      } catch (notifError) {
        console.error('Persistent notification error (delivery_marked):', notifError && notifError.message ? notifError.message : 'error');
      }
    }

    res.json({ message: 'Commande marquÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e comme livrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', order });
  } catch (error) {
    console.error('Deliver order error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/payment/geniuspay/init', authenticateToken, async (req, res) => {
  try {
    const { amount, phone, orderId, name } = req.body;

    const payload = {
      amount: Number(amount),
      description: `Commande ${orderId}`,
      customer: {
        name: name,
        phone: phone.startsWith('+') ? phone : `+225${phone}`,
      },
      metadata: { order_id: String(orderId) },
    };

    console.log('ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¸ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¹Ãƒâ€¦Ã¢â‚¬Å“ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â° GeniusPay payload:', payload);

    const response = await fetch('https://geniuspay.ci/api/v1/merchant/payments', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': GENIUSPAY_API_KEY,
        'X-API-Secret': GENIUSPAY_SECRET_KEY,
      },
      body: JSON.stringify(payload),
    });

    const data = await response.json();

    console.log('ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¸ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¹Ãƒâ€¦Ã¢â‚¬Å“ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â° GeniusPay response:', data);

    if (!response.ok || !data.success) {
      return res.status(400).json({ success: false, error: data });
    }

    return res.json({
      success: true,
      checkout_url: data.data.checkout_url,
      reference: data.data.reference,
    });
  } catch (error) {
    console.error('GeniusPay error:', error);
    res.status(500).json({ error: 'Payment init failed' });
  }
});

// ---- Seller certification auto-expiration job (runs periodically) ----
// Important: this is a lightweight JSON-file update to ensure sellerVerified
// is automatically set to false after sellerVerifiedUntil expires.
// Runs every 10 minutes. Envoie aussi un rappel J-1 avant expiration.
const SELLER_VERIFICATION_CRON_MS = 10 * 60 * 1000;
const REMINDER_WINDOW_MS = 24 * 60 * 60 * 1000; // ~24h avant expiration

async function autoExpireSellerVerifications() {
  try {
    const users = readJSONFile(USERS_FILE);
    if (!Array.isArray(users) || users.length === 0) return;

    let changed = false;
    const nowMs = Date.now();

    for (const u of users) {
      if (!u || !u.sellerVerifiedUntil) continue;

      const untilDate = new Date(u.sellerVerifiedUntil);
      if (Number.isNaN(untilDate.getTime())) continue;

      const untilMs = untilDate.getTime();
      const active = untilMs > nowMs;


      // Expiration automatique et notification persistante.
      if (u.sellerVerified === true && !active) {
        u.sellerVerified = false;
        changed = true;

        if (u.fcmToken && typeof u.fcmToken === 'string' && u.fcmToken.trim() !== '') {
          try {
            await sendFcmToToken(u.fcmToken, {
              title: 'Certification expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e',
              body: 'Votre certification vendeur a expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©. Renouvelez-la pour conserver votre badge.',
              type: 'seller_certification_expired',
              data: {
                sellerVerifiedUntil: u.sellerVerifiedUntil,
                userId: String(u.id),
              },
            });
          } catch (fcmError) {
            console.error(
              'FCM notification error (seller_certification_expired):',
              fcmError && fcmError.message ? fcmError.message : 'error'
            );
          }
        }

        try {
          await createNotification(
            u.id,
            'seller_certification_expired',
            'Certification expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e',
            'Votre certification vendeur a expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©. Renouvelez-la pour conserver votre badge.',
            {
              sellerVerifiedUntil: u.sellerVerifiedUntil,
              userId: String(u.id)
            },
            `seller_certification_expired:${u.id}:${u.sellerVerifiedUntil}`
          );
        } catch (notifError) {
          console.error(
            'Persistent notification error (seller_certification_expired):',
            notifError && notifError.message ? notifError.message : 'error'
          );
        }
      }

      // Rappel J-1: certification active et expirant dans les 24h.
      if (u.sellerVerified === true && active) {
        const msUntilExpiry = untilMs - nowMs;
        const alreadyReminded =
          u.certReminderSentUntil &&
          new Date(u.certReminderSentUntil).getTime() >= untilMs;

        if (msUntilExpiry > 0 && msUntilExpiry <= REMINDER_WINDOW_MS && !alreadyReminded) {
          if (u.fcmToken && typeof u.fcmToken === 'string' && u.fcmToken.trim() !== '') {
            try {
              const ok = await sendFcmToToken(u.fcmToken, {
                title: 'Votre certification expire bientÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â´t',
                body: 'Votre certification vendeur expire demain. Renouvelez-la pour conserver votre badge.',
                type: 'certification_expiring_soon',
                data: {
                  userId: String(u.id),
                  sellerVerifiedUntil: u.sellerVerifiedUntil,
                },
              });
              // Marquer comme envoyÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© uniquement si Firebase a acceptÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.
              if (ok) {
                u.certReminderSentUntil = u.sellerVerifiedUntil;
                changed = true;
              }
            } catch (e) {
              // ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°chec d'envoi: on ne marque pas, nouvelle tentative au prochain cycle.
              console.error(`Rappel certification ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© user ${u.id}:`, e.message || e);
            }
          }
          try {
            await createNotification(
              u.id,
              'certification_expiring_soon',
              'Certification bientÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â´t expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e',
              'Votre certification vendeur expire bientÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â´t. Renouvelez-la pour conserver votre badge.',
              { sellerVerifiedUntil: u.sellerVerifiedUntil, userId: String(u.id) },
              `certification_expiring_soon:${u.id}:${u.sellerVerifiedUntil}`
            );
          } catch (notifError) {
            console.error('Persistent notification error (certification_expiring_soon):', notifError && notifError.message ? notifError.message : 'error');
          }
        }
      }
    }

    if (changed) {
      writeJSONFile(USERS_FILE, users);
      console.log('ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚ÂÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³ Auto-expire/reminder seller verifications (users.json updated)');
    }
  } catch (e) {
    console.error('Auto-expire seller verifications failed:', e);
  }
}

// Start immediately and then periodically.
autoExpireSellerVerifications();
setInterval(autoExpireSellerVerifications, SELLER_VERIFICATION_CRON_MS);

// ===== TEAM PURCHASES (ACHAT EN ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°QUIPE) ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â PHASE B (crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ation/consultation) =====
// Helpers additifs, sans impact sur les flux existants.
const TEAM_MAX_PARTICIPANTS = 10;
const TEAM_DURATION_DAYS = 15;

function computePromotionTargetAmountServer(promotion) {
  if (!promotion) return null;

  const discount = Number(promotion.discountPercent || 0);
  if (!Number.isFinite(discount) || discount < 0 || discount > 100) {
    return null;
  }

  if (promotion.discountedPrice != null) {
    const discounted = Number(promotion.discountedPrice);
    if (Number.isFinite(discounted) && discounted > 0) {
      return discounted;
    }
    return null;
  }

  const price = Number(promotion.price);
  if (!Number.isFinite(price) || price <= 0) {
    return null;
  }

  if (discount > 0) {
    const computed = price * (1 - discount / 100);
    if (Number.isFinite(computed) && computed > 0) {
      return computed;
    }
    return null;
  }

  return price;
}

function generateTeamInvitationCode(existingCodes) {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const maxAttempts = 50;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    let code = 'TEAM-';
    for (let i = 0; i < 6; i++) code += alphabet[Math.floor(Math.random() * alphabet.length)];
    if (!existingCodes.has(code)) return code;
  }
  throw new Error('Impossible de gÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rer un code d\'invitation unique');
}

function isTeamExpired(team) {
  if (!team || !team.expiresAt) return true;
  const t = new Date(team.expiresAt).getTime();
  return Number.isNaN(t) || t <= Date.now();
}

function effectiveTeamStatus(team) {
  if (!team) return 'unknown';
  if (team.status === 'completed') return 'completed';
  if (team.status === 'cancelled') return 'cancelled';
  if (isTeamExpired(team)) return 'expired';
  return team.status || 'open';
}

function buildTeamView(team) {
  const target = Number(team.targetAmount || 0);
  const collected = Number(team.collectedAmount || 0);
  const remaining = Math.max(0, target - collected);
  // Sommes confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es par participant (additif, lecture seule) ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â jamais pending/initializing.
  let confirmedByParticipant = Object.create(null);
  try {
    const paymentsRaw = readJSONFile(TEAM_PAYMENTS_FILE);
    const paymentsArr = Array.isArray(paymentsRaw) ? paymentsRaw : [];
    paymentsArr.forEach((p) => {
      if (!p || parseInt(p.teamId, 10) !== parseInt(team.teamId, 10)) return;
      if (p.paymentStatus !== 'confirmed') return;
      const uid = parseInt(p.participantId, 10);
      if (!Number.isFinite(uid) || uid <= 0) return;
      confirmedByParticipant[uid] = (Number(confirmedByParticipant[uid]) || 0) + (Number(p.amount) || 0);
    });
  } catch (_) {}
  const participants = Array.isArray(team.participants)
    ? team.participants.map((p) => {
        const uid = p && p.userId != null ? Number(p.userId) : null;
        const paid = uid != null ? (Number(confirmedByParticipant[uid]) || 0) : 0;
        return {
          userId: uid,
          joinedAt: p && p.joinedAt ? p.joinedAt : null,
          confirmedAmountPaid: paid,
        };
      })
    : [];
  return {
    teamId: team.teamId,
    promotionId: team.promotionId,
    creatorId: team.creatorId,
    beneficiaryId: team.beneficiaryId,
    targetAmount: target,
    collectedAmount: collected,
    participants,
    invitationCode: team.invitationCode,
    createdAt: team.createdAt,
    expiresAt: team.expiresAt,
    status: effectiveTeamStatus(team),
    finalOrderId: team.finalOrderId != null ? team.finalOrderId : null,
    remainingAmount: remaining,
    participantsCount: participants.length,
    isComplete: target > 0 && collected >= target,
  };
}

// POST /api/teams ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©er une ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe depuis une promotion (bÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ficiaire = crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur)
app.post('/api/teams', authenticateToken, async (req, res) => {
  try {
    const promotionId = parseInt(req.body.promotionId, 10);
    if (!promotionId || Number.isNaN(promotionId)) {
      return res.status(400).json({ error: 'promotionId requis' });
    }

    const promotions = readJSONFile(PROMOTIONS_FILE);
    const promotion = promotions.find((p) => parseInt(p.id, 10) === promotionId);
    if (!promotion) {
      return res.status(404).json({ error: 'Promotion introuvable' });
    }
    if (promotion.isActive === false) {
      return res.status(400).json({ error: 'Promotion indisponible' });
    }

    const targetAmount = computePromotionTargetAmountServer(promotion);
    if (!targetAmount || Number.isNaN(targetAmount) || targetAmount <= 0) {
      return res.status(400).json({ error: 'Prix promotionnel invalide' });
    }

    const teams = readJSONFile(TEAM_PURCHASES_FILE);
    const existingCodes = new Set(teams.map((t) => t.invitationCode).filter(Boolean));
    let invitationCode;
    try {
      invitationCode = generateTeamInvitationCode(existingCodes);
    } catch (e) {
      return res.status(500).json({ error: 'Impossible de gÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rer un code d\'invitation unique' });
    }

    const now = new Date();
    const expiresAt = new Date(now.getTime() + TEAM_DURATION_DAYS * 24 * 60 * 60 * 1000);
    const creatorId = parseInt(req.user.id, 10);

    const existingTeamIds = new Set(teams.map((t) => String(t.teamId)));
    let teamId = Date.now();
    let attempts = 0;
    while (existingTeamIds.has(String(teamId)) && attempts < 20) {
      teamId = Date.now() + attempts + 1;
      attempts++;
    }
    if (existingTeamIds.has(String(teamId))) {
      return res.status(500).json({ error: 'Impossible de gÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rer un identifiant d\'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe unique' });
    }

    const team = {
      teamId,
      promotionId,
      creatorId,
      beneficiaryId: creatorId,
      targetAmount,
      collectedAmount: 0,
      participants: [{ userId: creatorId, joinedAt: now.toISOString() }],
      invitationCode,
      createdAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      status: 'open',
      finalOrderId: null,
    };

    teams.push(team);
    writeJSONFile(TEAM_PURCHASES_FILE, teams);

    // FCM (best-effort, aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s sauvegarde): ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.
    try {
      const creatorUser = (readJSONFile(USERS_FILE) || []).find((u) => parseInt(u && u.id, 10) === creatorId);
      if (creatorUser && creatorUser.fcmToken) {
        sendFcmToToken(creatorUser.fcmToken, { title: 'Equipe creee', body: 'Votre equipe d\'achat a ete creee. Partagez le code d\'invitation.', type: 'team_created', data: { teamId: String(team.teamId) } }).catch(() => {});
      }
      // Notification persistante
      if (creatorUser) {
        try {
          await createNotification(creatorUser.id, 'team_created', 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e !', `Votre ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe d'achat #${team.teamId} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e. Partagez le code d'invitation.`, { teamId: team.teamId }, `team_created:${team.teamId}`);
        } catch (notifError) {
          console.error('Persistent notification error (team_created):', notifError && notifError.message ? notifError.message : 'error');
        }
      }
    } catch (_) {}

    return res.status(201).json({ message: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', team: buildTeamView(team) });
  } catch (error) {
    console.error('Create team error:', error);
    return res.status(500).json({ error: 'Server error' });
  }
});

// GET /api/teams/:id ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â consulter une ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe (infos + progression)
app.get('/api/teams/:id', authenticateToken, async (req, res) => {
  try {
    const teamId = parseInt(req.params.id, 10);
    if (!teamId || Number.isNaN(teamId)) {
      return res.status(400).json({ error: 'Identifiant ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe invalide' });
    }

    const teams = readJSONFile(TEAM_PURCHASES_FILE);
    const idx = teams.findIndex((t) => parseInt(t.teamId, 10) === teamId);
    if (idx === -1) {
      return res.status(404).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe introuvable' });
    }

    const team = teams[idx];
    const newStatus = effectiveTeamStatus(team);
    let currentTeam = team;
    if (team.status !== newStatus && team.status !== 'completed' && team.status !== 'cancelled') {
      teams[idx] = { ...team, status: newStatus };
      writeJSONFile(TEAM_PURCHASES_FILE, teams);
      currentTeam = teams[idx];
    }
    // Reprise idempotente lecture (best-effort, sans nouveau paiement) : si financÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e/non finalisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e,
    // tente de crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©er/relier la commande finale. Ne modifie jamais les contributions confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es.
    if (!currentTeam.finalOrderId && currentTeam.status !== 'completed') {
      try { await tryFinalizeTeamPurchase(teamId); } catch (_) {}
      const _t2 = readJSONFile(TEAM_PURCHASES_FILE);
      const _i2 = Array.isArray(_t2) ? _t2.findIndex((t) => parseInt(t.teamId, 10) === teamId) : -1;
      if (_i2 !== -1) currentTeam = _t2[_i2];
    }

    const view = buildTeamView(currentTeam);
    return res.json({ team: view });
  } catch (error) {
    console.error('Get team error:', error);
    return res.status(500).json({ error: 'Server error' });
  }
});

// POST /api/teams/:id/join ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â rejoindre une ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe ouverte (PHASE C)
app.post('/api/teams/:id/join', authenticateToken, async (req, res) => {
  try {
    const teamId = parseInt(req.params.id, 10);
    if (!teamId || Number.isNaN(teamId)) {
      return res.status(400).json({ error: 'Identifiant ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe invalide' });
    }

    const userId = parseInt(req.user.id, 10);
    if (!userId || Number.isNaN(userId)) {
      return res.status(401).json({ error: 'Utilisateur non authentifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    }

    // Relire les donnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es avant ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©criture (stockage JSON)
    const teams = readJSONFile(TEAM_PURCHASES_FILE);
    const idx = teams.findIndex((t) => parseInt(t.teamId, 10) === teamId);
    if (idx === -1) {
      return res.status(404).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe introuvable' });
    }

    const team = teams[idx];

    // VÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifier la promotion associÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e (ne pas changer la promotion)
    const promotions = readJSONFile(PROMOTIONS_FILE);
    const promotion = promotions.find((p) => parseInt(p.id, 10) === parseInt(team.promotionId, 10));
    if (!promotion) {
      return res.status(400).json({ error: 'Promotion associÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e introuvable' });
    }

    // Garantir cohÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence bÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ficiaire/crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur (ne jamais modifier)
    if (Number(team.beneficiaryId) !== Number(team.creatorId)) {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe non disponible' });
    }

    const status = effectiveTeamStatus(team);
    if (status === 'completed' || status === 'cancelled') {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe non disponible' });
    }
    if (status === 'expired' || isTeamExpired(team)) {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
    }
    if (status !== 'open' || (team.status && team.status !== 'open')) {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe non disponible' });
    }

    const participants = Array.isArray(team.participants) ? team.participants.slice() : [];

    // Doublon (une seule participation par utilisateur)
    if (participants.some((p) => Number(p && p.userId) === userId)) {
      return res.status(409).json({ error: 'Participation dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  enregistrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
    }

    // CapacitÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© (crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur inclus) ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â max 10
    if (participants.length >= TEAM_MAX_PARTICIPANTS) {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe complÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨te' });
    }

    participants.push({ userId, joinedAt: new Date().toISOString() });

    const updatedTeam = {
      ...team,
      promotionId: team.promotionId, // ne pas permettre de changer la promotion
      creatorId: team.creatorId,     // ne jamais modifier
      beneficiaryId: team.creatorId, // garantir beneficiaryId === creatorId
      participants,
      status: 'open',
    };

    teams[idx] = updatedTeam;
    writeJSONFile(TEAM_PURCHASES_FILE, teams);

    // FCM (best-effort, aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s sauvegarde, ajout rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©el uniquement): crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur + membres dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  prÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©sents, exclure le nouveau.
    try {
      const existingParticipantIds = (Array.isArray(team.participants) ? team.participants : [])
        .map((p) => parseInt(p && p.userId, 10))
        .filter((id) => Number.isFinite(id) && id > 0 && id !== userId);
      const recipients = resolveFcmUsersByIds(existingParticipantIds);
      if (recipients.length > 0) {
        sendFcmToUsers(recipients, {
          title: 'Nouvel ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipier !',
          body: "Un nouveau membre vient de rejoindre votre ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe d'achat.",
          type: 'team_participant_joined',
          data: { teamId: String(teamId) },
        }).catch(() => {});
      }
    } catch (_) {}

    // Notifications persistantes pour les membres existants
    const existingMembers = (Array.isArray(team.participants) ? team.participants : [])
      .map((p) => parseInt(p && p.userId, 10))
      .filter((id) => Number.isFinite(id) && id > 0 && id !== userId);
    const usersForNotif = readJSONFile(USERS_FILE) || [];
    for (const memberId of existingMembers) {
      const member = usersForNotif.find((u) => parseInt(u && u.id, 10) === memberId);
      if (member) {
        try {
          await createNotification(member.id, 'team_participant_joined', 'Nouvel ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipier !', `Un nouveau membre a rejoint votre ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe d'achat #${teamId}.`, { teamId }, `team_participant_joined:${teamId}:${memberId}`);
        } catch (notifError) {
          console.error('Persistent notification error (team_participant_joined):', notifError && notifError.message ? notifError.message : 'error');
        }
      }
    }

    return res.json({ message: 'Participation enregistrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', team: buildTeamView(updatedTeam) });
  } catch (error) {
    console.error('Join team error:', error);
    return res.status(500).json({ error: 'Server error' });
  }
});

// POST /api/teams/join-by-code ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â retrouver/rejoindre une ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe par code d'invitation (additif, navigation/UI)
app.post('/api/teams/join-by-code', authenticateToken, async (req, res) => {
  try {
    const rawCode = req.body && (req.body.invitationCode || req.body.code);
    const code = typeof rawCode === 'string' ? rawCode.trim() : '';
    if (!code) {
      return res.status(400).json({ error: 'Code d\'invitation requis' });
    }
    const userId = parseInt(req.user.id, 10);
    if (!userId || Number.isNaN(userId)) {
      return res.status(401).json({ error: 'Utilisateur non authentifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    }
    // Relire les donnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es avant ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©criture (stockage JSON)
    const teams = readJSONFile(TEAM_PURCHASES_FILE);
    const idx = Array.isArray(teams)
      ? teams.findIndex((t) => t && typeof t.invitationCode === 'string' && t.invitationCode.trim().toUpperCase() === code.toUpperCase())
      : -1;
    if (idx === -1) {
      return res.status(404).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe introuvable. VÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifiez le code d\'invitation.' });
    }
    const team = teams[idx];
    // VÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifier la promotion associÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e (ne pas changer la promotion)
    const promotions = readJSONFile(PROMOTIONS_FILE);
    const promotion = Array.isArray(promotions)
      ? promotions.find((p) => parseInt(p.id, 10) === parseInt(team.promotionId, 10))
      : null;
    if (!promotion) {
      return res.status(400).json({ error: 'Promotion associÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e introuvable' });
    }
    // Garantir cohÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence bÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ficiaire/crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur (ne jamais modifier)
    if (Number(team.beneficiaryId) !== Number(team.creatorId)) {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe non disponible' });
    }
    const status = effectiveTeamStatus(team);
    if (status === 'completed' || status === 'cancelled') {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe terminÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
    }
    if (status === 'expired' || isTeamExpired(team)) {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
    }
    if (status !== 'open' || (team.status && team.status !== 'open')) {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe non disponible' });
    }
    const participants = Array.isArray(team.participants) ? team.participants.slice() : [];
    // Idempotent (additif, route dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©diÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e) : dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  membre -> renvoyer l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe pour navigation.
    if (participants.some((p) => Number(p && p.userId) === userId)) {
      return res.json({ message: 'Participation dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  enregistrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', team: buildTeamView(team) });
    }
    // CapacitÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© (crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur inclus) ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â max 10
    if (participants.length >= TEAM_MAX_PARTICIPANTS) {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe complÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨te' });
    }
    participants.push({ userId, joinedAt: new Date().toISOString() });
    const updatedTeam = {
      ...team,
      promotionId: team.promotionId, // ne pas permettre de changer la promotion
      creatorId: team.creatorId,     // ne jamais modifier
      beneficiaryId: team.creatorId, // garantir beneficiaryId === creatorId
      participants,
      status: 'open',
    };
    teams[idx] = updatedTeam;
    writeJSONFile(TEAM_PURCHASES_FILE, teams);

    // FCM (best-effort, aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s sauvegarde, ajout rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©el uniquement): crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur + membres dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  prÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©sents, exclure le nouveau.
    try {
      const existingParticipantIds = (Array.isArray(team.participants) ? team.participants : []).map((pp) => parseInt(pp && pp.userId, 10)).filter((id) => Number.isFinite(id) && id > 0 && id !== userId);
      const recipients = resolveFcmUsersByIds(existingParticipantIds);
      if (recipients.length > 0) {
        sendFcmToUsers(recipients, { title: 'Nouvel equipier !', body: "Un nouveau membre vient de rejoindre votre equipe d'achat.", type: 'team_participant_joined', data: { teamId: String(teamId) } }).catch(() => {});
      }
    } catch (_) {}

    // Notifications persistantes pour les membres existants
    const existingMembers = (Array.isArray(team.participants) ? team.participants : [])
      .map((p) => parseInt(p && p.userId, 10))
      .filter((id) => Number.isFinite(id) && id > 0 && id !== userId);
    const usersForNotif = readJSONFile(USERS_FILE) || [];
    for (const memberId of existingMembers) {
      const member = usersForNotif.find((u) => parseInt(u && u.id, 10) === memberId);
      if (member) {
        try {
          await createNotification(member.id, 'team_participant_joined', 'Nouvel ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipier !', `Un nouveau membre a rejoint votre ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe d'achat #${teamId}.`, { teamId }, `team_participant_joined:${teamId}:${memberId}`);
        } catch (notifError) {
          console.error('Persistent notification error (team_participant_joined):', notifError && notifError.message ? notifError.message : 'error');
        }
      }
    }

    return res.json({ message: 'Participation enregistrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', team: buildTeamView(updatedTeam) });
  } catch (error) {
    console.error('Join team by code error:', error);
    return res.status(500).json({ error: 'Server error' });
  }
});

// GET /api/teams/:id/status ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â progression d'une ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe (PHASE C)
app.get('/api/teams/:id/status', authenticateToken, async (req, res) => {
  try {
    const teamId = parseInt(req.params.id, 10);
    if (!teamId || Number.isNaN(teamId)) {
      return res.status(400).json({ error: 'Identifiant ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe invalide' });
    }

    const teams = readJSONFile(TEAM_PURCHASES_FILE);
    const idx = teams.findIndex((t) => parseInt(t.teamId, 10) === teamId);
    if (idx === -1) {
      return res.status(404).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe introuvable' });
    }

    const team = teams[idx];
    const newStatus = effectiveTeamStatus(team);
    let currentTeam = team;
    if (team.status !== newStatus && team.status !== 'completed' && team.status !== 'cancelled') {
      teams[idx] = { ...team, status: newStatus };
      writeJSONFile(TEAM_PURCHASES_FILE, teams);
      currentTeam = teams[idx];
    }

    // Reprise idempotente lecture (best-effort, sans nouveau paiement) : si financÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e/non finalisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.
    if (!currentTeam.finalOrderId && currentTeam.status !== 'completed') {
      try { await tryFinalizeTeamPurchase(teamId); } catch (_) {}
      const _t2 = readJSONFile(TEAM_PURCHASES_FILE);
      const _i2 = Array.isArray(_t2) ? _t2.findIndex((t) => parseInt(t.teamId, 10) === teamId) : -1;
      if (_i2 !== -1) currentTeam = _t2[_i2];
    }

    const view = buildTeamView(currentTeam);
    // collectedAmount provient des paiements CONFIRMÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°S ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â jamais d'intention de paiement.
    return res.json({
      teamId: view.teamId,
      promotionId: view.promotionId,
      creatorId: view.creatorId,
      beneficiaryId: view.beneficiaryId,
      targetAmount: view.targetAmount,
      collectedAmount: view.collectedAmount,
      remainingAmount: view.remainingAmount,
      participantsCount: view.participantsCount,
      maxParticipants: TEAM_MAX_PARTICIPANTS,
      createdAt: view.createdAt,
      expiresAt: view.expiresAt,
      status: view.status,
      isComplete: view.isComplete,
    });
  } catch (error) {
    console.error('Get team status error:', error);
    return res.status(500).json({ error: 'Server error' });
  }
});

// ===== TEAM CHAT (F6-C HTTP routes only; no Socket.IO) =====
app.get('/api/teams/:id/messages', authenticateToken, (req, res) => {
  try {
    const rawId = String(req.params.id ?? '').trim();
    if (!/^[1-9]\d*$/.test(rawId)) {
      return res.status(400).json({ error: 'Identifiant ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe invalide' });
    }
    const teamId = parseInt(rawId, 10);

    const team = findTeamById(teamId);
    if (!team) {
      return res.status(404).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe introuvable' });
    }

    const userId = parseInt(req.user.id, 10);
    if (!isTeamMember(team, userId)) {
      return res.status(403).json({ error: 'AccÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  cette ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe' });
    }

    const messages = readTeamMessagesFile()
      .filter((m) => m && parseInt(m.teamId, 10) === teamId)
      .sort((a, b) => new Date(a.createdAt || 0) - new Date(b.createdAt || 0));

    return res.json({ messages });
  } catch (error) {
    console.error('Get team messages error:', error);
    return res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/teams/:id/messages', authenticateToken, async (req, res) => {
  try {
    const rawId = String(req.params.id ?? '').trim();
    if (!/^[1-9]\d*$/.test(rawId)) {
      return res.status(400).json({ error: 'Identifiant ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe invalide' });
    }
    const teamId = parseInt(rawId, 10);

    const team = findTeamById(teamId);
    if (!team) {
      return res.status(404).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe introuvable' });
    }

    const userId = parseInt(req.user.id, 10);
    if (!isTeamMember(team, userId)) {
      return res.status(403).json({ error: 'AccÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  cette ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe' });
    }

    if (isTeamChatReadOnly(team)) {
      return res.status(403).json({ error: 'Le chat est en lecture seule pour cette ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe' });
    }

    const text = sanitizeTeamMessageText(req.body && req.body.message);
    if (!text) {
      return res.status(400).json({ error: 'Message requis (1 ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  1000 caractÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨res)' });
    }

    const saved = await appendTeamMessageSerialized({ teamId, senderId: userId, message: text });
    if (!saved || !saved.ok || !saved.data) {
      return res.status(500).json({ error: 'Erreur lors de l\'enregistrement du message' });
    }

    // F6-D: diffusion uniquement aux membres de la room, aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s sauvegarde confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e. Jamais global.
    try { io.to('team:' + teamId).emit('team_message', saved.data); } catch (_) {}

    return res.status(201).json({ message: 'Message envoyÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©', data: saved.data });
  } catch (error) {
    console.error('Post team message error:', error);
    return res.status(500).json({ error: 'Server error' });
  }
});

// PHASE E: finalisation idempotente d'une ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe (appelÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s confirmation webhook)
// CrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e UNE commande finale au nom du crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur. Aucune garantie transactionnelle JSON.
// ===== TEAM CHAT (F6-B storage/helpers only; no routes/socket yet) =====
function readTeamMessagesFile() {
  const data = readJSONFile(TEAM_MESSAGES_FILE);
  return Array.isArray(data) ? data : [];
}

function findTeamById(teamIdInput) {
  const raw = String(teamIdInput ?? '').trim();
  if (!/^[1-9]\d*$/.test(raw)) return null;
  const teamId = parseInt(raw, 10);
  const teams = readJSONFile(TEAM_PURCHASES_FILE);
  if (!Array.isArray(teams)) return null;
  return teams.find((t) => parseInt(t && t.teamId, 10) === teamId) || null;
}

function isTeamMember(team, userIdInput) {
  if (!team) return false;
  const userId = parseInt(userIdInput, 10);
  if (!userId || Number.isNaN(userId)) return false;
  if (Number(team.creatorId) === userId) return true;
  const participants = Array.isArray(team.participants) ? team.participants : [];
  return participants.some((p) => Number(p && p.userId) === userId);
}

function isTeamChatReadOnly(team) {
  if (!team) return true;
  const status = effectiveTeamStatus(team);
  return status === 'completed' || status === 'cancelled' || status === 'expired';
}

let teamMessagesWriteQueue = Promise.resolve();
function loadTeamMessagesForAppend(filePath) {
  // Lecture spÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cifique (ne pas utiliser readJSONFile: il retourne [] sur erreur de parsing/lecture).
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      return { ok: false, error: 'invalid_json', detail: e && e.message ? e.message : 'parse_error' };
    }
    if (!Array.isArray(parsed)) return { ok: false, error: 'invalid_format' };
    return { ok: true, data: parsed };
  } catch (e) {
    if (e && e.code === 'ENOENT') return { ok: true, data: [], missing: true }; // fichier absent: init autorisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e
    return { ok: false, error: 'read_error', detail: e && e.message ? e.message : 'read_error' };
  }
}

function appendTeamMessageSerialized(entry) {
  const op = () => {
    try {
      const loaded = loadTeamMessagesForAppend(TEAM_MESSAGES_FILE);
      // IMPORTANT: ne jamais ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©craser un historique illisible/corrompu.
      if (!loaded || !loaded.ok || !Array.isArray(loaded.data)) {
        const err = loaded && loaded.error ? loaded.error : 'read_error';
        console.error('appendTeamMessageSerialized: refuse append (history unreadable)', err, loaded && loaded.detail);
        return { ok: false, error: err };
      }
      const messages = loaded.data;
      const existingIds = new Set(messages.map((m) => String(m && m.id)));
      let id = Date.now();
      let attempts = 0;
      while (existingIds.has(String(id)) && attempts < 50) {
        id = Date.now() + attempts + 1;
        attempts++;
      }
      if (existingIds.has(String(id))) return { ok: false, error: 'id_generation_failed' };
      const created = {
        id,
        teamId: Number(entry.teamId),
        senderId: Number(entry.senderId),
        message: String(entry.message),
        createdAt: new Date().toISOString(),
      };
      messages.push(created);
      fs.writeFileSync(TEAM_MESSAGES_FILE, JSON.stringify(messages, null, 2), 'utf8');
      return { ok: true, data: created };
    } catch (error) {
      console.error('appendTeamMessageSerialized error:', error);
      return { ok: false, error: error && error.message ? error.message : 'write_error' };
    }
  };
  // File sÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rialisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e (mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªme processus). La queue est rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©armÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªme en cas d'erreur.
  const p = teamMessagesWriteQueue.then(op, op);
  teamMessagesWriteQueue = p.then(() => undefined, () => undefined);
  return p;
}

function sanitizeTeamMessageText(textInput) {
  if (typeof textInput !== 'string') return null;
  const text = textInput.trim();
  if (!text) return null;
  if (text.length > 1000) return null;
  return text;
}

async function tryFinalizeTeamPurchase(teamIdInput) {
  const teamId = parseInt(teamIdInput, 10);
  if (!teamId || Number.isNaN(teamId)) return { ok: false, reason: 'invalid_team' };

  const teams = readJSONFile(TEAM_PURCHASES_FILE);
  const tIdx = Array.isArray(teams) ? teams.findIndex((t) => parseInt(t.teamId, 10) === teamId) : -1;
  if (tIdx === -1) return { ok: false, reason: 'team_not_found' };

  const team = teams[tIdx];
  // Idempotence: dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  finalisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e ou commande finale existante
  if (team.finalOrderId || team.status === 'completed') {
    return { ok: true, reason: 'already_completed', finalOrderId: team.finalOrderId || null };
  }
  if (team.status === 'cancelled' || effectiveTeamStatus(team) === 'expired' || isTeamExpired(team)) {
    return { ok: false, reason: 'team_not_eligible' };
  }
  if (Number(team.beneficiaryId) !== Number(team.creatorId)) {
    return { ok: false, reason: 'beneficiary_mismatch' };
  }

  const targetAmount = Number(team.targetAmount || 0);
  if (!Number.isFinite(targetAmount) || targetAmount <= 0) {
    return { ok: false, reason: 'invalid_target' };
  }

  // Recalcul serveur depuis contributions CONFIRMÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°ES uniquement
  const payments = readJSONFile(TEAM_PAYMENTS_FILE);
  const arrPayments = Array.isArray(payments) ? payments : [];
  const confirmedSum = arrPayments
    .filter((p) => p && parseInt(p.teamId, 10) === teamId && p.paymentStatus === 'confirmed')
    .reduce((sum, p) => sum + (Number(p.amount) || 0), 0);

  if (confirmedSum < targetAmount) {
    // garder collectedAmount cohÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rent
    if (Number(team.collectedAmount) !== confirmedSum) {
      teams[tIdx] = { ...team, collectedAmount: confirmedSum };
      if ((await writeJSONFile(TEAM_PURCHASES_FILE, teams)) === false) throw new Error('team_finalize_write_error');
    }
    return { ok: false, reason: 'not_funded', collectedAmount: confirmedSum };
  }

  // VÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifier si une commande finale ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe existe dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  (garde doublon)
  const orders = readJSONFile(ORDERS_FILE);
  const existingTeamOrder = Array.isArray(orders)
    ? orders.find((o) => o && (o.teamPurchaseId == teamId || o.teamId == teamId) && o.purchaseType === 'team_purchase')
    : null;
  if (existingTeamOrder) {
    teams[tIdx] = { ...team, collectedAmount: confirmedSum, status: 'completed', finalOrderId: existingTeamOrder.id };
    if ((await writeJSONFile(TEAM_PURCHASES_FILE, teams)) === false) throw new Error('team_finalize_write_error');
    return { ok: true, reason: 'existing_order_linked', finalOrderId: existingTeamOrder.id };
  }

  const promotions = readJSONFile(PROMOTIONS_FILE);
  const promotion = Array.isArray(promotions)
    ? promotions.find((p) => parseInt(p.id, 10) === parseInt(team.promotionId, 10))
    : null;
  if (!promotion) {
    return { ok: false, reason: 'promotion_not_found' };
  }
  // Note: promotion dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©sactivÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ation n'empÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªche pas la finalisation si paiements confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©s suffisent.

  const users = readJSONFile(USERS_FILE);
  const creatorId = parseInt(team.creatorId, 10);
  const creator = Array.isArray(users) ? users.find((u) => parseInt(u.id, 10) === creatorId) : null;
  if (!creator) {
    return { ok: false, reason: 'creator_not_found' };
  }

  const adminUser = Array.isArray(users) ? users.find((u) => u.role === 'admin') : null;
  const seller = adminUser?.id || promotion.vendeur || null;
  const itemPrice = Number(promotion.discountedPrice != null ? promotion.discountedPrice : promotion.price);
  const unitPrice = Number.isFinite(itemPrice) && itemPrice > 0 ? itemPrice : targetAmount;

  const validatedItems = [{
    id: promotion.id,
    price: unitPrice,
    seller,
    name: promotion.name,
    image: promotion.image,
    categorie: promotion.categorie,
    vendeurNom: 'Djassa CI',
    vendeurCompte: '',
    quantite: 1,
  }];

  const subtotal = validatedItems.reduce((sum, item) => sum + item.price * (item.quantite || 1), 0);
  const commissionRate = 0.05;
  const commission = subtotal * commissionRate;
  const total = subtotal + commission; // 5% appliquÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e une seule fois (comme commande individuelle)

  const nowIso = new Date().toISOString();
  const finalOrderId = Date.now();
  const confirmedContribRefs = arrPayments
    .filter((p) => p && parseInt(p.teamId, 10) === teamId && p.paymentStatus === 'confirmed')
    .map((p) => ({ paymentId: p.paymentId, transactionReference: p.transactionReference, amount: p.amount, participantId: p.participantId }));

  // Structure alignÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e sur POST /api/orders (champs additifs pour traÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§abilitÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©, sans casser l'existant)
  const finalOrder = {
    id: finalOrderId,
    transaction_id: `TEAM-${teamId}-${finalOrderId}`,
    utilisateurId: creatorId, // crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur = unique bÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ficiaire/propriÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©taire
    seller,
    articles: validatedItems,
    total,
    date: nowIso,
    statut: 'payÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', // contributions dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es
    statutVendeur: 'a_payer_vendeur',
    methodePaiement: 'team_contribution',
    numeroPaiement: creator.numero || creator.phone || '',
    nomCompte: creator.nom || creator.name || creator.username || '',
    nomLivraison: null,
    telLivraison: null,
    villeCommune: null,
    quartier: null,
    buyerLat: null,
    buyerLng: null,
    // champs additifs traÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§abilitÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© (lecture optionnelle par clients existants)
    purchaseType: 'team_purchase',
    teamId,
    teamPurchaseId: teamId,
    beneficiaryId: creatorId,
    teamContributions: confirmedContribRefs,
    teamCollectedAmount: confirmedSum,
    teamTargetAmount: targetAmount,
  };

  const allOrders = Array.isArray(orders) ? orders : [];
  allOrders.push(finalOrder);
  // ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°criture commande CRITIQUE : ne jamais marquer l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe complÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e si la commande n'est pas persistÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.
  if ((await writeJSONFile(ORDERS_FILE, allOrders)) === false) throw new Error('team_finalize_order_write_error');

  // Mettre ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  jour l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe. Si cette ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©criture ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©choue aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s commande persistÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e, la garde doublon
  // (commande team_purchase existante) reliera au prochain appel (reprise idempotente, sans nouveau paiement).
  teams[tIdx] = {
    ...team,
    collectedAmount: confirmedSum,
    status: 'completed',
    finalOrderId,
    completedAt: nowIso,
    goalNotifiedAt: team.goalNotifiedAt || nowIso,
    orderNotifiedAt: team.orderNotifiedAt || nowIso,
  };
  if ((await writeJSONFile(TEAM_PURCHASES_FILE, teams)) === false) throw new Error('team_finalize_write_error');

  // Notifications (best-effort, idempotence finale protÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨ge contre doublons d'ordre; garde persistÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e orderNotifiedAt/goalNotifiedAt).
  try { io.emit('payment_update', { teamId: String(teamId), orderId: String(finalOrderId), status: 'completed' }); } catch (_) {}
  try {
    const _allParts = Array.isArray(team.participants) ? team.participants.map((p)=>parseInt(p&&p.userId,10)).filter((id)=>Number.isFinite(id)&&id>0) : [];
    const _users = readJSONFile(USERS_FILE) || [];
    const _byId = new Map(_users.map((u)=>[parseInt(u&&u.id,10),u]));
    for (const uid of _allParts) {
      const u = _byId.get(uid); if (!u || !u.fcmToken) continue;
      if (!team.goalNotifiedAt) {
        sendFcmToToken(u.fcmToken,{title:"Objectif atteint",body:"L'objectif de l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe est atteint.",type:"team_goal_reached",data:{teamId:String(teamId)}}).catch(()=>{});
        // Notification persistante
        try {
          await createNotification(u.id, 'team_goal_reached', 'Objectif atteint !', `L'objectif de l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe #${teamId} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© atteint.`, { teamId }, `team_goal_reached:${teamId}:${u.id}`);
        } catch (notifError) {
          console.error('Persistent notification error (team_goal_reached):', notifError && notifError.message ? notifError.message : 'error');
        }
      }
      if (!team.orderNotifiedAt) {
        sendFcmToToken(u.fcmToken,{title:"Commande crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e",body:`Commande #${finalOrderId} crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour votre ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe.`,type:"team_order_created",data:{teamId:String(teamId),orderId:String(finalOrderId)}}).catch(()=>{});
        // Notification persistante
        try {
          await createNotification(u.id, 'team_order_created', 'Commande crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', `La commande #${finalOrderId} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour votre ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe #${teamId}.`, { teamId, orderId: finalOrderId }, `team_order_created:${teamId}:${finalOrderId}:${u.id}`);
        } catch (notifError) {
          console.error('Persistent notification error (team_order_created):', notifError && notifError.message ? notifError.message : 'error');
        }
        // compat existant (crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur / clients historiques)
        if (uid === parseInt(creatorId,10)) {
          sendFcmToToken(u.fcmToken,{title:"Achat en ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ussi",body:`Objectif atteint ! Votre commande #${finalOrderId} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.`,type:"team_purchase_completed",data:{orderId:String(finalOrderId),teamId:String(teamId)}}).catch(()=>{});
          // Notification persistante pour le crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur
          try {
            await createNotification(u.id, 'team_purchase_completed', 'Achat en ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ussi !', `Objectif atteint ! Votre commande #${finalOrderId} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe #${teamId}.`, { teamId, orderId: finalOrderId }, `team_purchase_completed:${teamId}:${finalOrderId}`);
          } catch (notifError) {
            console.error('Persistent notification error (team_purchase_completed):', notifError && notifError.message ? notifError.message : 'error');
          }
        }
      }
    }
  } catch (_) {}

  return { ok: true, reason: 'finalized', finalOrderId };
}

// POST /api/teams/:id/contributions/init ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â initier une cotisation GeniusPay (PHASE D1, sÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©curisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e)
// RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servation locale "initializing" AVANT appel GeniusPay. Aucune confirmation de paiement ici.
app.post('/api/teams/:id/contributions/init', authenticateToken, async (req, res) => {
  let paymentId = null;
  try {
    const teamId = parseInt(req.params.id, 10);
    if (!teamId || Number.isNaN(teamId)) {
      return res.status(400).json({ error: 'Identifiant ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe invalide' });
    }

    const participantId = parseInt(req.user.id, 10);
    if (!participantId || Number.isNaN(participantId)) {
      return res.status(401).json({ error: 'Utilisateur non authentifiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    }

    const rawAmount = req.body.amount;
    const amount = typeof rawAmount === 'number' ? rawAmount : Number(rawAmount);
    if (!Number.isFinite(amount) || amount <= 0) {
      return res.status(400).json({ error: 'Montant de cotisation invalide' });
    }

    // Relire les donnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es avant traitement (stockage JSON)
    const teams = readJSONFile(TEAM_PURCHASES_FILE);
    const idx = teams.findIndex((t) => parseInt(t.teamId, 10) === teamId);
    if (idx === -1) {
      return res.status(404).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe introuvable' });
    }

    const team = teams[idx];

    // BÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ficiaire toujours le crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ateur
    if (Number(team.beneficiaryId) !== Number(team.creatorId)) {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe non disponible' });
    }

    const status = effectiveTeamStatus(team);
    if (status === 'completed' || status === 'cancelled') {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe non disponible' });
    }
    if (status === 'expired' || isTeamExpired(team)) {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
    }
    if (status !== 'open' || (team.status && team.status !== 'open')) {
      return res.status(400).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe non disponible' });
    }

    // Utilisateur membre de l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe
    const participants = Array.isArray(team.participants) ? team.participants : [];
    if (!participants.some((p) => Number(p && p.userId) === participantId)) {
      return res.status(403).json({ error: 'Vous devez rejoindre l\'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe avant de cotiser' });
    }

    // Promotion associÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e toujours valide (cohÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence)
    const promotions = readJSONFile(PROMOTIONS_FILE);
    const promotion = promotions.find((p) => parseInt(p.id, 10) === parseInt(team.promotionId, 10));
    if (!promotion) {
      return res.status(400).json({ error: 'Promotion associÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e introuvable' });
    }
    if (promotion.isActive === false) {
      return res.status(400).json({ error: 'Promotion indisponible' });
    }

    const targetAmount = Number(team.targetAmount || 0);
    if (!Number.isFinite(targetAmount) || targetAmount <= 0) {
      return res.status(400).json({ error: 'Objectif d\'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe invalide' });
    }

    // RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©server le montant restant : confirmed + (pending + initializing) = rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servations
    // Jamais comptabiliser pending/initializing comme contribution confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.
    const payments = readJSONFile(TEAM_PAYMENTS_FILE);
    const allPayments = Array.isArray(payments) ? payments : [];
    const teamPayments = allPayments.filter((p) => parseInt(p.teamId, 10) === teamId);
    const confirmedSum = teamPayments
      .filter((p) => p && p.paymentStatus === 'confirmed')
      .reduce((sum, p) => sum + (Number(p.amount) || 0), 0);
    const reservedSum = teamPayments
      .filter((p) => p && (p.paymentStatus === 'pending' || p.paymentStatus === 'initializing'))
      .reduce((sum, p) => sum + (Number(p.amount) || 0), 0);
    const reservedRemaining = Math.max(0, targetAmount - confirmedSum - reservedSum);

    if (reservedRemaining <= 0) {
      return res.status(400).json({ error: 'L\'objectif de l\'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe est dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  atteint ou rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    }
    if (amount > reservedRemaining) {
      return res.status(400).json({
        error: 'Montant supÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rieur au reste disponible (rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servations prises en compte)',
        remainingAmount: reservedRemaining,
      });
    }

    const users = readJSONFile(USERS_FILE);
    const user = users.find((u) => parseInt(u.id, 10) === participantId);
    const customerName = (user && (user.nom || user.name || user.username)) || `Participant ${participantId}`;
    const rawPhone = (user && (user.numero || user.phone || user.telephone)) || (req.body.phone || '');
    const phone = String(rawPhone).trim();

    // GÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rer paymentId unique
    const existingPaymentIds = new Set(teamPayments.map((p) => String(p.paymentId)));
    paymentId = Date.now();
    let pidAttempts = 0;
    while (existingPaymentIds.has(String(paymentId)) && pidAttempts < 20) {
      paymentId = Date.now() + pidAttempts + 1;
      pidAttempts++;
    }
    if (existingPaymentIds.has(String(paymentId))) {
      paymentId = null;
      return res.status(500).json({ error: 'Impossible de gÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©nÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rer un identifiant de cotisation unique' });
    }

    const nowIso = new Date().toISOString();
    // 1) RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servation locale AVANT appel GeniusPay (statut initializing) ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â historique prÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©
    const reservation = {
      paymentId,
      teamId,
      participantId,
      amount,
      transactionReference: null,
      paymentStatus: 'initializing',
      createdAt: nowIso,
      confirmedAt: null,
      failedAt: null,
      updatedAt: nowIso,
      provider: 'geniuspay',
    };

    // CohÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence stricte: teamId/participantId associÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©s ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  cette rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servation
    if (parseInt(reservation.teamId, 10) !== teamId || parseInt(reservation.participantId, 10) !== participantId) {
      paymentId = null;
      return res.status(400).json({ error: 'RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servation incohÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rente' });
    }

    allPayments.push(reservation);
    writeJSONFile(TEAM_PAYMENTS_FILE, allPayments);

    const description = `Cotisation ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe ${teamId} - paiement ${paymentId}`;
    const metadata = {
      payment_type: 'team_contribution',
      team_id: String(teamId),
      contribution_id: String(paymentId),
      participant_id: String(participantId),
      promotion_id: String(team.promotionId),
    };

    // Appel GeniusPay (mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªmes credentials/endpoint) ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â format de rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ponse comparÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© aux routes existantes
    const payload = {
      amount: amount,
      description,
      customer: {
        name: customerName,
        phone: phone.startsWith('+') ? phone : (phone ? `+225${phone}` : ''),
      },
      metadata,
    };

    let response;
    let data = null;
    try {
      response = await fetch('https://geniuspay.ci/api/v1/merchant/payments', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-API-Key': GENIUSPAY_API_KEY,
          'X-API-Secret': GENIUSPAY_SECRET_KEY,
        },
        body: JSON.stringify(payload),
      });
      data = await response.json().catch(() => null);
    } catch (fetchError) {
      // ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°chec appel GeniusPay: marquer failed, libÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rer rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servation, prÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©server historique
      const paymentsFail = readJSONFile(TEAM_PAYMENTS_FILE);
      const arrFail = Array.isArray(paymentsFail) ? paymentsFail : [];
      const fIdx = arrFail.findIndex((p) => parseInt(p.paymentId, 10) === parseInt(paymentId, 10));
      if (fIdx !== -1 && arrFail[fIdx].paymentStatus === 'initializing') {
        arrFail[fIdx] = { ...arrFail[fIdx], paymentStatus: 'failed', failedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), failureReason: 'geniuspay_request_error' };
        writeJSONFile(TEAM_PAYMENTS_FILE, arrFail);
      }
      return res.status(400).json({ success: false, error: 'Initialisation GeniusPay ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
    }

    const checkoutUrl = data && data.data && data.data.checkout_url;
    const referenceRaw = data && data.data && data.data.reference;
    const reference = typeof referenceRaw === 'string' ? referenceRaw.trim() : '';

    // Exiger rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ponse valide + rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©fÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence non vide (ne jamais inventer de rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©fÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence)
    if (!response || !response.ok || !data || data.success !== true || typeof checkoutUrl !== 'string' || !checkoutUrl || !reference) {
      const paymentsFail = readJSONFile(TEAM_PAYMENTS_FILE);
      const arrFail = Array.isArray(paymentsFail) ? paymentsFail : [];
      const fIdx = arrFail.findIndex((p) => parseInt(p.paymentId, 10) === parseInt(paymentId, 10));
      if (fIdx !== -1 && arrFail[fIdx].paymentStatus === 'initializing') {
        arrFail[fIdx] = { ...arrFail[fIdx], paymentStatus: 'failed', failedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), failureReason: (!reference ? 'missing_reference' : 'geniuspay_invalid_response') };
        writeJSONFile(TEAM_PAYMENTS_FILE, arrFail);
      }
      return res.status(400).json({ success: false, error: 'Initialisation GeniusPay ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chouÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
    }

    // EmpÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªcher duplication des rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©fÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rences (toutes tentatives confondues)
    const paymentsRef = readJSONFile(TEAM_PAYMENTS_FILE);
    const arrRef = Array.isArray(paymentsRef) ? paymentsRef : [];
    const refOwner = arrRef.find((p) => p && p.transactionReference === reference);
    if (refOwner && parseInt(refOwner.paymentId, 10) !== parseInt(paymentId, 10)) {
      const fIdx = arrRef.findIndex((p) => parseInt(p.paymentId, 10) === parseInt(paymentId, 10));
      if (fIdx !== -1 && arrRef[fIdx].paymentStatus === 'initializing') {
        arrRef[fIdx] = { ...arrRef[fIdx], paymentStatus: 'failed', failedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), failureReason: 'duplicate_reference' };
        writeJSONFile(TEAM_PAYMENTS_FILE, arrRef);
      }
      return res.status(409).json({ error: 'RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©fÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence de transaction dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  enregistrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
    }

    // Re-vÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rifier contraintes clÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©s avant passage pending (fenÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªtre de concurrence JSON)
    const teamsAfter = readJSONFile(TEAM_PURCHASES_FILE);
    const idxAfter = teamsAfter.findIndex((t) => parseInt(t.teamId, 10) === teamId);
    if (idxAfter === -1) {
      const fIdx = arrRef.findIndex((p) => parseInt(p.paymentId, 10) === parseInt(paymentId, 10));
      if (fIdx !== -1 && arrRef[fIdx].paymentStatus === 'initializing') {
        arrRef[fIdx] = { ...arrRef[fIdx], paymentStatus: 'failed', failedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), failureReason: 'team_missing' };
        writeJSONFile(TEAM_PAYMENTS_FILE, arrRef);
      }
      return res.status(409).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe introuvable aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s initialisation paiement' });
    }
    const teamAfter = teamsAfter[idxAfter];
    const statusAfter = effectiveTeamStatus(teamAfter);
    if (statusAfter !== 'open' || isTeamExpired(teamAfter) || Number(teamAfter.beneficiaryId) !== Number(teamAfter.creatorId)) {
      const fIdx = arrRef.findIndex((p) => parseInt(p.paymentId, 10) === parseInt(paymentId, 10));
      if (fIdx !== -1 && arrRef[fIdx].paymentStatus === 'initializing') {
        arrRef[fIdx] = { ...arrRef[fIdx], paymentStatus: 'failed', failedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), failureReason: 'team_unavailable' };
        writeJSONFile(TEAM_PAYMENTS_FILE, arrRef);
      }
      return res.status(409).json({ error: 'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°quipe non disponible aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s initialisation paiement' });
    }

    // RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ponse GeniusPay valide + rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©fÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence prÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©sente ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ passer initializing -> pending (mÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âªme enregistrement, historique prÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©)
    const paymentsFinal = readJSONFile(TEAM_PAYMENTS_FILE);
    const arrFinal = Array.isArray(paymentsFinal) ? paymentsFinal : [];
    const tIdx = arrFinal.findIndex((p) => parseInt(p.paymentId, 10) === parseInt(paymentId, 10));
    if (tIdx === -1) {
      return res.status(500).json({ error: 'RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servation introuvable' });
    }
    const rec = arrFinal[tIdx];
    if (parseInt(rec.teamId, 10) !== teamId || parseInt(rec.participantId, 10) !== participantId) {
      return res.status(400).json({ error: 'RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servation incohÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rente' });
    }
    // Ne pas modifier le montant cible de l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe ; pending != confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©
    arrFinal[tIdx] = {
      ...rec,
      transactionReference: reference,
      paymentStatus: 'pending',
      updatedAt: new Date().toISOString(),
      checkoutInitializedAt: new Date().toISOString(),
    };
    writeJSONFile(TEAM_PAYMENTS_FILE, arrFinal);

    // FCM (best-effort, aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s init rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ussie + rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©fÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rence/checkout valides): contribution initiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e (en attente), jamais "confirmÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e".
    try {
      if (user) {
        if (user.fcmToken) {
          sendFcmToToken(user.fcmToken, {
            title: 'Contribution initiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e',
            body: 'Votre paiement est en attente de confirmation.',
            type: 'team_contribution_initiated',
            data: { teamId: String(teamId), contributionId: String(paymentId) },
          }).catch(() => {});
        }
        try {
          await createNotification(
            user.id,
            'team_contribution_initiated',
            'Contribution initiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e',
            `Votre contribution de ${amount.toLocaleString()} FCFA pour l'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©quipe #${teamId} est en attente de confirmation.`,
            { teamId, contributionId: paymentId, amount },
            `team_contribution:${teamId}:${paymentId}:initiated`
          );
        } catch (notifError) {
          console.error('Persistent notification error (team_contribution_initiated):', notifError && notifError.message ? notifError.message : 'error');
        }
      }
    } catch (_) {}

    return res.json({
      success: true,
      checkout_url: checkoutUrl,
      reference,
      contribution: {
        paymentId,
        teamId,
        participantId,
        amount: rec.amount,
        paymentStatus: 'pending',
      },
    });
  } catch (error) {
    console.error('Team contribution init error:', error);
    // Best-effort: libÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rer rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servation initializing en cas d'erreur inattendue (historique prÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©servÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©)
    try {
      if (paymentId != null) {
        const paymentsFail = readJSONFile(TEAM_PAYMENTS_FILE);
        const arrFail = Array.isArray(paymentsFail) ? paymentsFail : [];
        const fIdx = arrFail.findIndex((p) => parseInt(p.paymentId, 10) === parseInt(paymentId, 10));
        if (fIdx !== -1 && arrFail[fIdx].paymentStatus === 'initializing') {
          arrFail[fIdx] = { ...arrFail[fIdx], paymentStatus: 'failed', failedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), failureReason: 'unexpected_error' };
          writeJSONFile(TEAM_PAYMENTS_FILE, arrFail);
        }
      }
    } catch (_) {}
    return res.status(500).json({ error: 'Server error' });
  }
});


// ===== "ACHETER PETIT A PETIT" (promotion savings) ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â additif, isole team/order/classique =====
// payment_type: promotion_savings_contribution. Confirmation UNIQUEMENT via webhook HMAC+dedup.
let promotionSavingsWriteQueue = Promise.resolve();

function loadPromotionSavingsFileSafe(filePath) {
  // Ne pas utiliser readJSONFile ici: il retourne [] sur erreur de parse/lecture (risque ecrasement).
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    let parsed;
    try { parsed = JSON.parse(raw); }
    catch (e) { return { ok: false, error: 'invalid_json', detail: e && e.message ? e.message : 'parse_error' }; }
    if (!Array.isArray(parsed)) return { ok: false, error: 'invalid_format' };
    return { ok: true, data: parsed };
  } catch (e) {
    if (e && e.code === 'ENOENT') return { ok: true, data: [], missing: true };
    return { ok: false, error: 'read_error', detail: e && e.message ? e.message : 'read_error' };
  }
}

function runPromotionSavingsSerialized(op) {
  const p = promotionSavingsWriteQueue.then(op, op);
  promotionSavingsWriteQueue = p.then(() => undefined, () => undefined);
  return p;
}

// Helpers savings (additifs): mutations de statut contribution avec ecriture verifiee.
// A appeler UNIQUEMENT depuis une operation deja serialisee (runPromotionSavingsSerialized)
// ou comme unique op passee a runPromotionSavingsSerialized (jamais imbrique).
function markSavingsContributionFailedIfInitializing(paymentId, reason) {
  const paysL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_PAYMENTS_FILE);
  if (!paysL.ok) return { ok: false, error: 'storage_unreadable' };
  const arr = paysL.data;
  const i = arr.findIndex((p) => parseInt(p && p.paymentId, 10) === parseInt(paymentId, 10));
  if (i === -1) return { ok: false, error: 'not_found' };
  const st = arr[i].paymentStatus;
  if (st === 'confirmed' || st === 'pending') return { ok: false, skipped: true, status: st }; // ne jamais ecraser confirmed; pending = reference potentiellement payable
  if (st !== 'initializing') return { ok: false, skipped: true, status: st };
  arr[i] = { ...arr[i], paymentStatus: 'failed', failedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), failureReason: reason || 'init_failed' };
  try { fs.writeFileSync(PROMOTION_SAVINGS_PAYMENTS_FILE, JSON.stringify(arr, null, 2), 'utf8'); } catch (e) { console.error('savings mark failed write error:', e && e.message ? e.message : e); return { ok: false, error: 'write_error' }; }
  return { ok: true };
}

function markSavingsContributionPending(paymentId, reference, checkoutUrl) {
  const paysL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_PAYMENTS_FILE);
  if (!paysL.ok) return { ok: false, error: 'storage_unreadable' };
  const arr = paysL.data;
  const i = arr.findIndex((p) => parseInt(p && p.paymentId, 10) === parseInt(paymentId, 10));
  if (i === -1) return { ok: false, error: 'not_found' };
  const st = arr[i].paymentStatus;
  if (st === 'confirmed') return { ok: true, already: true };
  if (st === 'pending' && String(arr[i].transactionReference || '') === String(reference || '')) return { ok: true, already: true };
  if (st !== 'initializing') return { ok: false, skipped: true, status: st };
  arr[i] = { ...arr[i], paymentStatus: 'pending', transactionReference: String(reference || '').trim(), checkoutUrl, updatedAt: new Date().toISOString() };
  try { fs.writeFileSync(PROMOTION_SAVINGS_PAYMENTS_FILE, JSON.stringify(arr, null, 2), 'utf8'); } catch (e) { console.error('savings mark pending write error:', e && e.message ? e.message : e); return { ok: false, error: 'write_error' }; }
  return { ok: true };
}

function normalizePositiveInt(input) {
  const raw = String(input ?? '').trim();
  if (!/^[1-9]\d*$/.test(raw)) return null;
  return parseInt(raw, 10);
}

function roundMoney2(n) {
  const x = Number(n);
  if (!Number.isFinite(x)) return 0;
  return Math.round(x * 100) / 100;
}

function computePromotionSavingsTargetServer(promotion) {
  const v = computePromotionTargetAmountServer(promotion);
  if (v == null || !Number.isFinite(Number(v)) || Number(v) <= 0) return null;
  return roundMoney2(v);
}

function buildPromotionSavingsPlanView(plan, payments) {
  const arr = Array.isArray(payments) ? payments : [];
  const planId = parseInt(plan && plan.planId, 10);
  const confirmed = arr.filter((p) => p && parseInt(p.planId, 10) === planId && p.paymentStatus === 'confirmed');
  const collected = roundMoney2(confirmed.reduce((s, p) => s + (Number(p.amount) || 0), 0));
  const target = roundMoney2(plan.targetAmount || 0);
  const remaining = roundMoney2(Math.max(0, target - collected));
  const progress = target > 0 ? Math.min(1, collected / target) : 0;
  const contributions = arr
    .filter((p) => p && parseInt(p.planId, 10) === planId)
    .map((p) => ({
      paymentId: p.paymentId, planId: p.planId, amount: p.amount,
      paymentStatus: p.paymentStatus,
      transactionReference: p.transactionReference || null,
      createdAt: p.createdAt || null, confirmedAt: p.confirmedAt || null, failedAt: p.failedAt || null,
    }))
    .sort((a, b) => String(a.createdAt || '').localeCompare(String(b.createdAt || '')));
  return {
    planId: plan.planId, userId: plan.userId, promotionId: plan.promotionId,
    promotionName: plan.promotionName || null,
    targetAmount: target, collectedAmount: collected, remainingAmount: remaining,
    progress, isComplete: collected >= target && target > 0,
    status: plan.status || 'active', finalOrderId: plan.finalOrderId || null,
    createdAt: plan.createdAt || null, updatedAt: plan.updatedAt || null, completedAt: plan.completedAt || null,
    contributions,
  };
}

function tryFinalizePromotionSavingsPlan(planIdInput) {
  return runPromotionSavingsSerialized(async () => {
    try {
      const planId = normalizePositiveInt(planIdInput);
      if (!planId) return { ok: false, reason: 'invalid_plan' };
      const plansL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_FILE);
      const paysL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_PAYMENTS_FILE);
      if (!plansL.ok || !paysL.ok) return { ok: false, reason: 'storage_unreadable' };
      const plans = plansL.data; const payments = paysL.data;
      const idx = plans.findIndex((p) => parseInt(p && p.planId, 10) === planId);
      if (idx === -1) return { ok: false, reason: 'plan_not_found' };
      const plan = plans[idx];
      if (plan.finalOrderId || plan.status === 'completed') {
        return { ok: true, reason: 'already_completed', finalOrderId: plan.finalOrderId || null };
      }
      const confirmedSum = roundMoney2(payments
        .filter((p) => p && parseInt(p.planId, 10) === planId && p.paymentStatus === 'confirmed')
        .reduce((s, p) => s + (Number(p.amount) || 0), 0));
      const target = roundMoney2(plan.targetAmount || 0);
      plans[idx] = { ...plan, collectedAmount: confirmedSum, remainingAmount: roundMoney2(Math.max(0, target - confirmedSum)), updatedAt: new Date().toISOString() };
      // Ecriture critique: ne jamais signaler un succes si la persistence echoue.
      if (target <= 0 || confirmedSum < target) {
        try { fs.writeFileSync(PROMOTION_SAVINGS_FILE, JSON.stringify(plans, null, 2), 'utf8'); } catch (we) { console.error('savings finalize write error:', we && we.message); throw new Error('savings_write_error'); }
        return { ok: false, reason: 'not_funded', collectedAmount: confirmedSum };
      }
      const orders = readJSONFile(ORDERS_FILE);
      const arrOrders = Array.isArray(orders) ? orders : [];
      const existing = arrOrders.find((o) => o && o.purchaseType === 'promotion_savings' && parseInt(o.planId, 10) === planId);
      if (existing) {
        // Idempotence: commande deja creee -> lier le plan (ne jamais creer une 2e commande).
        plans[idx] = { ...plans[idx], collectedAmount: confirmedSum, remainingAmount: 0, status: 'completed', finalOrderId: existing.id, completedAt: plans[idx].completedAt || new Date().toISOString(), updatedAt: new Date().toISOString(), ...(plans[idx].goalNotifiedAt ? { goalNotifiedAt: plans[idx].goalNotifiedAt } : {}), ...(plans[idx].orderNotifiedAt ? { orderNotifiedAt: plans[idx].orderNotifiedAt } : {}) };
        try { fs.writeFileSync(PROMOTION_SAVINGS_FILE, JSON.stringify(plans, null, 2), 'utf8'); } catch (we) { console.error('savings finalize write error:', we && we.message); throw new Error('savings_write_error'); }
        return { ok: true, reason: 'existing_order_linked', finalOrderId: existing.id };
      }
      const promotions = readJSONFile(PROMOTIONS_FILE);
      const promotion = Array.isArray(promotions) ? promotions.find((p) => parseInt(p && p.id, 10) === parseInt(plan.promotionId, 10)) : null;
      if (!promotion) { try { fs.writeFileSync(PROMOTION_SAVINGS_FILE, JSON.stringify(plans, null, 2), 'utf8'); } catch (_) {} return { ok: false, reason: 'promotion_not_found' }; }
      const users = readJSONFile(USERS_FILE);
      const ownerId = parseInt(plan.userId, 10);
      const owner = Array.isArray(users) ? users.find((u) => parseInt(u && u.id, 10) === ownerId) : null;
      if (!owner) { try { fs.writeFileSync(PROMOTION_SAVINGS_FILE, JSON.stringify(plans, null, 2), 'utf8'); } catch (_) {} return { ok: false, reason: 'owner_not_found' }; }
      // Re-verification idempotente juste avant creation (fenetre de concurrence JSON, mono-instance).
      const ordersRe = readJSONFile(ORDERS_FILE);
      const arrOrdersRe = Array.isArray(ordersRe) ? ordersRe : [];
      const existingRe = arrOrdersRe.find((o) => o && o.purchaseType === 'promotion_savings' && parseInt(o.planId, 10) === planId);
      if (existingRe) {
        plans[idx] = { ...plans[idx], collectedAmount: confirmedSum, remainingAmount: 0, status: 'completed', finalOrderId: existingRe.id, completedAt: plans[idx].completedAt || new Date().toISOString(), updatedAt: new Date().toISOString(), ...(plans[idx].goalNotifiedAt ? { goalNotifiedAt: plans[idx].goalNotifiedAt } : {}), ...(plans[idx].orderNotifiedAt ? { orderNotifiedAt: plans[idx].orderNotifiedAt } : {}) };
        try { fs.writeFileSync(PROMOTION_SAVINGS_FILE, JSON.stringify(plans, null, 2), 'utf8'); } catch (we) { console.error('savings finalize write error:', we && we.message); throw new Error('savings_write_error'); }
        return { ok: true, reason: 'existing_order_linked', finalOrderId: existingRe.id };
      }
      const adminUser = Array.isArray(users) ? users.find((u) => u.role === 'admin') : null;
      const seller = adminUser?.id || promotion.vendeur || null;
      const itemPrice = roundMoney2(target);
      const validatedItems = [{ id: promotion.id, price: itemPrice, seller, name: promotion.name, image: promotion.image, categorie: promotion.categorie, vendeurNom: 'Djassa CI', vendeurCompte: '', quantite: 1 }];
      const subtotal = itemPrice; const commission = roundMoney2(subtotal * 0.05); const total = roundMoney2(subtotal + commission);
      let finalOrderId = Date.now(); let idTry = 0;
      while (arrOrdersRe.some((o) => o && parseInt(o.id, 10) === finalOrderId) && idTry < 50) { finalOrderId = Date.now() + idTry + 1; idTry++; }
      if (arrOrdersRe.some((o) => o && parseInt(o.id, 10) === finalOrderId)) throw new Error('savings_order_id_collision');
      const nowIso = new Date().toISOString();
      const confirmedRefs = payments.filter((p) => p && parseInt(p.planId, 10) === planId && p.paymentStatus === 'confirmed')
        .map((p) => ({ paymentId: p.paymentId, transactionReference: p.transactionReference, amount: p.amount }));
      arrOrdersRe.push({
        id: finalOrderId, transaction_id: `SAVINGS-${planId}-${finalOrderId}`, utilisateurId: ownerId, seller,
        articles: validatedItems, total, date: nowIso, statut: 'payÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', statutVendeur: 'a_payer_vendeur',
        methodePaiement: 'promotion_savings', numeroPaiement: owner.numero || owner.phone || '',
        nomCompte: owner.nom || owner.name || owner.username || '',
        nomLivraison: null, telLivraison: null, villeCommune: null, quartier: null, buyerLat: null, buyerLng: null,
        purchaseType: 'promotion_savings', planId, promotionId: plan.promotionId,
        savingsContributions: confirmedRefs, savingsCollectedAmount: confirmedSum, savingsTargetAmount: target,
      });
      // Ecriture commande critique: si elle echoue, ne JAMAIS marquer le plan complete.
      let ordersWritten = false;
      try { ordersWritten = ((await writeJSONFile(ORDERS_FILE, arrOrdersRe)) === true); } catch (oe) { console.error('savings finalize: order write threw:', oe && oe.message ? oe.message : oe); ordersWritten = false; }
      if (!ordersWritten) { console.error('savings finalize: order write failed, plan kept non-completed'); throw new Error('savings_order_write_error'); }
      // La commande finale est enregistree: marquer le plan complete. Si cette ecriture echoue, la commande reste source de verite et la prochaine tentative reliera via idempotence.
      plans[idx] = { ...plans[idx], collectedAmount: confirmedSum, remainingAmount: 0, status: 'completed', finalOrderId, completedAt: nowIso, updatedAt: nowIso, goalNotifiedAt: plan.goalNotifiedAt || nowIso, orderNotifiedAt: plan.orderNotifiedAt || nowIso };
      try { fs.writeFileSync(PROMOTION_SAVINGS_FILE, JSON.stringify(plans, null, 2), 'utf8'); } catch (we) { console.error('savings finalize: plan write failed after order written (idempotent link on retry):', we && we.message); throw new Error('savings_plan_write_error'); }
      try { io.emit('payment_update', { orderId: String(finalOrderId), planId: String(planId), status: 'completed' }); } catch (_) {}
      // Notifications (best-effort): garde persistÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e goalNotifiedAt/orderNotifiedAt (idempotence tryFinalize + relink). Ne jamais interrompre la finalisation.
      if (!plan.goalNotifiedAt || !plan.orderNotifiedAt) {
        try {
          if (owner && owner.fcmToken) {
            if (!plan.goalNotifiedAt) {
              sendFcmToToken(owner.fcmToken,{title:"Objectif atteint",body:"Votre objectif d'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©pargne est atteint.",type:"savings_goal_reached",data:{planId:String(planId)}}).catch(()=>{});
              // Notification persistante
              try {
                await createNotification(owner.id, 'savings_goal_reached', 'Objectif atteint !', `Votre objectif d'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©pargne #${planId} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© atteint.`, { planId }, `savings_goal_reached:${planId}`);
              } catch (notifError) {
                console.error('Persistent notification error (savings_goal_reached):', notifError && notifError.message ? notifError.message : 'error');
              }
            }
            if (!plan.orderNotifiedAt) {
              sendFcmToToken(owner.fcmToken,{title:"Commande crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e",body:`Commande #${finalOrderId} crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour votre achat petit ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  petit.`,type:"savings_order_created",data:{planId:String(planId),orderId:String(finalOrderId)}}).catch(()=>{});
              sendFcmToToken(owner.fcmToken,{title:"Achat petit a petit termine",body:`Objectif atteint ! Votre commande #${finalOrderId} a ete creee.`,type:"promotion_savings_completed",data:{orderId:String(finalOrderId),planId:String(planId)}}).catch(()=>{});
              // Notifications persistantes
              try {
                await createNotification(owner.id, 'savings_order_created', 'Commande crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', `La commande #${finalOrderId} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour votre achat petit ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  petit #${planId}.`, { planId, orderId: finalOrderId }, `savings_order_created:${planId}:${finalOrderId}`);
              } catch (notifError) {
                console.error('Persistent notification error (savings_order_created):', notifError && notifError.message ? notifError.message : 'error');
              }
              try {
                await createNotification(owner.id, 'promotion_savings_completed', 'Achat petit ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  petit terminÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© !', `Objectif atteint ! Votre commande #${finalOrderId} a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour votre achat petit ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  petit #${planId}.`, { planId, orderId: finalOrderId }, `promotion_savings_completed:${planId}:${finalOrderId}`);
              } catch (notifError) {
                console.error('Persistent notification error (promotion_savings_completed):', notifError && notifError.message ? notifError.message : 'error');
              }
            }
          }
        } catch (_) {}
      }
      return { ok: true, reason: 'completed', finalOrderId };
    } catch (e) {
      console.error('tryFinalizePromotionSavingsPlan error:', e && e.message ? e.message : e);
      // Propager les erreurs de stockage/ecriture critiques pour que l'appelant (webhook) renvoie 500 (retriable). Idempotence/gardes preservent la surete.
      if (e && typeof e.message === 'string' && (e.message === 'savings_storage_unreadable' || e.message.indexOf('savings_') === 0)) throw e;
      return { ok: false, reason: 'error' };
    }
  });
}

app.post('/api/promotions/:promotionId/savings', authenticateToken, async (req, res) => {
  try {
    const promotionId = normalizePositiveInt(req.params.promotionId);
    if (!promotionId) return res.status(400).json({ error: 'Identifiant promotion invalide' });
    const userId = normalizePositiveInt(req.user && req.user.id);
    if (!userId) return res.status(401).json({ error: 'Utilisateur non authentifie' });
    const result = await runPromotionSavingsSerialized(async () => {
      try {
        const promotions = readJSONFile(PROMOTIONS_FILE);
        const promotion = Array.isArray(promotions) ? promotions.find((p) => parseInt(p && p.id, 10) === promotionId) : null;
        if (!promotion) return { status: 404, body: { error: 'Promotion introuvable' } };
        if (promotion.isActive === false) return { status: 400, body: { error: 'Promotion indisponible' } };
        const targetAmount = computePromotionSavingsTargetServer(promotion);
        if (!targetAmount || targetAmount <= 0) return { status: 400, body: { error: 'Prix promotionnel invalide' } };
        const plansL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_FILE);
        const paysL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_PAYMENTS_FILE);
        if (!plansL.ok || !paysL.ok) return { status: 500, body: { error: 'Stockage indisponible' } };
        const plans = plansL.data; const payments = paysL.data;
        let plan = plans.find((p) => p && parseInt(p.userId, 10) === userId && parseInt(p.promotionId, 10) === promotionId && p.status !== 'cancelled');
        let created = false;
        if (!plan) {
          const existingIds = new Set(plans.map((p) => String(p && p.planId)));
          let planId = Date.now(); let a = 0; while (existingIds.has(String(planId)) && a < 50) { planId = Date.now() + a + 1; a++; }
          if (existingIds.has(String(planId))) return { status: 500, body: { error: 'Impossible de generer un identifiant unique' } };
          const nowIso = new Date().toISOString();
          plan = { planId, userId, promotionId, promotionName: promotion.name || null, targetAmount, collectedAmount: 0, remainingAmount: targetAmount, status: 'active', createdAt: nowIso, updatedAt: nowIso, completedAt: null, finalOrderId: null };
          plans.push(plan);
          fs.writeFileSync(PROMOTION_SAVINGS_FILE, JSON.stringify(plans, null, 2), 'utf8');
          created = true;
        }
        // FCM (best-effort): plan crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© seulement (pas ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  la relecture idempotente).
        if (created) {
          try {
            const owner = (readJSONFile(USERS_FILE) || []).find((u) => parseInt(u && u.id, 10) === userId);
            if (owner && owner.fcmToken) sendFcmToToken(owner.fcmToken, { title: 'Achat petit ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  petit', body: 'Votre objectif d\'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©pargne a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.', type: 'savings_plan_created', data: { planId: String(plan.planId), promotionId: String(promotionId) } }).catch(() => {});
            // Notification persistante
            if (owner) {
              try {
                await createNotification(owner.id, 'savings_plan_created', 'Objectif d\'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©pargne crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©', `Votre objectif d'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©pargne pour "${promotion.name || 'promotion'}" a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.`, { planId: plan.planId, promotionId }, `savings_plan_created:${plan.planId}`);
              } catch (notifError) {
                console.error('Persistent notification error (savings_plan_created):', notifError && notifError.message ? notifError.message : 'error');
              }
            }
          } catch (_) {}
        }
        return { status: created ? 201 : 200, body: { success: true, created, plan: buildPromotionSavingsPlanView(plan, payments) } };
      } catch (e) { console.error('POST promotion savings error:', e && e.message ? e.message : e); return { status: 500, body: { error: 'Server error' } }; }
    });
    return res.status(result.status).json(result.body);
  } catch (error) { console.error('POST promotion savings outer error:', error); return res.status(500).json({ error: 'Server error' }); }
});

app.get('/api/savings/:planId', authenticateToken, async (req, res) => {
  try {
    const planId = normalizePositiveInt(req.params.planId);
    if (!planId) return res.status(400).json({ error: 'Identifiant objectif invalide' });
    const userId = normalizePositiveInt(req.user && req.user.id);
    if (!userId) return res.status(401).json({ error: 'Utilisateur non authentifie' });
    const plansL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_FILE);
    const paysL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_PAYMENTS_FILE);
    if (!plansL.ok || !paysL.ok) return res.status(500).json({ error: 'Stockage indisponible' });
    const plan = plansL.data.find((p) => p && parseInt(p.planId, 10) === planId);
    if (!plan) return res.status(404).json({ error: 'Objectif introuvable' });
    if (parseInt(plan.userId, 10) !== userId) return res.status(403).json({ error: 'Acces refuse' });
    return res.json({ success: true, plan: buildPromotionSavingsPlanView(plan, paysL.data) });
  } catch (error) { console.error('GET savings plan error:', error); return res.status(500).json({ error: 'Server error' }); }
});

app.post('/api/savings/:planId/contributions/init', authenticateToken, async (req, res) => {
  let paymentId = null;
  try {
    const planId = normalizePositiveInt(req.params.planId);
    if (!planId) return res.status(400).json({ error: 'Identifiant objectif invalide' });
    const userId = normalizePositiveInt(req.user && req.user.id);
    if (!userId) return res.status(401).json({ error: 'Utilisateur non authentifie' });
    const rawAmount = req.body && req.body.amount;
    const amount = typeof rawAmount === 'number' ? rawAmount : Number(rawAmount);
    if (!Number.isFinite(amount) || amount <= 0) return res.status(400).json({ error: 'Montant de contribution invalide' });
    const amountR = roundMoney2(amount);
    if (amountR <= 0) return res.status(400).json({ error: 'Montant de contribution invalide' });

    const initRes = await runPromotionSavingsSerialized(() => {
      try {
        const plansL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_FILE);
        const paysL = loadPromotionSavingsFileSafe(PROMOTION_SAVINGS_PAYMENTS_FILE);
        if (!plansL.ok || !paysL.ok) return { status: 500, body: { error: 'Stockage indisponible' } };
        const plans = plansL.data; const payments = paysL.data;
        const pIdx = plans.findIndex((p) => p && parseInt(p.planId, 10) === planId);
        if (pIdx === -1) return { status: 404, body: { error: 'Objectif introuvable' } };
        const plan = plans[pIdx];
        if (parseInt(plan.userId, 10) !== userId) return { status: 403, body: { error: 'Acces refuse' } };
        if (plan.status === 'completed' || plan.finalOrderId) return { status: 400, body: { error: 'Objectif deja atteint' } };
        if (plan.status === 'cancelled') return { status: 400, body: { error: 'Objectif indisponible' } };
        const promotions = readJSONFile(PROMOTIONS_FILE);
        const promotion = Array.isArray(promotions) ? promotions.find((p) => parseInt(p && p.id, 10) === parseInt(plan.promotionId, 10)) : null;
        if (!promotion) return { status: 400, body: { error: 'Promotion associee introuvable' } };
        const planPayments = payments.filter((p) => p && parseInt(p.planId, 10) === planId);
        const confirmedSum = roundMoney2(planPayments.filter((p) => p.paymentStatus === 'confirmed').reduce((s, p) => s + (Number(p.amount) || 0), 0));
        const reservedSum = roundMoney2(planPayments.filter((p) => p.paymentStatus === 'pending' || p.paymentStatus === 'initializing').reduce((s, p) => s + (Number(p.amount) || 0), 0));
        const target = roundMoney2(plan.targetAmount || 0);
        const reservedRemaining = roundMoney2(Math.max(0, target - confirmedSum - reservedSum));
        if (reservedRemaining <= 0) return { status: 400, body: { error: 'L\'objectif est deja atteint ou entierement reserve' } };
        if (amountR > reservedRemaining) return { status: 400, body: { error: 'Montant superieur au montant restant disponible', remainingAmount: reservedRemaining } };
        const existingIds = new Set(planPayments.map((p) => String(p.paymentId)));
        paymentId = Date.now(); let a = 0; while (existingIds.has(String(paymentId)) && a < 50) { paymentId = Date.now() + a + 1; a++; }
        if (existingIds.has(String(paymentId))) { paymentId = null; return { status: 500, body: { error: 'Impossible de generer un identifiant unique' } }; }
        const nowIso = new Date().toISOString();
        payments.push({ paymentId, planId, userId, promotionId: plan.promotionId, amount: amountR, transactionReference: null, paymentStatus: 'initializing', provider: 'geniuspay', createdAt: nowIso, updatedAt: nowIso, confirmedAt: null, failedAt: null });
        fs.writeFileSync(PROMOTION_SAVINGS_PAYMENTS_FILE, JSON.stringify(payments, null, 2), 'utf8');
        plans[pIdx] = { ...plan, collectedAmount: confirmedSum, remainingAmount: roundMoney2(Math.max(0, target - confirmedSum)), updatedAt: nowIso };
        fs.writeFileSync(PROMOTION_SAVINGS_FILE, JSON.stringify(plans, null, 2), 'utf8');
        const users = readJSONFile(USERS_FILE);
        const user = Array.isArray(users) ? users.find((u) => parseInt(u && u.id, 10) === userId) : null;
        return { ok: true, plan, user, amountR };
      } catch (e) { console.error('savings init reserve error:', e && e.message ? e.message : e); return { status: 500, body: { error: 'Server error' } }; }
    });
    if (!initRes || !initRes.ok) return res.status((initRes && initRes.status) || 500).json((initRes && initRes.body) || { error: 'Server error' });

    const { plan, user } = initRes;
    const customerName = (user && (user.nom || user.name || user.username)) || `Utilisateur ${userId}`;
    const rawPhone = (user && (user.numero || user.phone || user.telephone)) || (req.body && req.body.phone) || '';
    const phone = String(rawPhone || '').trim();
    const payload = {
      amount: amountR, description: `Achat petit a petit promo ${plan.promotionId} - plan ${planId}`,
      customer: { name: customerName, phone: phone.startsWith('+') ? phone : (phone ? `+225${phone}` : '') },
      metadata: { payment_type: 'promotion_savings_contribution', plan_id: String(planId), contribution_id: String(paymentId), user_id: String(userId), promotion_id: String(plan.promotionId) },
    };
    let response, data = null;
    try {
      response = await fetch('https://geniuspay.ci/api/v1/merchant/payments', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': GENIUSPAY_API_KEY, 'X-API-Secret': GENIUSPAY_SECRET_KEY }, body: JSON.stringify(payload) });
      data = await response.json().catch(() => null);
    } catch (fetchError) {
      // Aucun checkout_url/reference exploitable obtenu (erreur reseau) -> marquer failed pour liberer la reservation. Ecriture verifiee; si incertaine, on signale l'echec sans mentir sur l'etat.
      let mark = { ok: false };
      try { mark = await runPromotionSavingsSerialized(() => markSavingsContributionFailedIfInitializing(paymentId, 'provider_fetch_error')); } catch (_) {}
      if (!mark || !mark.ok) console.error('savings init: unable to persist failed state after fetch error', paymentId);
      return res.status(502).json({ error: 'Echec d\'initialisation du paiement GeniusPay' });
    }
    if (!response || !response.ok || !data || data.success === false) {
      // Reponse provider rejetee (pas de paiement confirme) -> marquer failed pour liberer la reservation.
      let mark = { ok: false };
      try { mark = await runPromotionSavingsSerialized(() => markSavingsContributionFailedIfInitializing(paymentId, 'provider_rejected')); } catch (_) {}
      if (!mark || !mark.ok) console.error('savings init: unable to persist failed state after provider rejection', paymentId);
      return res.status(502).json({ error: 'Echec d\'initialisation du paiement GeniusPay' });
    }
    const checkoutUrl = data && data.data && data.data.checkout_url;
    const reference = data && data.data && data.data.reference;
    if (typeof checkoutUrl !== 'string' || !checkoutUrl.trim() || reference == null || String(reference).trim() === '') {
      // Reponse invalide (pas de checkout_url/reference) -> pas de paiement initiable cote client; marquer failed.
      let mark = { ok: false };
      try { mark = await runPromotionSavingsSerialized(() => markSavingsContributionFailedIfInitializing(paymentId, 'invalid_provider_response')); } catch (_) {}
      if (!mark || !mark.ok) console.error('savings init: unable to persist failed state after invalid provider response', paymentId);
      return res.status(502).json({ error: 'Reponse GeniusPay invalide (checkout_url/reference manquants)' });
    }
    // Reference/checkout valides recus: passage pending CRITIQUE. Ne JAMAIS marquer failed si cette ecriture echoue (un paiement peut etre effectue avec cette reference).
    let pendingRes = null;
    try { pendingRes = await runPromotionSavingsSerialized(() => markSavingsContributionPending(paymentId, String(reference).trim(), checkoutUrl)); } catch (pe) { pendingRes = { ok: false, error: pe && pe.message ? pe.message : 'write_error' }; }
    if (!pendingRes || !pendingRes.ok) {
      console.error('savings init: pending write failed after valid provider response (do NOT mark failed; reference may be payable)', paymentId, pendingRes && pendingRes.error);
      return res.status(500).json({ error: 'Paiement initialise chez GeniusPay mais enregistrement local incertain. Ne renvoyez pas de paiement; contactez le support avec la reference.', reference: String(reference).trim(), contribution: { paymentId, planId, userId, amount: amountR, paymentStatus: 'initializing' } });
    }
    // FCM (best-effort, aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s init rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ussie): contribution initiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e, en attente webhook.
    try {
      if (owner) {
        if (owner.fcmToken) {
          sendFcmToToken(owner.fcmToken, { title: "Versement initie", body: "Votre paiement est en attente de confirmation.", type: 'savings_contribution_initiated', data: { planId: String(planId), contributionId: String(paymentId) } }).catch(() => {});
        }
        try {
          await createNotification(
            owner.id,
            'savings_contribution_initiated',
            'Versement initiÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©',
            `Votre versement de ${amountR.toLocaleString()} FCFA pour votre objectif d'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©pargne #${planId} est en attente de confirmation.`,
            { planId, contributionId: paymentId, amount: amountR },
            `savings_contribution:${planId}:${paymentId}:initiated`
          );
        } catch (notifError) {
          console.error('Persistent notification error (savings_contribution_initiated):', notifError && notifError.message ? notifError.message : 'error');
        }
      }
    } catch (_) {}
    return res.json({ success: true, checkout_url: checkoutUrl, reference: String(reference).trim(), contribution: { paymentId, planId, userId, amount: amountR, paymentStatus: 'pending' } });
  } catch (error) {
    console.error('Promotion savings contribution init error:', error);
    // Erreur inattendue: ne marquer failed que si l'ecriture confirme (et seulement depuis initializing). Ne pas convertir en echec confirme sans preuve.
    try {
      if (paymentId != null) {
        const mark = await runPromotionSavingsSerialized(() => markSavingsContributionFailedIfInitializing(paymentId, 'unexpected_error'));
        if (!mark || !mark.ok) console.error('savings init: unable to persist failed state after unexpected error', paymentId);
      }
    } catch (_) {}
    return res.status(500).json({ error: 'Server error' });
  }
});

// ===== DJASSACI LIVRAISON ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â PHASE 1 : CANDIDATURE LIVREUR =====

function generateLivreurApplicationId() {
  return `livreur_app_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
}

// Signature Cloudinary sÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©curisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e pour documents sensibles des livreurs
app.get('/api/cloudinary/signature', authenticateToken, (req, res) => {
  try {
    const allowedFolders = ['livreurs/profils', 'livreurs/identites', 'livreurs/permis', 'livreurs/vehicules'];
    const folder = String(req.query.folder || '');
    if (!allowedFolders.includes(folder)) {
      return res.status(400).json({ error: 'Dossier non autorisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    }
    const timestamp = Math.round(Date.now() / 1000);
    const publicId = `livreurs/${req.user.id}/${crypto.randomUUID()}`;
    const params = {
      folder,
      public_id: publicId,
      timestamp,
      type: 'authenticated',
    };
    const toSign = Object.keys(params).sort().map((k) => `${k}=${params[k]}`).join('&');
    const signature = crypto.createHash('sha1').update(toSign + (process.env.CLOUDINARY_API_SECRET || '')).digest('hex');
    // Cloudinary official requires HMAC-SHA1 of params + secret appended? Actually signature = sha1(params + secret)
    res.json({
      signature,
      timestamp,
      cloudName: process.env.CLOUDINARY_CLOUD_NAME || 'drnoh6zfx',
      apiKey: process.env.CLOUDINARY_API_KEY || '',
      folder,
      publicId,
      type: 'authenticated',
      expiresAt: timestamp + 300,
    });
  } catch (e) {
    res.status(500).json({ error: 'Erreur signature Cloudinary' });
  }
});

// Soumettre une candidature livreur
app.post('/api/livreurs/apply', authenticateToken, async (req, res) => {
  try {
    const userId = req.user.id;
    const applications = readJSONFile(LIVREURS_FILE);
    const existingActive = applications.find((a) => a.userId === userId && ['en_attente', 'infos_demandees', 'acceptee'].includes(a.status));
    if (existingActive) {
      return res.status(409).json({ error: 'Une candidature active existe dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  pour ce compte' });
    }
    const body = req.body || {};
    const required = ['nom', 'prenom', 'telephone', 'ville', 'commune', 'quartier', 'vehicleType', 'vehicleBrand', 'workZone'];
    for (const field of required) {
      if (!body[field] || String(body[field]).trim() === '') {
        return res.status(400).json({ error: `Champ obligatoire manquant: ${field}` });
      }
    }
    if (!body.documents || !body.documents.identity || !body.documents.vehicle) {
      return res.status(400).json({ error: 'Documents obligatoires manquants' });
    }
    if (body.confirmation !== true) {
      return res.status(400).json({ error: 'Confirmation requise' });
    }
    const now = new Date().toISOString();
    const application = {
      id: generateLivreurApplicationId(),
      userId,
      personal: {
        nom: String(body.nom).trim(),
        prenom: String(body.prenom).trim(),
        telephone: String(body.telephone).trim(),
        ville: String(body.ville).trim(),
        commune: String(body.commune).trim(),
        quartier: String(body.quartier).trim(),
        profilePhoto: body.profilePhoto || null,
      },
      vehicle: {
        type: String(body.vehicleType).trim(),
        brand: String(body.vehicleBrand).trim(),
        model: body.vehicleModel ? String(body.vehicleModel).trim() : '',
        plate: body.vehiclePlate ? String(body.vehiclePlate).trim() : '',
        workZone: String(body.workZone).trim(),
      },
      documents: (() => {
        const normalizeDoc = (value, resourceType = 'image') => {
          if (!value) return null;
          if (typeof value === 'object') return value;
          const m = String(value).match(/\/v(\d+)\/(.+)$/);
          if (m) {
            return { public_id: m[2].replace(/\.[^.]+$/, ''), version: m[1], resource_type: resourceType, url: value };
          }
          return { public_id: null, version: null, resource_type: resourceType, url: value };
        };
        return {
          identity: normalizeDoc(body.documents.identity),
          license: normalizeDoc(body.documents.license),
          vehicle: normalizeDoc(body.documents.vehicle),
          others: Array.isArray(body.documents.others) ? body.documents.others.map((v) => normalizeDoc(v)) : [],
        };
      })(),
      status: 'en_attente',
      submittedAt: now,
      updatedAt: now,
      decision: null,
      history: [{ action: 'submitted', at: now, by: userId }],
    };
    applications.push(application);
    const ok = writeJSONFile(LIVREURS_FILE, applications);
    if (!ok) return res.status(500).json({ error: 'Erreur enregistrement candidature' });
    try { createNotification(userId, 'livreur_application_submitted', 'Candidature envoyÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', 'Votre demande pour devenir livreur DJASSACI a bien ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© reÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§ue.', { applicationId: application.id }, `livreur_apply:${application.id}`); } catch (e) {}
    res.status(201).json({ success: true, applicationId: application.id, status: application.status });
  } catch (e) {
    console.error('Erreur /api/livreurs/apply:', e && e.message ? e.message : e);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Consulter sa candidature
app.get('/api/livreurs/my-application', authenticateToken, (req, res) => {
  try {
    const applications = readJSONFile(LIVREURS_FILE);
    const mine = applications
      .filter((a) => a.userId === req.user.id)
      .sort((a, b) => new Date(b.submittedAt) - new Date(a.submittedAt));
    if (mine.length === 0) return res.json({ application: null });
    const app = mine[0];
    if (app.status === 'acceptee') {
      const users = readJSONFile(USERS_FILE);
      const uIdx = users.findIndex((u) => u.id === app.userId);
      if (uIdx !== -1 && users[uIdx].suspended !== true) {
        if (app.isActive !== true) {
          const now = new Date().toISOString();
          app.isActive = true;
          app.isAvailable = false;
          app.activatedAt = app.activatedAt || now;
          app.updatedAt = now;
          app.history = app.history || [];
          app.history.push({ action: 'activated_sync', at: now, by: 'system' });
          writeJSONFile(LIVREURS_FILE, applications);
        }
        if (users[uIdx].isLivreur !== true || users[uIdx].livreurApplicationId !== app.id) {
          users[uIdx] = { ...users[uIdx], isLivreur: true, livreurApplicationId: app.id };
          writeJSONFile(USERS_FILE, users);
        }
      }
    }
    res.json({ application: app });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Mettre ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  jour une candidature en infos demandÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es (complÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tion par l'utilisateur)
app.put('/api/livreurs/my-application', authenticateToken, async (req, res) => {
  try {
    const userId = req.user.id;
    const applications = readJSONFile(LIVREURS_FILE);
    const idx = applications.findIndex((a) => a.userId === userId && a.status === 'infos_demandees');
    if (idx === -1) return res.status(404).json({ error: 'Aucune candidature ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  complÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ter' });
    const body = req.body || {};
    if (body.personal) applications[idx].personal = { ...applications[idx].personal, ...body.personal };
    if (body.vehicle) applications[idx].vehicle = { ...applications[idx].vehicle, ...body.vehicle };
    if (body.documents) applications[idx].documents = { ...applications[idx].documents, ...body.documents };
    applications[idx].status = 'en_attente';
    applications[idx].updatedAt = new Date().toISOString();
    applications[idx].history = applications[idx].history || [];
    applications[idx].history.push({ action: 'completed_info', at: applications[idx].updatedAt, by: userId });
    const ok = writeJSONFile(LIVREURS_FILE, applications);
    if (!ok) return res.status(500).json({ error: 'Erreur mise ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  jour' });
    res.json({ success: true, status: applications[idx].status });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// ===== DJASSACI LIVRAISON ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â PHASE 2 : ROUTES ADMIN LIVREURS =====

function getLivreurApplicationById(id) {
  const apps = readJSONFile(LIVREURS_FILE);
  return apps.find((a) => a.id === id);
}

function saveLivreurApplications(apps) {
  return writeJSONFile(LIVREURS_FILE, apps);
}

// Liste des candidatures (admin)
app.get('/api/admin/livreurs/applications', authenticateToken, requireAdmin, (req, res) => {
  try {
    let apps = readJSONFile(LIVREURS_FILE);
    const status = req.query.status ? String(req.query.status) : null;
    const search = req.query.search ? String(req.query.search).toLowerCase() : null;
    if (status) apps = apps.filter((a) => a.status === status);
    if (search) apps = apps.filter((a) => {
      const p = a.personal || {};
      return [p.nom, p.prenom, p.telephone].some((v) => String(v || '').toLowerCase().includes(search));
    });
    apps = apps.sort((a, b) => new Date(b.submittedAt) - new Date(a.submittedAt));
    const list = apps.map((a) => ({
      id: a.id,
      userId: a.userId,
      nom: a.personal?.nom,
      prenom: a.personal?.prenom,
      telephone: a.personal?.telephone,
      ville: a.personal?.ville,
      commune: a.personal?.commune,
      vehicleType: a.vehicle?.type,
      submittedAt: a.submittedAt,
      status: a.status,
    }));
    const stats = {
      total: apps.length,
      en_attente: apps.filter((a) => a.status === 'en_attente').length,
      acceptee: apps.filter((a) => a.status === 'acceptee').length,
      refusee: apps.filter((a) => a.status === 'refusee').length,
      infos_demandees: apps.filter((a) => a.status === 'infos_demandees').length,
    };
    res.json({ applications: list, stats });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// DÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tail candidature (admin)
app.get('/api/admin/livreurs/applications/:id', authenticateToken, requireAdmin, (req, res) => {
  try {
    const appData = getLivreurApplicationById(req.params.id);
    if (!appData) return res.status(404).json({ error: 'Candidature introuvable' });
    res.json({ application: appData });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// URL temporaire document (admin)
app.get('/api/admin/livreurs/applications/:id/document-url', authenticateToken, requireAdmin, (req, res) => {
  try {
    const appData = getLivreurApplicationById(req.params.id);
    if (!appData) return res.status(404).json({ error: 'Candidature introuvable' });
    const docType = String(req.query.type || '');
    let docValue = appData.documents?.[docType];
    if (docType === 'profile' && !docValue) {
      docValue = appData.personal?.profilePhoto;
    }
    if (!docValue) return res.status(404).json({ error: 'Document introuvable' });
    const url = typeof docValue === 'object' ? (docValue.url || docValue.secure_url) : String(docValue);
    if (!url) return res.status(404).json({ error: 'URL introuvable' });
    res.json({ url, expiresIn: null });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Accepter
app.post('/api/admin/livreurs/applications/:id/approve', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const apps = readJSONFile(LIVREURS_FILE);
    const idx = apps.findIndex((a) => a.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Candidature introuvable' });
    if (!['en_attente', 'infos_demandees'].includes(apps[idx].status)) {
      return res.status(400).json({ error: 'Statut non modifiable' });
    }
    const now = new Date().toISOString();
    apps[idx].status = 'acceptee';
    apps[idx].updatedAt = now;
    apps[idx].decision = { adminId: req.user.id, decidedAt: now, reason: null };
    apps[idx].history = apps[idx].history || [];
    apps[idx].history.push({ action: 'approved', at: now, by: req.user.id });
    const ok = saveLivreurApplications(apps);
    if (!ok) return res.status(500).json({ error: 'Erreur enregistrement' });

    // Activation automatique du compte livreur
    apps[idx].isActive = true;
    apps[idx].isAvailable = false;
    apps[idx].activatedAt = now;
    apps[idx].activatedBy = req.user.id;
    apps[idx].updatedAt = now;
    apps[idx].history.push({ action: 'activated', at: now, by: req.user.id });

    const okApps2 = saveLivreurApplications(apps);
    if (!okApps2) return res.status(500).json({ error: 'Erreur enregistrement candidature' });

    const userId = apps[idx].userId;
    const users = readJSONFile(USERS_FILE);
    const uIdx = users.findIndex((u) => u.id === userId);
    if (uIdx === -1) {
      apps[idx].isActive = false;
      apps[idx].isAvailable = undefined;
      apps[idx].activatedAt = undefined;
      apps[idx].activatedBy = undefined;
      saveLivreurApplications(apps);
      return res.status(404).json({ error: 'Utilisateur introuvable' });
    }
    users[uIdx] = { ...users[uIdx], isLivreur: true, livreurApplicationId: apps[idx].id };
    const okUsers = writeJSONFile(USERS_FILE, users);
    if (!okUsers) {
      apps[idx].isActive = false;
      apps[idx].isAvailable = undefined;
      apps[idx].activatedAt = undefined;
      apps[idx].activatedBy = undefined;
      saveLivreurApplications(apps);
      return res.status(500).json({ error: 'Erreur enregistrement utilisateur' });
    }

    try { createNotification(userId, 'livreur_application_approved', 'Candidature acceptÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', 'FÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©licitations ! Votre candidature a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© acceptÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e et votre compte livreur est activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.', { applicationId: apps[idx].id }, `livreur_approve:${apps[idx].id}`); } catch (e) {}
    try { createNotification(userId, 'livreur_activated', 'Compte livreur activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©', 'Votre compte livreur DJASSACI est maintenant activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.', { applicationId: apps[idx].id }, `livreur_activate:${apps[idx].id}`); } catch (e) {}
    res.json({ success: true, status: 'acceptee', isActive: true });
    return;
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Refuser
app.post('/api/admin/livreurs/applications/:id/reject', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const reason = String(req.body?.reason || '').trim();
    if (!reason) return res.status(400).json({ error: 'Motif obligatoire' });
    const apps = readJSONFile(LIVREURS_FILE);
    const idx = apps.findIndex((a) => a.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Candidature introuvable' });
    if (!['en_attente', 'infos_demandees'].includes(apps[idx].status)) {
      return res.status(400).json({ error: 'Statut non modifiable' });
    }
    const now = new Date().toISOString();
    apps[idx].status = 'refusee';
    apps[idx].updatedAt = now;
    apps[idx].decision = { adminId: req.user.id, decidedAt: now, reason };
    apps[idx].history = apps[idx].history || [];
    apps[idx].history.push({ action: 'rejected', at: now, by: req.user.id, reason });
    const ok = saveLivreurApplications(apps);
    if (!ok) return res.status(500).json({ error: 'Erreur enregistrement' });
    try { createNotification(apps[idx].userId, 'livreur_application_rejected', 'Candidature refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', `Votre candidature a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e: ${reason}`, { applicationId: apps[idx].id }, `livreur_reject:${apps[idx].id}`); } catch (e) {}
    res.json({ success: true, status: 'refusee' });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Demander infos
app.post('/api/admin/livreurs/applications/:id/request-info', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const message = String(req.body?.message || '').trim();
    if (!message) return res.status(400).json({ error: 'Message obligatoire' });
    const apps = readJSONFile(LIVREURS_FILE);
    const idx = apps.findIndex((a) => a.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Candidature introuvable' });
    if (apps[idx].status !== 'en_attente') {
      return res.status(400).json({ error: 'Statut non modifiable' });
    }
    const now = new Date().toISOString();
    apps[idx].status = 'infos_demandees';
    apps[idx].updatedAt = now;
    apps[idx].decision = { adminId: req.user.id, decidedAt: now, message };
    apps[idx].history = apps[idx].history || [];
    apps[idx].history.push({ action: 'request_info', at: now, by: req.user.id, message });
    const ok = saveLivreurApplications(apps);
    if (!ok) return res.status(500).json({ error: 'Erreur enregistrement' });
    try { createNotification(apps[idx].userId, 'livreur_application_info_requested', 'Informations complÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©mentaires requises', message, { applicationId: apps[idx].id }, `livreur_info:${apps[idx].id}`); } catch (e) {}
    res.json({ success: true, status: 'infos_demandees' });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Activer un livreur (admin)
app.post('/api/admin/livreurs/applications/:id/activate', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const apps = readJSONFile(LIVREURS_FILE);
    const idx = apps.findIndex((a) => a.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Candidature introuvable' });
    if (apps[idx].status !== 'acceptee') return res.status(400).json({ error: 'Candidature non acceptÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
    if (apps[idx].isActive === true) return res.status(400).json({ error: 'DÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });

    const now = new Date().toISOString();
    const userId = apps[idx].userId;

    // Mise ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  jour candidature
    apps[idx].isActive = true;
    apps[idx].isAvailable = false;
    apps[idx].activatedAt = now;
    apps[idx].activatedBy = req.user.id;
    apps[idx].updatedAt = now;
    apps[idx].history = apps[idx].history || [];
    apps[idx].history.push({ action: 'activated', at: now, by: req.user.id });

    const okApps = writeJSONFile(LIVREURS_FILE, apps);
    if (!okApps) return res.status(500).json({ error: 'Erreur enregistrement candidature' });

    // Mise ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  jour utilisateur
    const users = readJSONFile(USERS_FILE);
    const uIdx = users.findIndex((u) => u.id === userId);
    if (uIdx === -1) {
      // rollback candidature
      apps[idx].isActive = false;
      apps[idx].isAvailable = undefined;
      apps[idx].activatedAt = undefined;
      apps[idx].activatedBy = undefined;
      writeJSONFile(LIVREURS_FILE, apps);
      return res.status(404).json({ error: 'Utilisateur introuvable' });
    }
    users[uIdx] = { ...users[uIdx], isLivreur: true, livreurApplicationId: apps[idx].id };
    const okUsers = writeJSONFile(USERS_FILE, users);
    if (!okUsers) {
      // rollback candidature
      apps[idx].isActive = false;
      apps[idx].isAvailable = undefined;
      apps[idx].activatedAt = undefined;
      apps[idx].activatedBy = undefined;
      writeJSONFile(LIVREURS_FILE, apps);
      return res.status(500).json({ error: 'Erreur enregistrement utilisateur' });
    }

    try { createNotification(userId, 'livreur_activated', 'Compte livreur activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©', 'Votre compte livreur DJASSACI est maintenant activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©.', { applicationId: apps[idx].id }, `livreur_activate:${apps[idx].id}`); } catch (e) {}

    res.json({ success: true, isActive: true });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

const requireLivreur = (req, res, next) => {
  if (!req.user || !req.user.id) {
    return res.status(401).json({ error: 'Authentification requise' });
  }
  const users = readJSONFile(USERS_FILE);
  const dbUser = users.find((u) => u.id === req.user.id);
  if (!dbUser) return res.status(404).json({ error: 'Utilisateur introuvable' });
  if (dbUser.suspended === true) return res.status(403).json({ error: 'Compte suspendu' });
  if (dbUser.isLivreur !== true) return res.status(403).json({ error: 'AccÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s livreur requis' });
  const apps = readJSONFile(LIVREURS_FILE);
  const app = apps.find((a) => a.id === dbUser.livreurApplicationId && a.userId === dbUser.id);
  if (!app) return res.status(403).json({ error: 'Candidature introuvable' });
  if (app.status !== 'acceptee' || app.isActive !== true) return res.status(403).json({ error: 'Livreur non activÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
  next();
};

// ===== DJASSACI LIVRAISON ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â PHASE 4 : LIVRAISONS =====

function haversineKm(lat1, lon1, lat2, lon2) {
  const R = 6371;
  const dLat = (lat2 - lat1) * Math.PI / 180;
  const dLon = (lon2 - lon1) * Math.PI / 180;
  const a = Math.sin(dLat/2)**2 + Math.cos(lat1*Math.PI/180)*Math.cos(lat2*Math.PI/180)*Math.sin(dLon/2)**2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
}

function getEncryptionKey() {
  const raw = process.env.DELIVERY_CODE_ENCRYPTION_KEY;
  if (!raw || !/^[0-9a-fA-F]{64}$/.test(raw)) return null;
  return Buffer.from(raw, 'hex');
}

function encryptCode(code) {
  const key = getEncryptionKey();
  if (!key) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(code, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    data: enc.toString('base64'),
  };
}

function decryptCode(payload) {
  const key = getEncryptionKey();
  if (!key || !payload) return null;
  try {
    const iv = Buffer.from(payload.iv, 'base64');
    const tag = Buffer.from(payload.tag, 'base64');
    const data = Buffer.from(payload.data, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const dec = Buffer.concat([decipher.update(data), decipher.final()]);
    return dec.toString('utf8');
  } catch (e) {
    return null;
  }
}
function withAssignmentLock(fn) {
  const next = assignmentLock.then(() => fn());
  assignmentLock = next.catch(() => {});
  return next;
}

function attemptAssignLivreur(livraison) {
  const livreurs = readJSONFile(LIVREURS_FILE);
  const candidates = livreurs.filter((l) =>
    l.isLivreur === true && l.isActive === true && l.isAvailable === true && l.suspended !== true &&
    l.latitude != null && l.longitude != null
  );
  if (candidates.length === 0) return null;
  let best = null; let bestDist = Infinity;
  for (const l of candidates) {
    const d = haversineKm(l.latitude, l.longitude, livraison.pickupLatitude, livraison.pickupLongitude);
    if (d < bestDist) { bestDist = d; best = l; }
  }
  return best ? { livreur: best, distance: bestDist } : null;
}

// CrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©er une livraison
app.post('/api/livraisons', authenticateToken, async (req, res) => {
  try {
    const body = req.body || {};
    const required = ['buyerName','buyerPhone','pickupAddress','pickupLatitude','pickupLongitude','deliveryAddress'];
    for (const f of required) {
      if (body[f] === undefined || body[f] === null || String(body[f]).trim() === '') {
        return res.status(400).json({ error: `Champ obligatoire manquant: ${f}` });
      }
    }
    if (body.orderId) {
      const orders = readJSONFile(ORDERS_FILE);
      const order = orders.find((o) => String(o.id) === String(body.orderId) || String(o.orderNumber) === String(body.orderId));
      if (!order) return res.status(400).json({ error: 'Commande introuvable' });
      if (String(order.utilisateurId || order.vendeur) !== String(req.user.id) && String(order.vendeur) !== String(req.user.id)) {
        // allow if seller owns
      }
      if (String(order.vendeur || order.sellerId || '') !== String(req.user.id) && String(order.utilisateurId || '') !== String(req.user.id)) {
        return res.status(403).json({ error: 'Commande non autorisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e' });
      }
    }
    const plat = Number(body.pickupLatitude), plon = Number(body.pickupLongitude);
    if (![plat,plon].every(Number.isFinite)) return res.status(400).json({ error: 'CoordonnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es GPS invalides' });
    const dlatRaw = body.deliveryLatitude, dlonRaw = body.deliveryLongitude;
    const hasDeliveryCoords = dlatRaw !== undefined && dlatRaw !== null && String(dlatRaw).trim() !== '' && dlonRaw !== undefined && dlonRaw !== null && String(dlonRaw).trim() !== '';
    const dlat = hasDeliveryCoords ? Number(dlatRaw) : null;
    const dlon = hasDeliveryCoords ? Number(dlonRaw) : null;
    if (hasDeliveryCoords && ![dlat,dlon].every(Number.isFinite)) return res.status(400).json({ error: 'CoordonnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es GPS invalides' });
    let dist = null;
    let fee = null;
    if (hasDeliveryCoords) {
      dist = haversineKm(plat, plon, dlat, dlon);
      if (!Number.isFinite(dist) || dist < 0) return res.status(400).json({ error: 'Distance invalide' });
      const feePerKm = Number(process.env.DELIVERY_FEE_PER_KM || 500);
      fee = Math.max(500, Math.round(dist * feePerKm));
    }
    const code = String(crypto.randomInt(100000, 1000000));
    const codeHash = crypto.createHash('sha256').update(code + (process.env.DELIVERY_CODE_SECRET || 'djassa')).digest('hex');
    const encrypted = encryptCode(code);
    if (!encrypted) return res.status(500).json({ error: 'ClÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© de chiffrement manquante ou invalide' });
    const users = readJSONFile(USERS_FILE);
    const seller = users.find((u) => u.id === req.user.id) || {};
        const sellerName = `${seller.prenom || ''} ${seller.nom || ''}`.trim() || null;
    const sellerPhone = seller.numero || null;
    const now = new Date().toISOString();
    const expiresAt = new Date(Date.now() + 24*60*60*1000).toISOString();
    const livraison = {
      id: `livraison_${Date.now()}_${Math.random().toString(36).slice(2,8)}`,
      sellerId: req.user.id,
      buyerName: String(body.buyerName).trim(),
      sellerName,
      sellerPhone,
      buyerPhone: String(body.buyerPhone).trim(),
      pickupAddress: String(body.pickupAddress).trim(),
      pickupLatitude: plat,
      pickupLongitude: plon,
      deliveryAddress: String(body.deliveryAddress).trim(),
      deliveryLatitude: dlat,
      deliveryLongitude: dlon,
      packageDescription: body.packageDescription ? String(body.packageDescription).trim() : '',
      deliveryFee: fee,
      distance: dist,
      deliveryFeeStatus: fee === null ? 'a_calculer' : 'calcule',
      confirmationCodeHash: codeHash,
      confirmationCodeEncrypted: encrypted,
      confirmationCodeCreatedAt: now,
      confirmationCodeExpiresAt: expiresAt,
      confirmationCodeUsedAt: null,
      confirmationAttempts: 0,
      confirmationBlocked: false,
      deliveredAt: null,
      status: 'en_attente_livreur',
      assignedLivreurId: null,
      assignedAt: null,
      orderId: body.orderId || null,
      createdAt: now,
      updatedAt: now,
      history: [{ action: 'created', at: now, by: req.user.id }],
    };
    await withAssignmentLock(async () => {
      const assigned = attemptAssignLivreur(livraison);
      if (assigned) {
        livraison.status = 'attribuee';
        livraison.assignedLivreurId = assigned.livreur.id;
        livraison.assignedAt = now;
        livraison.history.push({ action: 'assigned', at: now, by: 'system', livreurId: assigned.livreur.id });
        const livreurs = readJSONFile(LIVREURS_FILE);
        const li = livreurs.findIndex((l) => l.id === assigned.livreur.id);
        if (li !== -1) { livreurs[li].isAvailable = false; writeJSONFile(LIVREURS_FILE, livreurs); }
        try { createNotification(assigned.livreur.id, 'livraison_assigned', 'Nouvelle mission', 'Une nouvelle livraison vous a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© attribuÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.', { livraisonId: livraison.id }, `livraison_assign:${livraison.id}`); } catch (e) {}
        try { createNotification(req.user.id, 'livraison_created', 'Livraison crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', 'Votre demande de livraison a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e et attribuÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.', { livraisonId: livraison.id }, `livraison_created:${livraison.id}`); } catch (e) {}
      } else {
        try { createNotification(req.user.id, 'livraison_created', 'Livraison crÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', 'Votre demande de livraison est en attente dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢un livreur.', { livraisonId: livraison.id }, `livraison_created:${livraison.id}`); } catch (e) {}
      }
      const all = readJSONFile(LIVRAISONS_FILE);
      all.push(livraison);
      writeJSONFile(LIVRAISONS_FILE, all);
    });
    res.status(201).json({ success: true, livraison });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Livreur: disponibilitÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©
app.put('/api/livreurs/availability', authenticateToken, requireLivreur, async (req, res) => {
  try {
    await withAssignmentLock(async () => {
      const available = req.body?.available === true;
      const livreurs = readJSONFile(LIVREURS_FILE);
      const idx = livreurs.findIndex((l) => l.userId === req.user.id);
      if (idx === -1) { res.status(404).json({ error: 'Livreur introuvable' }); return; }
      livreurs[idx].isAvailable = available;
      livreurs[idx].updatedAt = new Date().toISOString();
      writeJSONFile(LIVREURS_FILE, livreurs);
      if (available) {
        const livraisons = readJSONFile(LIVRAISONS_FILE);
        for (const lv of livraisons) {
          if (lv.status === 'en_attente_livreur') {
            const assigned = attemptAssignLivreur(lv);
            if (assigned && assigned.livreur.id === livreurs[idx].id) {
              lv.status = 'attribuee';
              lv.assignedLivreurId = assigned.livreur.id;
              lv.assignedAt = new Date().toISOString();
              lv.history = lv.history || [];
              lv.history.push({ action: 'assigned', at: lv.assignedAt, by: 'system', livreurId: assigned.livreur.id });
              livreurs[idx].isAvailable = false;
              writeJSONFile(LIVREURS_FILE, livreurs);
              writeJSONFile(LIVRAISONS_FILE, livraisons);
              try { createNotification(assigned.livreur.id, 'livraison_assigned', 'Nouvelle mission', 'Une nouvelle livraison vous a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© attribuÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.', { livraisonId: lv.id }, `livraison_assign:${lv.id}`); } catch (e) {}
              break;
            }
          }
        }
      }
      res.json({ success: true, isAvailable: available });
    });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Livreur: position GPS
app.put('/api/livreurs/location', authenticateToken, requireLivreur, async (req, res) => {
  try {
    const lat = Number(req.body?.latitude);
    const lon = Number(req.body?.longitude);
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) return res.status(400).json({ error: 'CoordonnÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©es invalides' });
    const livreurs = readJSONFile(LIVREURS_FILE);
    const idx = livreurs.findIndex((l) => l.userId === req.user.id);
    if (idx === -1) return res.status(404).json({ error: 'Livreur introuvable' });
    livreurs[idx].latitude = lat;
    livreurs[idx].longitude = lon;
    livreurs[idx].updatedAt = new Date().toISOString();
    writeJSONFile(LIVREURS_FILE, livreurs);
    res.json({ success: true });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Livreur: mes missions
app.get('/api/livreurs/missions', authenticateToken, requireLivreur, (req, res) => {
  try {
    const livreurs = readJSONFile(LIVREURS_FILE);
    const l = livreurs.find((x) => x.userId === req.user.id);
    const livraisons = readJSONFile(LIVRAISONS_FILE).filter((lv) => lv.assignedLivreurId === l.id);
    res.json({ missions: livraisons });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Vendeur: mes livraisons
app.get('/api/livraisons/my', authenticateToken, (req, res) => {
  try {
    const list = readJSONFile(LIVRAISONS_FILE).filter((lv) => lv.sellerId === req.user.id);
    res.json({ livraisons: list });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// DÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tail livraison (vendeur/livreur/admin)
app.get('/api/livraisons/:id', authenticateToken, (req, res) => {
  try {
    const lv = readJSONFile(LIVRAISONS_FILE).find((x) => x.id === req.params.id);
    if (!lv) return res.status(404).json({ error: 'Livraison introuvable' });
    const users = readJSONFile(USERS_FILE);
    const u = users.find((x) => x.id === req.user.id);
    const isAdmin = u && u.role === 'admin';
    const isSeller = lv.sellerId === req.user.id;
    const livreurs = readJSONFile(LIVREURS_FILE);
    const l = livreurs.find((x) => x.userId === req.user.id);
    const isLivreur = l && lv.assignedLivreurId === l.id;
    if (!isAdmin && !isSeller && !isLivreur) return res.status(403).json({ error: 'AccÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    res.json({ livraison: lv });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Statut: rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cupÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©
app.put('/api/livraisons/:id/pickup', authenticateToken, requireLivreur, async (req, res) => {
  try {
    const all = readJSONFile(LIVRAISONS_FILE);
    const idx = all.findIndex((x) => x.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Livraison introuvable' });
    const livreurs = readJSONFile(LIVREURS_FILE);
    const l = livreurs.find((x) => x.userId === req.user.id);
    if (!l || all[idx].assignedLivreurId !== l.id) return res.status(403).json({ error: 'AccÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    if (all[idx].status !== 'attribuee') return res.status(400).json({ error: 'Statut invalide' });
    const now = new Date().toISOString();
    all[idx].status = 'recuperee';
    all[idx].updatedAt = now;
    all[idx].history = all[idx].history || [];
    all[idx].history.push({ action: 'picked_up', at: now, by: req.user.id });
    writeJSONFile(LIVRAISONS_FILE, all);
    try { createNotification(all[idx].sellerId, 'livraison_picked_up', 'Colis rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cupÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©', 'Le colis a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cupÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© par le livreur.', { livraisonId: all[idx].id }, `livraison_pickup:${all[idx].id}`); } catch (e) {}
    res.json({ success: true, status: 'recuperee' });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Statut: en cours
app.put('/api/livraisons/:id/in-progress', authenticateToken, requireLivreur, async (req, res) => {
  try {
    const all = readJSONFile(LIVRAISONS_FILE);
    const idx = all.findIndex((x) => x.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Livraison introuvable' });
    const livreurs = readJSONFile(LIVREURS_FILE);
    const l = livreurs.find((x) => x.userId === req.user.id);
    if (!l || all[idx].assignedLivreurId !== l.id) return res.status(403).json({ error: 'AccÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    if (all[idx].status !== 'recuperee') return res.status(400).json({ error: 'Statut invalide' });
    const now = new Date().toISOString();
    all[idx].status = 'en_cours';
    all[idx].updatedAt = now;
    all[idx].history = all[idx].history || [];
    all[idx].history.push({ action: 'in_progress', at: now, by: req.user.id });
    writeJSONFile(LIVRAISONS_FILE, all);
    try { createNotification(all[idx].sellerId, 'livraison_in_progress', 'Livraison en cours', 'La livraison est en cours.', { livraisonId: all[idx].id }, `livraison_progress:${all[idx].id}`); } catch (e) {}
    res.json({ success: true, status: 'en_cours' });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Statut: livrÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e
app.put('/api/livraisons/:id/deliver', authenticateToken, requireLivreur, async (req, res) => {
  return res.status(400).json({ error: 'Utiliser /api/livraisons/:id/confirm-delivery avec le code' });
});

// Annulation
app.put('/api/livraisons/:id/cancel', authenticateToken, async (req, res) => {
  try {
    const all = readJSONFile(LIVRAISONS_FILE);
    const idx = all.findIndex((x) => x.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Livraison introuvable' });
    const users = readJSONFile(USERS_FILE);
    const u = users.find((x) => x.id === req.user.id);
    const isAdmin = u && u.role === 'admin';
    const isSeller = all[idx].sellerId === req.user.id;
    const livreurs = readJSONFile(LIVREURS_FILE);
    const l = livreurs.find((x) => x.userId === req.user.id);
    const isLivreur = l && all[idx].assignedLivreurId === l.id;
    if (!isAdmin && !isSeller && !isLivreur) return res.status(403).json({ error: 'AccÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    if (['livree','annulee'].includes(all[idx].status)) return res.status(400).json({ error: 'Statut non annulable' });
    // Annulation d'attribution par livreur avant rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cupÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ration
    if (isLivreur && all[idx].status === 'attribuee') {
      const now = new Date().toISOString();
      all[idx].status = 'en_attente_livreur';
      all[idx].assignedLivreurId = null;
      all[idx].assignedAt = null;
      all[idx].updatedAt = now;
      all[idx].history = all[idx].history || [];
      all[idx].history.push({ action: 'unassigned_by_livreur', at: now, by: req.user.id, reason: req.body?.reason || '' });
      const li = livreurs.findIndex((x) => x.id === l.id);
      if (li !== -1) { livreurs[li].isAvailable = true; }
      writeJSONFile(LIVREURS_FILE, livreurs);
      writeJSONFile(LIVRAISONS_FILE, all);
      // relancer attribution
      (async () => {
        await withAssignmentLock(async () => {
          const assigned = attemptAssignLivreur(all[idx]);
          if (assigned) {
            all[idx].status = 'attribuee';
            all[idx].assignedLivreurId = assigned.livreur.id;
            all[idx].assignedAt = new Date().toISOString();
            all[idx].history.push({ action: 'assigned', at: all[idx].assignedAt, by: 'system', livreurId: assigned.livreur.id });
            const livreurs2 = readJSONFile(LIVREURS_FILE);
            const li2 = livreurs2.findIndex((x) => x.id === assigned.livreur.id);
            if (li2 !== -1) { livreurs2[li2].isAvailable = false; writeJSONFile(LIVREURS_FILE, livreurs2); }
            writeJSONFile(LIVRAISONS_FILE, all);
            try { createNotification(assigned.livreur.id, 'livraison_assigned', 'Nouvelle mission', 'Une nouvelle livraison vous a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© attribuÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.', { livraisonId: all[idx].id }, `livraison_assign:${all[idx].id}`); } catch (e) {}
          }
        });
      })();
      try { createNotification(all[idx].sellerId, 'livraison_unassigned', 'Livreur indisponible', 'La mission a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© remise en attente dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢un livreur.', { livraisonId: all[idx].id }, `livraison_unassign:${all[idx].id}`); } catch (e) {}
      return res.json({ success: true, status: 'en_attente_livreur' });
    }
    if (isLivreur && ['recuperee','en_cours'].includes(all[idx].status)) {
      return res.status(400).json({ error: 'Annulation non autorisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e aprÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s rÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cupÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ration' });
    }
    // Annulation dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©finitive (vendeur/admin)
    const now = new Date().toISOString();
    all[idx].status = 'annulee';
    all[idx].updatedAt = now;
    all[idx].history = all[idx].history || [];
    all[idx].history.push({ action: 'cancelled', at: now, by: req.user.id });
    writeJSONFile(LIVRAISONS_FILE, all);
    if (all[idx].assignedLivreurId) {
      const li = livreurs.findIndex((x) => x.id === all[idx].assignedLivreurId);
      if (li !== -1) { livreurs[li].isAvailable = true; writeJSONFile(LIVREURS_FILE, livreurs); }
    }
    try { createNotification(all[idx].sellerId, 'livraison_cancelled', 'Livraison annulÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', 'La livraison a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© annulÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.', { livraisonId: all[idx].id }, `livraison_cancel:${all[idx].id}`); } catch (e) {}
    res.json({ success: true, status: 'annulee' });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Admin: toutes les livraisons
app.get('/api/admin/livraisons', authenticateToken, requireAdmin, (req, res) => {
  try {
    res.json({ livraisons: readJSONFile(LIVRAISONS_FILE) });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Confirmer la remise par code
app.post('/api/livraisons/:id/confirm-delivery', authenticateToken, requireLivreur, async (req, res) => {
  try {
    const code = String(req.body?.code || '').trim();
    if (!/^\d{6}$/.test(code)) return res.status(400).json({ error: 'Code invalide' });
    const all = readJSONFile(LIVRAISONS_FILE);
    const idx = all.findIndex((x) => x.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Livraison introuvable' });
    const livreurs = readJSONFile(LIVREURS_FILE);
    const l = livreurs.find((x) => x.userId === req.user.id);
    if (!l || all[idx].assignedLivreurId !== l.id) return res.status(403).json({ error: 'AccÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    if (!['recuperee','en_cours'].includes(all[idx].status)) return res.status(400).json({ error: 'Statut invalide' });
    if (all[idx].confirmationBlocked === true) return res.status(429).json({ error: 'Trop de tentatives' });
    if (all[idx].confirmationCodeUsedAt) return res.status(400).json({ error: 'Code dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  utilisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    const now = Date.now();
    if (new Date(all[idx].confirmationCodeExpiresAt).getTime() < now) return res.status(400).json({ error: 'Code expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    const hash = crypto.createHash('sha256').update(code + (process.env.DELIVERY_CODE_SECRET || 'djassa')).digest('hex');
    const stored = Buffer.from(all[idx].confirmationCodeHash || '', 'hex');
    const provided = Buffer.from(hash, 'hex');
    let ok = false;
    if (stored.length === provided.length) {
      try { ok = crypto.timingSafeEqual(stored, provided); } catch (e) { ok = false; }
    }
    if (!ok) {
      all[idx].confirmationAttempts = (all[idx].confirmationAttempts || 0) + 1;
      if (all[idx].confirmationAttempts >= 5) all[idx].confirmationBlocked = true;
      writeJSONFile(LIVRAISONS_FILE, all);
      return res.status(400).json({ error: 'Code incorrect' });
    }
    const nowIso = new Date().toISOString();
    all[idx].status = 'livree';
    all[idx].updatedAt = nowIso;
    all[idx].deliveredAt = nowIso;
    all[idx].confirmationCodeUsedAt = nowIso;
    all[idx].history = all[idx].history || [];
    all[idx].history.push({ action: 'delivered', at: nowIso, by: req.user.id });
    writeJSONFile(LIVRAISONS_FILE, all);
    const li = livreurs.findIndex((x) => x.id === l.id);
    if (li !== -1) { livreurs[li].isAvailable = true; writeJSONFile(LIVREURS_FILE, livreurs); }
    try { createNotification(all[idx].sellerId, 'livraison_delivered', 'Livraison terminÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e', 'La livraison a ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â© effectuÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©e.', { livraisonId: all[idx].id }, `livraison_delivered:${all[idx].id}`); } catch (e) {}
    res.json({ success: true, status: 'livree' });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// RÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cupÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©rer le code de confirmation (vendeur propriÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©taire)
app.get('/api/livraisons/:id/confirmation-code', authenticateToken, (req, res) => {
  try {
    const all = readJSONFile(LIVRAISONS_FILE);
    const idx = all.findIndex((x) => x.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Livraison introuvable' });
    if (all[idx].sellerId !== req.user.id) return res.status(403).json({ error: 'AccÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¨s refusÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    if (['annulee','livree'].includes(all[idx].status)) return res.status(400).json({ error: 'Livraison non ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©ligible' });
    if (all[idx].confirmationCodeUsedAt) return res.status(400).json({ error: 'Code dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©jÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â  utilisÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    if (new Date(all[idx].confirmationCodeExpiresAt).getTime() < Date.now()) return res.status(400).json({ error: 'Code expirÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©' });
    const code = decryptCode(all[idx].confirmationCodeEncrypted);
    if (!code) return res.status(500).json({ error: 'Erreur dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©chiffrement' });
    res.json({ code, expiresAt: all[idx].confirmationCodeExpiresAt });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

server.listen(PORT, () => {
  console.log(`ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â°ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¸ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ Djassa CI Backend Server running on port ${PORT}`);
});
