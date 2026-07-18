/*
  Telemetry Network Aggregator
  ----------------------------
  This is the shared backend the whole group points their ESP32 nodes
  AND their dashboards at. It:

    1. Serves the dashboard (index.html) over HTTP so every teammate
       just opens one URL, from any network, and sees everyone's data.
    2. Subscribes to a shared MQTT broker and listens for each node's
       encrypted telemetry (topic: telemetry/<nodeId>), decrypts it
       with the team's shared AES key, and keeps the latest reading.
    3. Exposes GET /locations — merges each node's registered map
       position with its latest live reading. This is what the
       dashboard polls every few seconds.
    4. Exposes POST /register-node — lets the "+ Add my location"
       form on the dashboard save a teammate's marker (id, name,
       lat, lon) to nodes.json so it persists and is visible to
       everyone else who opens the dashboard.

  Run it:
    cd server
    npm install
    node server.js
  Then open http://<this-machine's-address>:3000 in a browser.

  For 5 people at 5 different locations to all see each other, this
  server needs to run somewhere all of you can reach — see the
  deployment notes at the bottom of this file.
*/

const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const mqtt = require('mqtt');

// ---------------- CONFIG ----------------
const PORT = process.env.PORT || 3000;
const MQTT_URL = process.env.MQTT_URL || 'mqtt://broker.hivemq.com:1883'; // swap for your shared broker
const MQTT_TOPIC_PREFIX = 'telemetry/';           // nodes publish to telemetry/<nodeId>
const AES_KEY_HEX = process.env.AES_KEY_HEX || '00112233445566778899aabbccddeeff'.slice(0, 32); // 16 bytes hex = 32 chars — MUST match firmware
const OFFLINE_AFTER_MS = 30_000; // mark a node offline if no message in this long
const NODES_FILE = path.join(__dirname, 'nodes.json');

// ---------------- STATE ----------------
let nodes = loadNodes();           // { id: {id,name,lat,lon} }
const latest = {};                 // id -> {temperature,humidity,rfNoiseFloor,channels,lastSeen}

function loadNodes(){
  try { return JSON.parse(fs.readFileSync(NODES_FILE, 'utf8')); }
  catch { return {}; }
}
function saveNodes(){
  fs.writeFileSync(NODES_FILE, JSON.stringify(nodes, null, 2));
}

// ---------------- AES-128-CBC decrypt ----------------
// Firmware sends base64( iv[16 bytes] + ciphertext ), PKCS7 padded.
function decryptPayload(b64){
  const raw = Buffer.from(b64, 'base64');
  const iv = raw.subarray(0, 16);
  const ciphertext = raw.subarray(16);
  const key = Buffer.from(AES_KEY_HEX, 'hex');
  const decipher = crypto.createDecipheriv('aes-128-cbc', key, iv);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8'));
}

// ---------------- MQTT ----------------
const client = mqtt.connect(MQTT_URL);
client.on('connect', () => {
  console.log('[mqtt] connected to', MQTT_URL);
  client.subscribe(MQTT_TOPIC_PREFIX + '+');
});
client.on('error', (err) => console.error('[mqtt] error', err.message));

client.on('message', (topic, payloadBuf) => {
  const nodeId = topic.slice(MQTT_TOPIC_PREFIX.length);
  const raw = payloadBuf.toString('utf8');

  let reading;
  try {
    // current firmware sends plain JSON — try this first
    reading = JSON.parse(raw);
  } catch {
    try {
      // fallback for any node still using the AES-encrypted variant
      reading = decryptPayload(raw);
    } catch (err) {
      console.error(`[mqtt] could not parse message from ${nodeId}:`, err.message);
      return;
    }
  }

  latest[nodeId] = { ...reading, lastSeen: Date.now() };

  // auto-register / update location if the node included lat/lon
  if (reading.lat != null && reading.lon != null) {
    nodes[nodeId] = {
      id: nodeId,
      name: reading.name || nodes[nodeId]?.name || nodeId,
      lat: reading.lat,
      lon: reading.lon
    };
    saveNodes();
  }
});

// ---------------- HTTP ----------------
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, '..'))); // serves index.html

app.get('/locations', (req, res) => {
  const now = Date.now();
  const merged = Object.values(nodes).map(n => {
    const r = latest[n.id];
    if (!r) {
      // registered but no reading received yet
      return { id: n.id, name: n.name, lat: n.lat, lon: n.lon,
               temperature: 0, humidity: 0, rfNoiseFloor: -95,
               channels: new Array(13).fill(0), online: false };
    }
    return {
      id: n.id, name: n.name, lat: n.lat, lon: n.lon,
      temperature: r.temperature, humidity: r.humidity,
      rfNoiseFloor: r.rfNoiseFloor, channels: r.channels,
      online: (now - r.lastSeen) < OFFLINE_AFTER_MS
    };
  });
  res.json(merged);
});

app.post('/register-node', (req, res) => {
  const { id, name, lat, lon } = req.body || {};
  if (!id || !name || typeof lat !== 'number' || typeof lon !== 'number') {
    return res.status(400).send('id, name, lat, lon (numbers) are required');
  }
  nodes[id] = { id, name, lat, lon };
  saveNodes();
  res.json(nodes[id]);
});

app.listen(PORT, () => {
  console.log(`[http] dashboard + API listening on http://0.0.0.0:${PORT}`);
});

/*
  DEPLOYMENT NOTES FOR A 5-PERSON GROUP
  --------------------------------------
  One of you needs to run this server somewhere ALL FIVE of you can
  reach over the internet (not just your own home WiFi). Options,
  easiest first:

  1. Free hosting (recommended): deploy this folder to Render, Railway,
     or Fly.io's free tier. You get a public URL like
     https://your-team.onrender.com that everyone opens in a browser
     and every ESP32 points its MQTT client at the shared broker (see
     below) — no port forwarding needed.

  2. One teammate hosts it locally + port forwarding: run `node server.js`
     on your machine, forward port 3000 on your router, share your public
     IP. Works, but breaks if your IP changes or your PC sleeps.

  3. A free/public MQTT broker for the telemetry itself, e.g.
     broker.hivemq.com (no auth, public — fine for a class project, NOT
     for anything sensitive) or a free HiveMQ Cloud / EMQX Cloud instance
     (auth + TLS, better practice). Put that URL in MQTT_URL above.

  Whichever hosting you pick, all 5 ESP32 firmwares AND this server
  must use the SAME MQTT_URL and the SAME AES_KEY_HEX, and each ESP32
  must have a UNIQUE NODE_ID.
*/
