// k6 load test for the HoneyNest ingestion endpoint.
//
// Each iteration POSTs one signed batch (BATCH events) exactly like a real sensor:
// HMAC-SHA256 over `${ts}.${nonce}.${body}` with the sensor secret.
//
//   docker run --rm -i --network honeynest_default -e API=http://api:8000 \
//     -v "$PWD/loadtest:/scripts" grafana/k6:0.57.0 run /scripts/k6_ingest.js
//
// setup() creates a throwaway org + sensor via the public API, so no manual key is needed.
// Raise the per-sensor limit for the run: HN_INGEST_RATE_PER_MINUTE=100000000 (see README).

import http from "k6/http";
import crypto from "k6/crypto";
import { check } from "k6";
import { Counter } from "k6/metrics";

const API = __ENV.API || "http://localhost:8000";
const BATCH = Number(__ENV.BATCH || 100);
const VUS = Number(__ENV.VUS || 20);
const DURATION = __ENV.DURATION || "60s";
// RATE set => open model: fixed batches/second (latency at a sustained load).
// RATE unset => closed model: VUS concurrent senders as fast as possible (max throughput).
const RATE = __ENV.RATE ? Number(__ENV.RATE) : null;

const eventsAccepted = new Counter("events_accepted");

export const options = {
  scenarios: {
    ingest: RATE
      ? { executor: "constant-arrival-rate", rate: RATE, timeUnit: "1s", duration: DURATION,
          preAllocatedVUs: 50, maxVUs: 200 }
      : { executor: "constant-vus", vus: VUS, duration: DURATION },
  },
  thresholds: {
    http_req_failed: ["rate<0.01"],
    "http_req_duration{name:ingest}": ["p(95)<500"],
  },
  summaryTrendStats: ["avg", "med", "p(90)", "p(95)", "p(99)", "max"],
};

export function setup() {
  const email = `k6-${Date.now()}@example.com`;
  const signup = http.post(
    `${API}/api/v1/auth/signup`,
    JSON.stringify({ email, password: "k6-load-test-password", org_name: "k6 load test" }),
    { headers: { "Content-Type": "application/json" } },
  );
  check(signup, { "signup 201": (r) => r.status === 201 });
  const csrf = http.cookieJar().cookiesForURL(`${API}/api/v1/`).hn_csrf[0];
  const res = http.post(`${API}/api/v1/sensors`, JSON.stringify({ name: "k6-ssh", type: "ssh" }), {
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
  });
  check(res, { "sensor 201": (r) => r.status === 201 });
  const key = res.json("api_key");
  const [, keyId, secret] = /^hnk_([a-f0-9]{24})_([a-f0-9]{64})$/.exec(key);
  return { keyId, secret };
}

const USERS = ["root", "admin", "ubuntu", "pi", "oracle", "test"];
const PASSWORDS = ["123456", "password", "admin", "toor", "qwerty", "letmein"];

function batch() {
  const events = [];
  for (let i = 0; i < BATCH; i++) {
    const ip = `203.0.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
    events.push(
      i % 4 === 0
        ? { event_type: "ssh.command", src_ip: ip, dst_port: 22, session_id: `k6${__VU}x${__ITER}`,
            username: "root", command: "uname -a; cat /proc/cpuinfo" }
        : { event_type: "ssh.login_failed", src_ip: ip, dst_port: 22, session_id: `k6${__VU}x${__ITER}`,
            username: USERS[i % USERS.length], password: PASSWORDS[i % PASSWORDS.length] },
    );
  }
  return JSON.stringify({ sensor_version: "k6", events });
}

export default function (data) {
  const body = batch();
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.hexEncode(crypto.randomBytes(16));
  const sig = crypto.hmac("sha256", data.secret, `${ts}.${nonce}.${body}`, "hex");
  const res = http.post(`${API}/api/v1/ingest/events`, body, {
    headers: {
      "Content-Type": "application/json",
      "X-HN-Key-Id": data.keyId,
      "X-HN-Timestamp": ts,
      "X-HN-Nonce": nonce,
      "X-HN-Signature": sig,
    },
    tags: { name: "ingest" },
  });
  if (check(res, { "202 accepted": (r) => r.status === 202 })) eventsAccepted.add(BATCH);
}
