// Mirrors backend schemas (see /api/v1/openapi.json). String fields marked "untrusted" are
// attacker-controlled and must only be rendered via <Untrusted>.

export type Role = "owner" | "admin" | "viewer";
export type SensorType = "ssh" | "http" | "ics";

export interface Org {
  id: string;
  name: string;
  slug: string;
  plan: string;
  is_demo: boolean;
}

export interface Me {
  id: string;
  email: string;
  email_verified: boolean;
  org: Org;
  role: Role;
  orgs: { org: Org; role: Role }[];
}

export interface Sensor {
  id: string;
  name: string;
  type: SensorType;
  key_id: string;
  status: "online" | "offline" | "never_seen";
  last_seen_at: string | null;
  last_ip: string | null;
  sensor_version: string | null;
  event_count: number;
  created_at: string;
}

export interface SensorCredentials {
  sensor: Sensor;
  api_key: string;
  docker_command: string;
  compose_snippet: string;
}

export interface HNEvent {
  id: number;
  ts: string;
  sensor_id: string;
  sensor_type: string;
  event_type: string;
  src_ip: string;
  src_port: number | null;
  dst_port: number | null;
  session_id: string | null;
  username: string | null; // untrusted
  password: string | null; // untrusted
  command: string | null; // untrusted
  http_method: string | null; // untrusted
  http_path: string | null; // untrusted
  user_agent: string | null; // untrusted
  data: Record<string, unknown>; // untrusted
  country: string | null;
  city: string | null;
  lat: number | null;
  lon: number | null;
  asn: number | null;
  as_org: string | null;
  tags: string[];
}

export interface FeedEvent {
  kind: "event";
  id: number;
  ts: string;
  sensor_id: string;
  sensor_name: string | null;
  sensor_type: string;
  event_type: string;
  src_ip: string;
  session_id: string | null;
  username: string | null;
  password: string | null;
  command: string | null;
  http_method: string | null;
  http_path: string | null;
  country: string | null;
  city: string | null;
  lat: number | null;
  lon: number | null;
  asn: number | null;
  as_org: string | null;
  tags: string[];
}

export interface FeedAlert {
  kind: "alert";
  id: string;
  title: string;
  severity: Severity;
  rule: string;
  src_ip: string | null;
  created_at: string;
}

export interface FeedSensorStatus {
  kind: "sensor_status";
  sensor_id: string;
  name: string;
  status: Sensor["status"];
}

export type FeedMessage = FeedEvent | FeedAlert | FeedSensorStatus;

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
  total: number | null;
}

export interface TopItem {
  value: string;
  count: number;
}

export interface Overview {
  since: string;
  bucket_seconds: number;
  total_events: number;
  unique_ips: number;
  sessions: number;
  login_attempts: number;
  by_type: TopItem[];
  by_sensor_type: TopItem[];
  timeseries: { ts: string; count: number }[];
  top_ips: TopItem[];
  top_countries: TopItem[];
  top_usernames: TopItem[];
  top_passwords: TopItem[];
  top_commands: TopItem[];
  top_paths: TopItem[];
  top_asns: TopItem[];
  geo: { lat: number; lon: number; country: string | null; count: number }[];
}

export interface SessionReplay {
  session_id: string;
  src_ip: string;
  sensor_id: string;
  started_at: string;
  ended_at: string;
  username: string | null;
  password: string | null;
  events: HNEvent[];
}

export interface Member {
  user_id: string;
  email: string;
  role: Role;
  joined_at: string;
}

export interface AuditEntry {
  id: number;
  actor_email: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  details: Record<string, unknown>;
  ip: string | null;
  created_at: string;
}

export type Severity = "low" | "medium" | "high" | "critical";

export interface Alert {
  id: string;
  rule_key: string;
  title: string; // contains attacker-controlled text
  severity: Severity;
  status: "open" | "acknowledged" | "resolved";
  src_ip: string | null;
  sensor_id: string | null;
  count: number;
  event_ids: number[];
  details: Record<string, unknown>;
  created_at: string;
  last_seen_at: string;
  notified_at: string | null;
}

export interface Rule {
  id: string;
  key: string;
  name: string;
  description: string;
  kind: "threshold" | "event_match" | "pattern";
  severity: Severity;
  tag: string;
  enabled: boolean;
  builtin: boolean;
  params: {
    event_types?: string[];
    count?: number;
    window_minutes?: number;
    contains?: string[];
    patterns_key?: string;
    alert?: boolean;
  };
}

export interface AlertSettings {
  email_enabled: boolean;
  emails: string[];
  telegram_enabled: boolean;
  telegram_chat_id: string | null;
  min_severity: Severity;
}

export interface Attacker {
  ip: string;
  first_seen: string;
  last_seen: string;
  event_count: number;
  classifications: string[];
  country: string | null;
  asn: number | null;
  as_org: string | null;
  abuse_score: number | null;
}

export interface BillingStatus {
  plan: string;
  plans: { id: string; name: string; max_sensors: number; retention_days: number; price_usd_month: number }[];
  sensors_used: number;
  sensor_limit: number;
  stripe_enabled: boolean;
  has_customer: boolean;
}
