export type Role = 'EMPLOYEE' | 'IT_OPERATOR' | 'MANAGER' | 'ORG_ADMIN' | 'AUDITOR'

export type State =
  | 'REPORTED' | 'ROUTED' | 'INVESTIGATED' | 'AWAITING_APPROVAL' | 'EXECUTING'
  | 'VERIFIED' | 'FAILED' | 'UNKNOWN' | 'REJECTED' | 'EXPIRED' | 'STOPPED'

export interface Me {
  user_id: string
  role: Role
  email: string
  organisation: string
  simulated: boolean
  mfa_verified: boolean
  mfa_enrolled: boolean
}

export interface Incident {
  incident_id: string
  title: string
  incident_status: 'OPEN' | 'CLOSED'
  state: State
  created_at: string
  updated_at: string
  reporter?: string | null
  service?: string | null
  environment?: string | null
  recommendation?: string | null
  risk?: string | null
  requested_at?: string | null
  expires_at?: string | null
  requested_by?: string | null
  approval_status?: string | null
}

export interface Approval {
  id: string
  status: string
  risk: string
  action_hash: string
  expires_at: string
  action: { tool: string; args: Record<string, string>; environment: string; target_id: string; risk: string }
  requested_by: string | null
  requested_at: string
  decided_by: string | null
  decided_at: string | null
  can_decide: boolean
  blocked_by: string | null
}

export interface Detail {
  incident_id: string
  title: string
  description: string
  state: State
  incident_status: string
  created_at: string
  timeline: { code: string; at: string }[]
  // The fields below come only for people who may read every incident.
  reporter?: string | null
  service?: string | null
  environment?: string | null
  observed_state?: string | null
  recommendation?: string | null
  stop_code?: string | null
  sources?: { id: string; title: string | null; text: string | null }[]
  approval?: Approval | null
  execution?: { id: string; status: string } | null
}

export interface Person {
  user_id: string
  email: string
  role: Role
  status: 'active' | 'disabled'
  mfa: boolean
  reset_id: string | null
  reset_effective_at: string | null
  you: boolean
}

export interface AuditEvent {
  seq: number
  at: string
  actor: string | null
  actor_id: string | null
  action: string
  target_type: string | null
  target_id: string | null
  payload: Record<string, unknown>
  event_hash: string
}

export interface AuditCheck {
  checked_at: string
  events: number
  chain_ok: boolean
  anchors: string
  findings: { seq: number; code: string }[]
  finding_count: number
  last_anchored_seq: number | null
  unanchored_events: number
  last_anchor_at: string | null
  rejected_anchors: number
  key_fingerprints: string[]
}
