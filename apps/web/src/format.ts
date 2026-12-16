import type { State } from './types'

const pad = (n: number) => String(n).padStart(2, '0')

export const time = (iso: string | null | undefined) => {
  if (!iso) return ''
  const d = new Date(iso)
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export const day = (iso: string) =>
  new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })

/** "12:04", or "2 Dec, 12:04" when it was another day. */
export const when = (iso: string | null | undefined, now = Date.now()) => {
  if (!iso) return ''
  return new Date(iso).toDateString() === new Date(now).toDateString() ? time(iso) : `${day(iso)}, ${time(iso)}`
}

export const left = (iso: string, now: number) => {
  const minutes = Math.ceil((new Date(iso).getTime() - now) / 60000)
  if (minutes <= 0) return 'Expired'
  if (minutes < 60) return `${minutes} min`
  return `${Math.floor(minutes / 60)} h ${pad(minutes % 60)}`
}

/** People are known by their email address. Inside one organisation the part before the @ is enough. */
export const person = (email: string | null | undefined) => {
  if (!email) return 'Someone who has left'
  const name = email.split('@')[0] ?? email
  return name.charAt(0).toUpperCase() + name.slice(1)
}

export const ROLE_NAMES: Record<string, string> = {
  EMPLOYEE: 'Employee', IT_OPERATOR: 'IT Operator', MANAGER: 'Manager', ORG_ADMIN: 'Org Admin', AUDITOR: 'Auditor',
}

export const environment = (value: string | null | undefined) =>
  value === 'PRODUCTION' ? 'Production' : value === 'NONPROD' ? 'Non-production' : ''

export const risk = (value: string | null | undefined) =>
  value ? value.charAt(0) + value.slice(1).toLowerCase() : ''

export const SERVICE_STATE: Record<string, string> = {
  DEGRADED: 'Degraded', STOPPED: 'Stopped', RUNNING: 'Running', UNKNOWN: 'State unknown',
}

export const STATE_NAMES: Record<State, string> = {
  REPORTED: 'New', ROUTED: 'New', INVESTIGATED: 'Checked', AWAITING_APPROVAL: 'Waiting for approval',
  EXECUTING: 'Restarting', VERIFIED: 'Fixed', FAILED: 'Restart failed', UNKNOWN: 'Result unknown',
  REJECTED: 'Rejected', EXPIRED: 'Expired', STOPPED: 'Stopped by a limit',
}

export const EVENT_NAMES: Record<string, string> = {
  INCIDENT_REPORTED: 'Reported',
  WORKFLOW_ROUTED: 'Sent to the investigation agent',
  WORKFLOW_INVESTIGATED: 'Service checked, runbook read',
  WORKFLOW_AWAITING_APPROVAL: 'Approval requested',
  WORKFLOW_EXECUTING: 'Approved',
  EXECUTION_STARTED: 'Restart started (simulated)',
  WORKFLOW_VERIFIED: 'Checked again: healthy',
  WORKFLOW_FAILED: 'The restart did not work',
  WORKFLOW_UNKNOWN: 'No clear answer from the restart',
  WORKFLOW_REJECTED: 'Rejected, nothing ran',
  WORKFLOW_EXPIRED: 'Request expired, nothing ran',
  WORKFLOW_STOPPED: 'Stopped by a safety limit',
}

const AUDIT_NAMES: Record<string, string> = {
  ...EVENT_NAMES,
  INCIDENT_REPORTED: 'Incident reported',
  WORKFLOW_REFUSED: 'Request refused',
  SESSION_CREATED: 'Signed in',
  SESSION_REVOKED: 'Session ended',
  MFA_ENROLLED: 'Sign-in code set up',
  MFA_VERIFIED: 'Sign-in code accepted',
  MFA_RESET_REQUESTED: 'Sign-in code reset started',
  MFA_RESET_CANCELLED: 'Sign-in code reset cancelled',
  MFA_RESET_COMPLETED: 'Sign-in code reset completed',
  ROLE_CHANGED: 'Role changed',
  APPROVAL_REQUESTED: 'Approval requested',
  APPROVAL_APPROVED: 'Approved',
  APPROVAL_REJECTED: 'Rejected',
  APPROVAL_CONSUMED: 'Approval used',
  APPROVAL_DECISION_DENIED: 'Decision refused',
  CITATIONS_READ: 'Runbook text read',
  AUDIT_CHECKED: 'Audit record checked',
}

/** Turns an audit code into plain words. An unknown code is still shown, only tidied up, and never hidden. */
export const auditName = (code: string) =>
  AUDIT_NAMES[code] ?? code.charAt(0) + code.slice(1).toLowerCase().replaceAll('_', ' ')
