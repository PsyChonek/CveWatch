// Teams: every watch, channel and API token belongs to a team, and a user acts in a team
// with one role. The same table of rights drives the server checks and the UI, so a button
// is hidden exactly when the server would refuse the request.

import type { TokenScope } from './api-auth'

export const teamRoles = ['owner', 'admin', 'member', 'viewer'] as const
export type TeamRole = typeof teamRoles[number]

// Roles an invite or a role change can hand out. Ownership only moves by transfer.
export const assignableRoles = ['admin', 'member', 'viewer'] as const satisfies readonly TeamRole[]
export type AssignableRole = typeof assignableRoles[number]

export function isTeamRole(value: unknown): value is TeamRole {
  return typeof value === 'string' && (teamRoles as readonly string[]).includes(value)
}

// read: see watches, alerts and channels (hints only).
// write: change watches, channels and alert feedback, link Telegram, test a channel.
// members: invite people, revoke invites, change roles below owner, remove members.
// team: rename, transfer ownership, delete the team.
export const teamActions = ['read', 'write', 'members', 'team'] as const
export type TeamAction = typeof teamActions[number]

const rights: Record<TeamRole, readonly TeamAction[]> = {
  owner: ['read', 'write', 'members', 'team'],
  admin: ['read', 'write', 'members'],
  member: ['read', 'write'],
  viewer: ['read'],
}

export function can(role: TeamRole | null | undefined, action: TeamAction): boolean {
  return role ? rights[role].includes(action) : false
}

// What a session or a token may do in a team: a viewer only reads, whatever its token says.
export function roleScopes(role: TeamRole): TokenScope[] {
  return can(role, 'write') ? ['read', 'write'] : ['read']
}

// Whether `actor` may give `target` (a member, or null for a new invite) the role `next`.
// Admins manage everyone but the owner; nobody hands out ownership here.
export function canAssign(actor: TeamRole, target: TeamRole | null, next: TeamRole): boolean {
  if (!can(actor, 'members')) return false
  if (next === 'owner' || target === 'owner') return false
  return true
}

// Whether `actor` may remove `target` from the team. The owner cannot be removed, only
// replaced by a transfer; leaving yourself is a separate path.
export function canRemove(actor: TeamRole, target: TeamRole): boolean {
  return can(actor, 'members') && target !== 'owner'
}

export const teamNameMax = 60
export const inviteDays = 7
