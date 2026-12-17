import { describe, expect, it } from 'vitest'
import { teamRole } from '../../server/database/schema'
import { isInviteSecret } from '../../server/utils/teams'
import { normalizeRoute } from '../../shared/admin'
import { assignableRoles, can, canAssign, canRemove, roleScopes, teamActions, teamRoles } from '../../shared/teams'
import { inviteInputSchema, memberRoleSchema, teamInputSchema, transferInputSchema } from '../../shared/validation'

describe('team roles', () => {
  it('matches the database enum', () => {
    expect([...teamRole.enumValues]).toEqual([...teamRoles])
  })

  it('gives each role the rights of the table', () => {
    const table = Object.fromEntries(teamRoles.map(role => [role, teamActions.filter(action => can(role, action))]))
    expect(table).toEqual({
      owner: ['read', 'write', 'members', 'team'],
      admin: ['read', 'write', 'members'],
      member: ['read', 'write'],
      viewer: ['read'],
    })
  })

  it('allows nothing without a role', () => {
    for (const action of teamActions) {
      expect(can(null, action)).toBe(false)
      expect(can(undefined, action)).toBe(false)
    }
  })

  it('maps roles to token scopes, so a viewer only reads', () => {
    expect(roleScopes('owner')).toEqual(['read', 'write'])
    expect(roleScopes('member')).toEqual(['read', 'write'])
    expect(roleScopes('viewer')).toEqual(['read'])
  })

  it('never hands out ownership through a role change or an invite', () => {
    expect(assignableRoles).not.toContain('owner')
    expect(canAssign('owner', 'member', 'owner')).toBe(false)
    expect(canAssign('owner', null, 'owner')).toBe(false)
  })

  it('lets owners and admins manage everyone but the owner', () => {
    expect(canAssign('owner', 'admin', 'viewer')).toBe(true)
    expect(canAssign('admin', 'admin', 'member')).toBe(true)
    expect(canAssign('admin', null, 'admin')).toBe(true)
    expect(canAssign('admin', 'owner', 'member')).toBe(false)
    expect(canRemove('admin', 'member')).toBe(true)
    expect(canRemove('admin', 'owner')).toBe(false)
    expect(canRemove('owner', 'owner')).toBe(false)
  })

  it('keeps members and viewers out of member management', () => {
    for (const role of ['member', 'viewer'] as const) {
      expect(canAssign(role, 'viewer', 'member')).toBe(false)
      expect(canAssign(role, null, 'viewer')).toBe(false)
      expect(canRemove(role, 'viewer')).toBe(false)
    }
  })
})

describe('team input', () => {
  it('validates names, roles and transfers', () => {
    expect(teamInputSchema.parse({ name: '  Platform  ' })).toEqual({ name: 'Platform' })
    expect(() => teamInputSchema.parse({ name: ' ' })).toThrow()
    expect(() => teamInputSchema.parse({ name: 'x'.repeat(61) })).toThrow()
    expect(() => memberRoleSchema.parse({ role: 'owner' })).toThrow()
    expect(() => inviteInputSchema.parse({ role: 'owner' })).toThrow()
    expect(inviteInputSchema.parse({ role: 'viewer' })).toEqual({ role: 'viewer' })
    expect(() => transferInputSchema.parse({ userId: '42' })).toThrow()
  })
})

describe('invite secrets', () => {
  const secret = 'Ab3_-'.repeat(8) + 'xyz'

  it('accepts only the shape randomToken(32) gives', () => {
    expect(secret).toHaveLength(43)
    expect(isInviteSecret(secret)).toBe(true)
    expect(isInviteSecret(secret.slice(1))).toBe(false)
    expect(isInviteSecret(`${secret.slice(1)}!`)).toBe(false)
  })

  it('never lands in the usage table as a route', () => {
    expect(normalizeRoute(`/api/invites/${secret}`)).toBe('/api/invites/:x')
    expect(normalizeRoute(`/api/invites/${secret}/accept`)).toBe('/api/invites/:x/accept')
  })
})
