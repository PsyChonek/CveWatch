import { can } from '~~/shared/teams'
import type { TeamAction, TeamRole } from '~~/shared/teams'

export interface TeamItem {
  id: string
  name: string
  role: TeamRole
  ownerName: string
  members: number
  createdAt: string
}

interface TeamsResponse { items: TeamItem[], owned: number, ownedLimit: number }

// The team the app works in. Kept per tab (useState) so two tabs on two teams never mix,
// mirrored in a cookie so a reload and server rendering open the same team. The fetch
// plugin (plugins/team.ts) sends the id with every /api request of this tab.
export const teamCookieName = 'cvewatch-team'
export const inviteCookieName = 'cvewatch-invite'

export function useTeamCookie() {
  return useCookie<string | null>(teamCookieName, { sameSite: 'lax', path: '/', maxAge: 60 * 60 * 24 * 365 })
}

export function useTeam() {
  // Composables are resolved here, never after an await in the functions below, which can
  // run outside the Nuxt context.
  const localePath = useLocalePath()
  const cookie = useTeamCookie()
  const fetcher = import.meta.server ? useRequestFetch() : $fetch
  const teams = useState<TeamsResponse | null>('teams', () => null)
  const currentId = useState<string | null>('team-id', () => cookie.value ?? null)
  const current = computed(() => teams.value?.items.find(t => t.id === currentId.value) ?? null)

  // Loads the list once per page load and settles on a team the user is still in.
  async function load(force = false) {
    if (!teams.value || force) teams.value = await fetcher<TeamsResponse>('/api/teams')
    const list = teams.value.items
    if (!list.some(t => t.id === currentId.value)) select(list[0]?.id ?? null)
    return teams.value
  }

  function select(id: string | null) {
    currentId.value = id
    cookie.value = id
  }

  // Moves this tab to another team and reloads, so every page starts from that team's data.
  async function switchTo(id: string, path = '/app') {
    select(id)
    if (import.meta.client) window.location.assign(localePath(path))
  }

  function allows(action: TeamAction) {
    return can(current.value?.role, action)
  }

  return { teams, currentId, current, load, select, switchTo, allows }
}
